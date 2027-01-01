package com.example.project8.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig
{
    /* This use both salt and pepper.
       We can use BCryptPasswordEncoder also, but Pbkdf2PasswordEncoder add extra layer of defence by adding pepper.

       What is PasswordEncoder?
       PasswordEncoder is a Spring Security interface responsible for:
       - Encoding passwords during registration.
       - Checking passwords during login.
       PBKDF2 stands for Password-Based Key Derivation Function 2.
       It is a password-hashing algorithm designed to make password guessing computationally expensive.
     */
    @Bean
    public PasswordEncoder passwordEncoder(@Value("${app.pepper}") String pepper)
    {
        return new Pbkdf2PasswordEncoder(
                pepper,
                16, // Random salt length in bytes
                600_000, // Number of PBKDF2 iterations
                Pbkdf2PasswordEncoder.SecretKeyFactoryAlgorithm.PBKDF2WithHmacSHA256); // Hashing algorithm
    }

    /* SecurityFilterChain 1 beans inside the same application

    Think of it like having two security gates in the same building:
    - Gate 1: API requests – JWT authentication.
    - Gate 2: Browser requests – Form login authentication.
    Both gates protect the same Spring Boot application, but they follow different authentication mechanisms.

    API Chain	                                Web Chain
    Used for REST API requests	                Used for browser-based pages
    JWT authentication	                        Form-based authentication
    Stateless	                                Session-based (Session-based authentication is generally called Stateful authentication. Your webChain() uses stateful authentication by default.)
    Token sent in Authorization header	Username/password submitted through login form
    No HTTP session for authentication	Uses HTTP session
    oauth2ResourceServer()	formLogin()
     */
    @Bean // API Security: JWT + Stateless
    @Order(1) // /api/** uses JWT
    public SecurityFilterChain apiChain(HttpSecurity http) throws Exception
    {
        http
                .securityMatcher("/api/**") // This tells Spring Security that this chain handles only URLs starting with /api/.
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS)) // Meaning: Spring Security does not create an HTTP session to store authentication.- It does not use an existing HTTP session to obtain authentication.- Every protected API request must provide valid authentication, such as a JWT. For example: GET /api/users Authorization: Bearer <JWT> (The JWT is validated for each request. Stateless authentication)
                /*
                What is CSRF?
                Imagine you log in to a banking website: https://bank.com
                The bank authenticates you and stores a session cookie in your browser. For example: JSESSIONID=ABC123
                Now imagine you visit a malicious website: https://malicious.com
                That website contains a hidden request targeting: POST https://bank.com/transfer
                Your browser may automatically attach the bank's session cookie to this request.
                The bank sees the valid session cookie and might believe that you intentionally requested the transfer.
                But you never intended to do that! This is a CSRF attack.

                How does CSRF protection prevent this?
                Spring Security enables CSRF protection by default for browser-oriented applications.
                It uses a CSRF token. For example: CSRF_TOKEN = XYZ789
                When a client submits a state-changing request(means A state-changing request means an HTTP request that modifies something on the server or in the database. POST/PUT/PATCH/DELETE), it must also provide the expected CSRF token.
                The server validates it before processing the request.
                If the token is missing or invalid, Spring Security rejects the request.

                Why are you disabling CSRF? .csrf(csrf -> csrf.disable())
                Your API uses JWT authentication.
                Your client sends the access token explicitly: Authorization: Bearer eyJhbGciOiJIUzI1NiJ9...
                Therefore, disabling CSRF is reasonable for your API chain provided authentication credentials are never automatically attached by the browser.
                 */
                .csrf(csrf -> csrf.disable()) // token is sent in a header, not a cookie
                /*
                What is Request Cache?
                Spring Security can save an HTTP request when an unauthenticated user tries to access a protected resource.
                It is especially useful for browser-based applications.
                Example: John opens: http://localhost:8081/dashboard
                But John isn't logged in.

                What should happen?
                1. Spring Security intercepts the request.
                2. It saves the original request in the Request Cache.
                3. It redirects John to the login page.
                4. John enters username and password.
                5. Authentication succeeds.
                6. Spring Security redirects John back to /dashboard.
                This is useful for browser applications because users expect to return to the page they originally requested.
                Why disable Request Cache in your API Chain? .requestCache(cache -> cache.disable())
                Your REST API behaves differently.
                Suppose a client sends: GET /api/users
                Without a valid JWT, the API should return: 401 Unauthorized
                It should not:
                - Save the original API request.
                - Redirect to a login page.
                - Try to restore the request after login.
                The API client should obtain a valid JWT and retry the request itself.
                Therefore, disabling Request Cache makes sense.
                 */
                .requestCache(cache -> cache.disable())
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/api/auth/register", "/api/auth/login", "/api/auth/refresh", "/api/auth/logout", "/error").permitAll()
                        .requestMatchers("/api/admin/**").hasRole("ADMIN") // // Admin-only API endpoints
                        .anyRequest().authenticated()) // All remaining API endpoints require authentication
                /*
                This enables JWT bearer-token authentication.
                Spring Security uses its JWT resource server filters to:
                - Extract the bearer token.
                - Decode the JWT.
                - Verify its signature.
                - Validate configured claims.
                - Establish authentication.
                 */
                .oauth2ResourceServer(oauth2 -> oauth2.jwt(Customizer.withDefaults()));
        return http.build();
    }

    // SecurityFilterChain 2 beans inside the same application, Remaining URLs other than /api/** are handled by this chain. It uses form login and session-based authentication.
    @Bean // Browser Security: Form Login + Stateful
    @Order(2) // browser pages use form login
    public SecurityFilterChain webChain(HttpSecurity http) throws Exception
    {
        http
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/error").permitAll()
                        .anyRequest().authenticated())
                .formLogin(Customizer.withDefaults())
                .logout(Customizer.withDefaults());
        return http.build();
    }
}