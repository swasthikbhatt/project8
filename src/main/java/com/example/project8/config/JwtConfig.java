package com.example.project8.config;

import com.nimbusds.jose.jwk.source.ImmutableSecret;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;

@Configuration
public class JwtConfig
{
    // We are not generating a new secret key here. We are converting the existing secret string into a Java cryptographic SecretKey object.
    @Bean
    public SecretKey jwtKey(@Value("${app.jwt.secret}") String secret) // String secret is the secert key generated in the application.properties file. This key is used to sign and verify JWT tokens.
    {
        // secret.getBytes(StandardCharsets.UTF_8) Converts your Java String into a byte array. Why? Cryptographic algorithms operate on bytes, not Java Strings.
        return new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"); // HMAC-SHA256 (HS256) algorithm, HS256 for for symmetic key signing and RSA-SHA256 (RS256) for asymmetric key signing. The algorithm is used to sign and verify the JWT tokens. The secret key is used to sign the JWT tokens and verify the JWT tokens.
    }

    /* These two beans are the heart of JWT authentication in your Spring Boot application.
       - JwtEncoder → Creates and signs JWT tokens.
       - JwtDecoder → Reads and verifies JWT tokens.

       Registration – /api/auth/register { "user_name": "swathi", "password": "swathi@123", "confirm_password": "swathi@123" }
       What happens:
       1. AuthController receives the request.
       2. @Valid validates the RegisterRequest.
       3. AuthService checks whether the username already exists.
       4. Password gets encoded using PasswordEncoder.
       5. ROLE_USER is assigned.
       6. User details are saved in PostgreSQL.
       At this stage, JWT is not generated.

       Login – /api/auth/login You send: { "user_name": "swathi", "password": "swathi@123" }
       AuthController Receives login request.
       AuthenticationManager Authenticates username and password.
            CustomUserDetailsService Fetches user details and authorities from PostgreSQL.
            PasswordEncoder Matches the incoming password against the stored password hash.
        TokenService Prepares JWT claims such as username, roles, issued time and expiry.
        JwtEncoder Signs the claims and generates the JWT.
        Response to client Access token (JWT)
        so,
        1. JwtEncoder generates a JWT.
        2. Your application uses that JWT as the access token.
        3. The client receives it in the login response.
        4. The client sends it with subsequent API requests.

        Imagine you log in to your application
        You enter:
        {
            "user_name": "swathi",
            "password": "swathi@123"
        }
        Your application verifies your credentials and generates this token:
        eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzd2F0aGkiLCJyb2xlcyI6WyJST0xFX1VTRVIiXX0.signature
        Now understand the difference:
        JWT (JSON Web Token)
        This tells you the token's format. It contains encoded JSON claims and a signature.

        Access token (Purpose of the token)
        This tells you what the token does. It allows the authenticated user to access protected APIs.

        A real-world analogy
        Imagine a driving licence.
        - Plastic card format = JWT format.
        - Permission to drive = Access token purpose.
        The format and the purpose are two different concepts.

        Similarly, a JWT can be used as an access token.
     */
    @Bean
    public JwtEncoder jwtEncoder(SecretKey key)
    {
        return new NimbusJwtEncoder(new ImmutableSecret<>(key));
    }

    @Bean
    public JwtDecoder jwtDecoder(SecretKey key)
    {
        return NimbusJwtDecoder.withSecretKey(key).macAlgorithm(MacAlgorithm.HS256).build();
    }
}