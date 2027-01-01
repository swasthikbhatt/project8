package com.example.project8.service;

import com.example.project8.entity.User;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

/*
Your TokenService has three main responsibilities:
- Create the JWT Payload.
- Create the JWT Header.
- Pass both to JwtEncoder, which signs them and generates the final JWT.
 */
@Service
@RequiredArgsConstructor
public class TokenService
{
    // Inject JwtEncoder bean from JwtConfig
    private final JwtEncoder jwtEncoder; // @Autowired is not needed because we are using @RequiredArgsConstructor. Spring will automatically inject the JwtEncoder bean into this field, which is defined in JwtConfig. JwtEncoder is responsible for creating and signing JWT tokens.

    // Read JWT configuration from application.properties
    @Value("${app.jwt.issuer}")
    private String issuer;

    @Value("${app.jwt.audience}")
    private String audience;

    @Value("${app.jwt.expiry}")
    private Duration expiry;

    public String createToken(Authentication authentication) // This method receives an Authentication object. Where does it come from? When the user logs in, your AuthenticationManager authenticates the username and password. If authentication succeeds, it returns an authenticated Authentication object.
    {
        // Gets the current date and time. We need this to specify when the JWT was issued and when it expires.
        Instant now = Instant.now();

        // Extract user roles from Authentication, Let's say the authenticated user has: ROLE_USER and ROLE_ADMIN
        //This code extracts those authorities and stores them in a Java List. The resulting list is: List.of("ROLE_USER", "ROLE_ADMIN");
        List<String> roles = authentication.getAuthorities()
                .stream()
                .map(GrantedAuthority::getAuthority)
                .filter(authority -> authority.startsWith("ROLE_"))
                .toList();

        // Get authenticated User entity
        User user = (User) authentication.getPrincipal();

        // Use immutable database ID as JWT subject
        String userId = user.getId().toString();

        // JWT Payload - Claims
        // Production recommendation: Instead of using a username, many production systems use an immutable user ID. For example: "sub": "user-10025" Why? Because usernames can change, but user IDs generally remain the same.
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(issuer)
                .issuedAt(now)
                .audience(List.of(audience))
                // .subject(authentication.getName()) // When Swathi logs in, the authentication service generates a JWT. - Swathi logs in > Authentication succeeds > The JWT is generated for Swathi > sub identifies Swathi.
                .subject(userId)
                /*
                a) Instant.now(); Gets the current date and time. For example: 01 January 2027, 6:00 PM
                b) expiry @Value("${app.jwt.expiry}") from application.properties. app.jwt.expiry=15m
                c) now.plus(expiry)
                Adds 15 minutes to the current time.
                Token issued at 		6:00 PM
                Expiry duration 		15 minutes
                Token expires at		6:15 PM
                 */
                .expiresAt(now.plus(expiry))
                .claim("roles", roles)
                .build();

        /* JWT Header - Signing Algorithm, It is not necessary to specify typ for a JWT to work. The typ header is optional.
        Now the header will contain:
        {
            "alg": "HS256",
            "typ": "JWT"
        }
         */
        JwsHeader header = JwsHeader
                .with(MacAlgorithm.HS256)
                .type("JWT")
                .build();

        /* Generate and sign JWT using JwtEncoder

            JwtEncoderParameters.from(header, claims)
            Combines the two objects you prepared:
            - header → JWT Header (HS256, JWT type).
            - claims → JWT Payload (user ID, issuer, audience, roles, expiry).

            jwtEncoder.encode(...)
            Your NimbusJwtEncoder takes these parameters and:
            - Encodes the Header.
            - Encodes the Payload.
            - Generates the Signature using your SecretKey and HS256.
            - Combines all three parts into a signed JWT.
            .getTokenValue()
            Extracts the final JWT string from the generated token object.
         */
        String jwtToken = jwtEncoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
        return jwtToken;
    }
}