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
    @Bean
    public SecretKey jwtKey(@Value("${app.jwt.secret}") String secret) // String secret is the secert key generated in the application.properties file. This key is used to sign and verify JWT tokens.
    {
        // secret.getBytes(StandardCharsets.UTF_8) Converts your Java String into a byte array. Why? Cryptographic algorithms operate on bytes, not Java Strings.
        return new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"); // HMAC-SHA256 (HS256) algorithm, HS256 for for symmetic key signing and RSA-SHA256 (RS256) for asymmetric key signing. The algorithm is used to sign and verify the JWT tokens. The secret key is used to sign the JWT tokens and verify the JWT tokens.
    }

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