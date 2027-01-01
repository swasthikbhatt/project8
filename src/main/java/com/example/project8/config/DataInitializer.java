package com.example.project8.config;

import com.example.project8.entity.Role;
import com.example.project8.entity.User;
import com.example.project8.repository.RoleRepository;
import com.example.project8.repository.UserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.crypto.password.PasswordEncoder;
import java.util.List;

@Configuration
public class DataInitializer
{
    @Bean
    @Order(1)
    CommandLineRunner seedRoles(RoleRepository roleRepository)
    {
        return args ->
        {
            for (String name : List.of("ROLE_USER", "ROLE_ADMIN"))
                if (roleRepository.findByName(name).isEmpty()) roleRepository.save(Role.builder().name(name).build());
        };
    }

    @Bean
    @Order(2)
    CommandLineRunner seedAdmin(RoleRepository roleRepository, UserRepository userRepository, PasswordEncoder passwordEncoder, @Value("${app.admin.username}") String adminUsername, @Value("${app.admin.password}") String adminPassword)
    {
        return args ->
        {
            // Create the first admin only if one does not already exist
            if (!userRepository.existsByUsername(adminUsername))
            {
                String hashedPassword = passwordEncoder.encode(adminPassword);
                if (adminPassword == null || adminPassword.isBlank()) throw new IllegalStateException("Admin password must be configured");
                User admin = User.builder().username(adminUsername).password(hashedPassword).build();
                admin.getRoles().add(roleRepository.findByName("ROLE_USER").orElseThrow());
                admin.getRoles().add(roleRepository.findByName("ROLE_ADMIN").orElseThrow());
                userRepository.save(admin);
            }
        };
    }
}