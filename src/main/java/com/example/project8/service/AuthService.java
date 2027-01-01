package com.example.project8.service;

import com.example.project8.dto.ChangePasswordRequest;
import com.example.project8.dto.RegisterRequest;
import com.example.project8.entity.Role;
import com.example.project8.entity.User;
import com.example.project8.repository.RoleRepository;
import com.example.project8.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
@RequiredArgsConstructor
public class AuthService
{
    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;

    // USER REGISTRATION
    @Transactional
    public void register(RegisterRequest request)
    {
        // Check whether username already exists
        if (userRepository.existsByUsername(request.userName()))
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Username already taken"); // 409 Conflict

        // Create new user and encode password
        User user = User.builder()
                .username(request.userName())
                .password(passwordEncoder.encode(request.password()))
                .build();

        // Assign default ROLE_USER
        user.getRoles().add(findRole("ROLE_USER"));

        // Save user in database
        userRepository.save(user);
    }

    // PROMOTE USER TO ADMIN
    @Transactional
    public void makeAdmin(String username)
    {
        User user = findUser(username);
        user.getRoles().add(findRole("ROLE_ADMIN"));
        // No explicit save required because JPA dirty checking
        // persists changes when the transaction commits.
    }

    // CHANGE PASSWORD
    @Transactional
    public void changePassword(String username, ChangePasswordRequest request)
    {
        User user = findUser(username);

        // Verify old password
        if (!passwordEncoder.matches(request.oldPassword(), user.getPassword())) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Old password is incorrect");

        // Prevent using the same password again
        if (passwordEncoder.matches(request.newPassword(), user.getPassword())) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "New password must be different");

        // Encode and update new password
        user.setPassword(passwordEncoder.encode(request.newPassword()));
    }

    // FIND USER
    private User findUser(String username)
    {
        return userRepository.findByUsername(username).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found"));
    }

    // FIND ROLE
    private Role findRole(String roleName)
    {
        return roleRepository.findByName(roleName).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Role not found: " + roleName));
    }
}
