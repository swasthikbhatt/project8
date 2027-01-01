package com.example.project8.dto;

import com.fasterxml.jackson.annotation.JsonAlias;
import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record LoginRequest(
        @JsonProperty("user_name")
        @JsonAlias({"USER_NAME", "UserName"})
        @NotBlank
        String userName,

        // We compare the submitted password with the stored password hash using: passwordEncoder.matches(request.password(), user.getPassword());
        @JsonProperty("password")
        @JsonAlias({"PASSWORD", "Password"})
        @NotBlank
        @Size(min = 8, max = 72)
        String password
) {}
/*
{
    "user_name": "Swathi Bhat",
    "password": "swathi@123"
}
*/
