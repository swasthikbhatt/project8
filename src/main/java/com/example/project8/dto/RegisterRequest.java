package com.example.project8.dto;

import com.fasterxml.jackson.annotation.JsonAlias;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record RegisterRequest(
        @JsonProperty("user_name")
        @JsonAlias({"USER_NAME", "UserName"})
        @NotBlank
        String userName,

        @JsonProperty("password")
        @JsonAlias({"PASSWORD", "Password"})
        @NotBlank
        @Size(min = 8, max = 72)
        String password,

        @JsonProperty("confirm_password")
        @JsonAlias({"CONFIRM_PASSWORD", "ConfirmPassword"})
        @NotBlank
        String confirmPassword)
{
    @JsonIgnore // Prevents the validation helper property from appearing in serialized JSON
    @AssertTrue(message = "Passwords do not match")
    public boolean isPasswordConfirmed()
    {
        return password != null && password.equals(confirmPassword);
    }
}
/*
{
    "user_name": "Swathi Bhat",
    "password": "swathi@123",
    "confirm_password": "swathi@123"
}
*/
