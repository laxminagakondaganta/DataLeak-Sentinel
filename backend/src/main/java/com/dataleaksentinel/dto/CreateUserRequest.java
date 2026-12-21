package com.dataleaksentinel.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record CreateUserRequest(

        @NotBlank(message = "Username is required")
        @Size(min = 3, max = 100, message = "Username must contain 3 to 100 characters")
        String username,

        @NotBlank(message = "Password is required")
        @Size(min = 12, max = 72, message = "Password must contain 12 to 72 characters")
        String password,

        @NotBlank(message = "Role is required")
        @Pattern(
                regexp = "ANALYST|SUPERVISOR",
                message = "Role must be ANALYST or SUPERVISOR"
        )
        String role

) {}
