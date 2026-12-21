package com.dataleaksentinel.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

public record UpdateRoleRequest(

        @NotBlank(message = "Role is required")
        @Pattern(
                regexp = "ANALYST|SUPERVISOR",
                message = "Role must be ANALYST or SUPERVISOR"
        )
        String role

) {}
