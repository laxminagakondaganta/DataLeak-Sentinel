package com.dataleaksentinel.dto;

import java.time.Instant;

public record UserResponse(
        Long id,
        String username,
        String role,
        boolean enabled,
        Instant createdAt
) {}
