package com.dataleaksentinel.dto;

import jakarta.validation.constraints.NotNull;

public record UpdateStatusRequest(

        @NotNull(message = "Account status is required")
        Boolean enabled

) {}
