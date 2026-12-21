package com.dataleaksentinel.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record CreateIncidentAssignmentRequest(

        @NotBlank(message = "Assigned analyst is required")
        @Size(max = 100)
        String assignedTo,

        @NotBlank(message = "Assigning analyst identity is required")
        @Size(max = 100)
        String assignedBy,

        @Size(max = 1000)
        String assignmentNote

) {
}
