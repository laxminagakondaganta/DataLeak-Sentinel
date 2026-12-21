
package com.dataleaksentinel.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record CreateInvestigationNoteRequest(

        @NotBlank(message = "Investigation note cannot be empty")
        @Size(max = 5000, message = "Note cannot exceed 5000 characters")
        String note,

        @NotBlank(message = "Analyst identity is required")
        @Size(max = 100, message = "Analyst identity cannot exceed 100 characters")
        String createdBy

) {
}
