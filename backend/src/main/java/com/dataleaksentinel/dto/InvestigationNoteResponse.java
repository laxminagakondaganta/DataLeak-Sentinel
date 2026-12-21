
package com.dataleaksentinel.dto;

import java.time.Instant;

public record InvestigationNoteResponse(
        Long noteId,
        Long incidentId,
        String note,
        String createdBy,
        Instant createdAt
) {
}
