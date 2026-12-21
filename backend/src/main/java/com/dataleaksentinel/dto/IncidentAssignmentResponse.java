
package com.dataleaksentinel.dto;

import java.time.Instant;

public record IncidentAssignmentResponse(
        Long assignmentId,
        Long incidentId,
        String assignedTo,
        String assignedBy,
        String assignmentNote,
        Instant assignedAt
) {
}
