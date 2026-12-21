package com.dataleaksentinel.dto;

import com.dataleaksentinel.entity.IncidentStatus;

import java.time.Instant;

public record IncidentStatusHistoryResponse(
        Long historyId,
        Long incidentId,
        IncidentStatus previousStatus,
        IncidentStatus newStatus,
        String changedBy,
        String action,
        Instant changedAt
) {
}
