package com.dataleaksentinel.service;

import java.time.Instant;

public record IncidentEvidenceResponse(

        Long evidenceId,
        Long incidentId,
        Long securityEventId,

        String username,
        String hostname,
        String eventType,
        String eventRecordId,

        String objectName,
        String processName,
        String accessType,

        Instant eventTimestamp,
        String evidenceType,
        String description,
        Instant collectedAt,

        NetworkDetails networkDetails

) {

    public record NetworkDetails(
            String sourceIp,
            Integer sourcePort,
            String destinationIp,
            Integer destinationPort,
            String protocol,
            String service,
            Double durationSeconds,
            Long bytesSent,
            Long bytesReceived,
            String connectionState
    ) {
    }
}
