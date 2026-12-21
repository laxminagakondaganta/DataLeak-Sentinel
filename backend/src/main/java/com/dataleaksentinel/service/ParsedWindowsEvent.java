
package com.dataleaksentinel.service;

import java.time.Instant;

public record ParsedWindowsEvent(
        String username,
        String hostname,
        String eventId,
        String eventRecordId,
        String objectName,
        String processName,
        String accessMask,
        String accessType,
        Instant eventTimestamp,
        String eventSource,
        String rawEvent
) {
}
