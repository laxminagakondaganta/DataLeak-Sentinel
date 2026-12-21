package com.dataleaksentinel.controller;
import com.dataleaksentinel.entity.SecurityEvent;
import com.dataleaksentinel.service.SecurityEventService;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/events")
@PreAuthorize("hasAnyRole('ANALYST', 'SUPERVISOR')")
public class SecurityEventController {

    private final SecurityEventService eventService;

    public SecurityEventController(SecurityEventService eventService) {
        this.eventService = eventService;
    }

    @PostMapping
    public ResponseEntity<SecurityEvent> createEvent(
            @Valid @RequestBody SecurityEvent event) {

        SecurityEvent savedEvent =
                eventService.saveEvent(event);

        return ResponseEntity.ok(savedEvent);
    }

    @GetMapping
    public ResponseEntity<List<SecurityEvent>> getAllEvents() {

        return ResponseEntity.ok(
                eventService.getAllEvents()
        );
    }

    @GetMapping("/count")
    public ResponseEntity<Long> getEventCount() {

        return ResponseEntity.ok(
                eventService.getEventCount()
        );
    }

    @PostMapping("/ingest-splunk")
    public ResponseEntity<Map<String, Integer>> ingestSplunkEvents(
            @RequestParam(defaultValue = "100") int limit)
            throws Exception {

        Map<String, Integer> result =
                eventService.ingestSplunkEvents(limit);

        return ResponseEntity.ok(result);
    }
}
