package com.dataleaksentinel.controller;

import com.dataleaksentinel.service.ParsedWindowsEvent;
import com.dataleaksentinel.service.SecurityEventService;
import com.dataleaksentinel.service.SplunkEventParser;
import com.dataleaksentinel.service.SplunkGateway;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/splunk")
@PreAuthorize("hasAnyRole('ANALYST', 'SUPERVISOR')")
public class SplunkController {

    private final SplunkGateway splunkService;
    private final SplunkEventParser eventParser;
    private final SecurityEventService securityEventService;

    @Value("${app.demo-mode:false}")
    private boolean demoMode;

    public SplunkController(
            SplunkGateway splunkService,
            SplunkEventParser eventParser,
            SecurityEventService securityEventService
    ) {
        this.splunkService = splunkService;
        this.eventParser = eventParser;
        this.securityEventService = securityEventService;
    }

    @GetMapping(
            value = "/server-info",
            produces = MediaType.APPLICATION_JSON_VALUE
    )
    public ResponseEntity<String> getServerInfo() throws Exception {
        return ResponseEntity.ok(splunkService.getServerInfo());
    }

    @GetMapping(
            value = "/search-events",
            produces = MediaType.APPLICATION_JSON_VALUE
    )
    public ResponseEntity<String> searchEvents(
            @RequestParam(defaultValue = "100") int limit
    ) throws Exception {
        return ResponseEntity.ok(
                splunkService.searchSecurityEvents(limit)
        );
    }

    @GetMapping(
            value = "/parsed-events",
            produces = MediaType.APPLICATION_JSON_VALUE
    )
    public ResponseEntity<List<ParsedWindowsEvent>> getParsedEvents(
            @RequestParam(defaultValue = "100") int limit
    ) throws Exception {
        String rawResponse =
                splunkService.searchSecurityEvents(limit);

        return ResponseEntity.ok(
                eventParser.parseEvents(rawResponse)
        );
    }

    @GetMapping(
            value = "/network-events",
            produces = MediaType.APPLICATION_JSON_VALUE
    )
    public ResponseEntity<String> getNetworkEvents(
            @RequestParam(defaultValue = "100") int limit
    ) throws Exception {
        return ResponseEntity.ok(
                splunkService.searchNetworkConnections(limit)
        );
    }

    @PostMapping(
            value = "/ingest-events",
            produces = MediaType.APPLICATION_JSON_VALUE
    )
    public ResponseEntity<?> ingestEvents(
            @RequestParam(defaultValue = "100") int limit
    ) throws Exception {

        if (demoMode) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of(
                    "error", "LIVE_INGESTION_DISABLED",
                    "message", "Event ingestion is disabled in the public demo environment."
            ));
        }

        Map<String, Integer> result =
                securityEventService.ingestSplunkEvents(limit);

        return ResponseEntity.ok(result);
    }
}
