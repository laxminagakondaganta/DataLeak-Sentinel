package com.dataleaksentinel.controller;

import com.dataleaksentinel.service.InsiderThreatDetectionService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/detections/network")
@PreAuthorize("hasAnyRole('ANALYST', 'SUPERVISOR')")
public class NetworkThreatDetectionController {

    private final InsiderThreatDetectionService detectionService;

    public NetworkThreatDetectionController(
            InsiderThreatDetectionService detectionService
    ) {
        this.detectionService = detectionService;
    }

    @GetMapping
    public ResponseEntity<Map<String, Object>> detectNetworkAnomalies(
            @RequestParam(defaultValue = "100") int limit
    ) throws Exception {

        return ResponseEntity.ok(
                detectionService.detectNetworkAnomalies(limit)
        );
    }
}
