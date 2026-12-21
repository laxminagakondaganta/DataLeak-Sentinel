package com.dataleaksentinel.controller;

import com.dataleaksentinel.service.InsiderThreatDetectionService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/detections")
@PreAuthorize("hasAnyRole('ANALYST', 'SUPERVISOR')")
public class InsiderThreatDetectionController {

    private final InsiderThreatDetectionService detectionService;

    public InsiderThreatDetectionController(
            InsiderThreatDetectionService detectionService
    ) {
        this.detectionService = detectionService;
    }

    @PostMapping("/bulk-file-access")
    public ResponseEntity<Map<String, Object>> detectBulkFileAccess(
            @RequestParam(defaultValue = "10") int windowMinutes
    ) {

        Map<String, Object> result =
                detectionService.detectBulkSensitiveFileAccess(
                        windowMinutes
                );

        return ResponseEntity.ok(result);
    }
}