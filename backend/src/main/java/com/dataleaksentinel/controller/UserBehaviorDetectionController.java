package com.dataleaksentinel.controller;

import com.dataleaksentinel.service.UserBehaviorDetectionService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/detections/user-behavior")
@PreAuthorize("hasAnyRole('ANALYST', 'SUPERVISOR')")
public class UserBehaviorDetectionController {

    private final UserBehaviorDetectionService detectionService;

    public UserBehaviorDetectionController(
            UserBehaviorDetectionService detectionService
    ) {
        this.detectionService = detectionService;
    }

    @GetMapping
    public ResponseEntity<Map<String, Object>> detectUnusualBehavior(
            @RequestParam(defaultValue = "10") int windowMinutes,
            @RequestParam(defaultValue = "false") boolean allTime
    ) {

        Map<String, Object> findings =
                detectionService.detectUnusualBehavior(
                        windowMinutes,
                        allTime
                );

        return ResponseEntity.ok(findings);
    }
}
