package com.dataleaksentinel.controller;

import com.dataleaksentinel.service.UserBehaviorIncidentService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/incidents/user-behavior")
@PreAuthorize("hasAnyRole('ANALYST', 'SUPERVISOR')")
public class UserBehaviorIncidentController {

    private final UserBehaviorIncidentService incidentService;

    public UserBehaviorIncidentController(
            UserBehaviorIncidentService incidentService) {

        this.incidentService = incidentService;
    }

    @PostMapping("/generate")
    public ResponseEntity<Map<String, Object>> generateIncidents(
            @RequestParam(defaultValue = "10") int windowMinutes) {

        Map<String, Object> result =
                incidentService.generateIncidents(windowMinutes);

        return ResponseEntity.ok(result);
    }
}
