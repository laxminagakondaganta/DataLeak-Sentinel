package com.dataleaksentinel.controller;

import com.dataleaksentinel.service.UserBehaviorAnalyticsService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/analytics/user-behavior")
@PreAuthorize("hasAnyRole('ANALYST', 'SUPERVISOR')")
public class UserBehaviorAnalyticsController {

    private final UserBehaviorAnalyticsService analyticsService;

    public UserBehaviorAnalyticsController(
            UserBehaviorAnalyticsService analyticsService) {

        this.analyticsService = analyticsService;
    }

    @GetMapping
    public ResponseEntity<Map<String, Object>> analyzeUserBehavior(
            @RequestParam(defaultValue = "24") int windowHours) {

        Map<String, Object> result =
                analyticsService.analyzeUserActivity(windowHours);

        return ResponseEntity.ok(result);
    }
}
