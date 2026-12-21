package com.dataleaksentinel.controller;

import com.dataleaksentinel.dto.UnifiedIncidentInvestigationResponse;
import com.dataleaksentinel.service.UnifiedIncidentInvestigationService;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/incidents")
@PreAuthorize("hasAnyRole('ANALYST', 'SUPERVISOR')")
public class UnifiedIncidentInvestigationController {

    private final UnifiedIncidentInvestigationService investigationService;

    public UnifiedIncidentInvestigationController(
            UnifiedIncidentInvestigationService investigationService) {

        this.investigationService = investigationService;
    }

    @GetMapping("/{incidentId}/investigation")
    public UnifiedIncidentInvestigationResponse getInvestigation(
            @PathVariable Long incidentId) {

        return investigationService.getInvestigation(incidentId);
    }
}
