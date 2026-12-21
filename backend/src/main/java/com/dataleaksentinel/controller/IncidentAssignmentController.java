package com.dataleaksentinel.controller;

import com.dataleaksentinel.dto.CreateIncidentAssignmentRequest;
import com.dataleaksentinel.dto.IncidentAssignmentResponse;
import com.dataleaksentinel.service.IncidentAssignmentService;
import jakarta.validation.Valid;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/v1")
public class IncidentAssignmentController {

    private final IncidentAssignmentService assignmentService;

    public IncidentAssignmentController(
            IncidentAssignmentService assignmentService) {
        this.assignmentService = assignmentService;
    }

    @PostMapping("/incidents/{incidentId}/assignments")
    @PreAuthorize("hasRole('SUPERVISOR')")
    public IncidentAssignmentResponse assignIncident(
            @PathVariable Long incidentId,
            @Valid @RequestBody CreateIncidentAssignmentRequest request) {

        return assignmentService.assignIncident(incidentId, request);
    }

    @GetMapping("/incidents/{incidentId}/assignments")
    @PreAuthorize("hasAnyRole('ANALYST', 'SUPERVISOR')")
    public List<IncidentAssignmentResponse> getAssignmentHistory(
            @PathVariable Long incidentId) {

        return assignmentService.getAssignmentHistory(incidentId);
    }

    @GetMapping("/analysts/{analyst}/assignments")
    @PreAuthorize("hasAnyRole('ANALYST', 'SUPERVISOR')")
    public List<IncidentAssignmentResponse> getAssignmentsByAnalyst(
            @PathVariable String analyst) {

        return assignmentService.getAssignmentsByAnalyst(analyst);
    }
}