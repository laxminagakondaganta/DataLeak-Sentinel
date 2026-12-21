package com.dataleaksentinel.controller;

import com.dataleaksentinel.entity.SecurityIncident;
import com.dataleaksentinel.entity.IncidentSeverity;
import com.dataleaksentinel.entity.IncidentStatus;
import com.dataleaksentinel.dto.IncidentStatusHistoryResponse;
import com.dataleaksentinel.service.SecurityIncidentService;
import jakarta.validation.Valid;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.parameters.P;
import org.springframework.web.bind.annotation.*;
import java.util.List;

@RestController
@RequestMapping("/api/v1/incidents")
@PreAuthorize("hasAnyRole('ANALYST', 'SUPERVISOR')")
public class SecurityIncidentController {

    private final SecurityIncidentService service;

    public SecurityIncidentController(SecurityIncidentService service) {
        this.service = service;
    }

    @PostMapping
    public SecurityIncident createIncident(
            @Valid @RequestBody SecurityIncident incident) {
        return service.createIncident(incident);
    }

    @GetMapping
    public List<SecurityIncident> getAllIncidents() {
        return service.getAllIncidents();
    }

    @GetMapping("/{id}")
    public SecurityIncident getIncidentById(@PathVariable Long id) {
        return service.getIncidentById(id);
    }

    @GetMapping("/user/{username}")
    public List<SecurityIncident> getIncidentsByUsername(
            @PathVariable String username) {
        return service.getIncidentsByUsername(username);
    }

    @GetMapping("/severity/{severity}")
    public List<SecurityIncident> getIncidentsBySeverity(
            @PathVariable IncidentSeverity severity) {
        return service.getIncidentsBySeverity(severity);
    }

    @GetMapping("/status/{status}")
    public List<SecurityIncident> getIncidentsByStatus(
            @PathVariable IncidentStatus status) {
        return service.getIncidentsByStatus(status);
    }

    @PatchMapping("/{id}/status")
    @PreAuthorize("hasRole('SUPERVISOR') or " +
            "(hasRole('ANALYST') and #status.name() == 'INVESTIGATING')")
    public SecurityIncident updateIncidentStatus(
            @PathVariable Long id,
            @RequestParam @P("status") IncidentStatus status,
            Authentication authentication) {

        return service.updateIncidentStatus(
                id,
                status,
                authentication.getName()
        );
    }

    @GetMapping("/{id}/history")
    public List<IncidentStatusHistoryResponse> getIncidentStatusHistory(
            @PathVariable Long id) {
        return service.getStatusHistory(id);
    }

    @GetMapping("/count")
    public long getIncidentCount() {
        return service.getIncidentCount();
    }

    @GetMapping("/count/severity/{severity}")
    public long getIncidentCountBySeverity(
            @PathVariable IncidentSeverity severity) {
        return service.getIncidentCountBySeverity(severity);
    }

    @GetMapping("/count/status/{status}")
    public long getIncidentCountByStatus(
            @PathVariable IncidentStatus status) {
        return service.getIncidentCountByStatus(status);
    }
}
