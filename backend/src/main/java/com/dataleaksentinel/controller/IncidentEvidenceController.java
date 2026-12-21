package com.dataleaksentinel.controller;

import com.dataleaksentinel.service.IncidentEvidenceResponse;
import com.dataleaksentinel.service.IncidentEvidenceService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/incidents")
@PreAuthorize("hasAnyRole('ANALYST', 'SUPERVISOR')")
public class IncidentEvidenceController {

    private final IncidentEvidenceService evidenceService;

    public IncidentEvidenceController(
            IncidentEvidenceService evidenceService) {
        this.evidenceService = evidenceService;
    }

    @GetMapping("/{incidentId}/evidence")
    public ResponseEntity<List<IncidentEvidenceResponse>> getEvidence(
            @PathVariable Long incidentId) {

        return ResponseEntity.ok(
                evidenceService.getEvidenceForIncident(incidentId));
    }

    @GetMapping("/{incidentId}/evidence/count")
    public ResponseEntity<Map<String, Long>> getEvidenceCount(
            @PathVariable Long incidentId) {

        return ResponseEntity.ok(
                Map.of(
                        "incidentId", incidentId,
                        "evidenceCount",
                        evidenceService.getEvidenceCount(incidentId)
                )
        );
    }

    @PostMapping("/{incidentId}/evidence/backfill")
    public ResponseEntity<Map<String, Object>> backfillEvidence(
            @PathVariable Long incidentId,
            @RequestParam(defaultValue = "10") int windowMinutes) {

        return ResponseEntity.ok(
                evidenceService.backfillEvidence(
                        incidentId, windowMinutes));
    }

    @PostMapping("/{incidentId}/evidence/attach")
    public ResponseEntity<Map<String, Object>> attachEvidence(
            @PathVariable Long incidentId,
            @RequestBody List<Long> eventIds) {

        return ResponseEntity.ok(
                evidenceService.attachEventsToIncident(
                        incidentId, eventIds));
    }
}
