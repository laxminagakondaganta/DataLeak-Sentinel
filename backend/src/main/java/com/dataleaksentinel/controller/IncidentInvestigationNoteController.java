package com.dataleaksentinel.controller;

import com.dataleaksentinel.dto.CreateInvestigationNoteRequest;
import com.dataleaksentinel.dto.InvestigationNoteResponse;
import com.dataleaksentinel.service.IncidentInvestigationNoteService;
import jakarta.validation.Valid;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import java.util.List;

@RestController
@RequestMapping("/api/v1/incidents/{incidentId}/notes")
@PreAuthorize("hasAnyRole('ANALYST', 'SUPERVISOR')")
public class IncidentInvestigationNoteController {

    private final IncidentInvestigationNoteService noteService;

    public IncidentInvestigationNoteController(
            IncidentInvestigationNoteService noteService) {
        this.noteService = noteService;
    }

    @PostMapping
    public InvestigationNoteResponse addNote(
            @PathVariable Long incidentId,
            @Valid @RequestBody CreateInvestigationNoteRequest request,
            Authentication authentication) {

        CreateInvestigationNoteRequest secureRequest =
                new CreateInvestigationNoteRequest(
                        request.note(),
                        authentication.getName()
                );

        return noteService.addNote(incidentId, secureRequest);
    }

    @GetMapping
    public List<InvestigationNoteResponse> getNotes(
            @PathVariable Long incidentId) {

        return noteService.getNotes(incidentId);
    }
}