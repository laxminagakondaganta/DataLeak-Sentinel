package com.dataleaksentinel.service;
import com.dataleaksentinel.dto.UnifiedIncidentInvestigationResponse;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class UnifiedIncidentInvestigationService {

    private final SecurityIncidentService incidentService;
    private final IncidentEvidenceService evidenceService;
    private final IncidentInvestigationNoteService noteService;
    private final IncidentAssignmentService assignmentService;

    public UnifiedIncidentInvestigationService(
            SecurityIncidentService incidentService,
            IncidentEvidenceService evidenceService,
            IncidentInvestigationNoteService noteService,
            IncidentAssignmentService assignmentService) {

        this.incidentService = incidentService;
        this.evidenceService = evidenceService;
        this.noteService = noteService;
        this.assignmentService = assignmentService;
    }

    @Transactional(readOnly = true)
    public UnifiedIncidentInvestigationResponse
            getInvestigation(Long incidentId) {

        return new UnifiedIncidentInvestigationResponse(

                incidentService.getIncidentById(incidentId),

                evidenceService.getEvidenceForIncident(incidentId),

                incidentService.getStatusHistory(incidentId),

                noteService.getNotes(incidentId),

                assignmentService.getAssignmentHistory(incidentId)

        );
    }
}
