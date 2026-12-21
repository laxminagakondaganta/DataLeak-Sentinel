package com.dataleaksentinel.dto;
import com.dataleaksentinel.entity.SecurityIncident;
import com.dataleaksentinel.service.IncidentEvidenceResponse;
import java.util.List;

public record UnifiedIncidentInvestigationResponse(

        SecurityIncident incident,

        List<IncidentEvidenceResponse> evidence,

        List<IncidentStatusHistoryResponse> statusHistory,

        List<InvestigationNoteResponse> investigationNotes,

        List<IncidentAssignmentResponse> assignmentHistory

) {}
