
package com.dataleaksentinel.service;

import com.dataleaksentinel.dto.CreateInvestigationNoteRequest;
import com.dataleaksentinel.dto.InvestigationNoteResponse;

import com.dataleaksentinel.entity.IncidentInvestigationNote;
import com.dataleaksentinel.entity.SecurityIncident;

import com.dataleaksentinel.repository.IncidentInvestigationNoteRepository;
import com.dataleaksentinel.repository.SecurityIncidentRepository;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
public class IncidentInvestigationNoteService {

    private final IncidentInvestigationNoteRepository noteRepository;
    private final SecurityIncidentRepository incidentRepository;

    public IncidentInvestigationNoteService(
            IncidentInvestigationNoteRepository noteRepository,
            SecurityIncidentRepository incidentRepository) {

        this.noteRepository = noteRepository;
        this.incidentRepository = incidentRepository;
    }

    @Transactional
    public InvestigationNoteResponse addNote(
            Long incidentId,
            CreateInvestigationNoteRequest request) {

        SecurityIncident incident = incidentRepository.findById(incidentId)
                .orElseThrow(() ->
                        new RuntimeException(
                                "Incident not found with ID: " + incidentId));

        IncidentInvestigationNote note =
                new IncidentInvestigationNote();

        note.setIncident(incident);
        note.setNote(request.note().trim());
        note.setCreatedBy(request.createdBy().trim());

        IncidentInvestigationNote savedNote =
                noteRepository.save(note);

        return convertToResponse(savedNote);
    }

    @Transactional(readOnly = true)
    public List<InvestigationNoteResponse> getNotes(Long incidentId) {

        if (!incidentRepository.existsById(incidentId)) {
            throw new RuntimeException(
                    "Incident not found with ID: " + incidentId);
        }

        return noteRepository
                .findByIncidentIdOrderByCreatedAtDesc(incidentId)
                .stream()
                .map(this::convertToResponse)
                .toList();
    }

    private InvestigationNoteResponse convertToResponse(
            IncidentInvestigationNote note) {

        return new InvestigationNoteResponse(
                note.getId(),
                note.getIncident().getId(),
                note.getNote(),
                note.getCreatedBy(),
                note.getCreatedAt()
        );
    }
}
