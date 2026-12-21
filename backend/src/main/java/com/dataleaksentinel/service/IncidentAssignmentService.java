package com.dataleaksentinel.service;

import com.dataleaksentinel.dto.CreateIncidentAssignmentRequest;
import com.dataleaksentinel.dto.IncidentAssignmentResponse;
import com.dataleaksentinel.entity.IncidentAssignment;
import com.dataleaksentinel.entity.SecurityIncident;
import com.dataleaksentinel.repository.IncidentAssignmentRepository;
import com.dataleaksentinel.repository.SecurityIncidentRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import java.util.List;

@Service
public class IncidentAssignmentService {

    private final IncidentAssignmentRepository assignmentRepository;
    private final SecurityIncidentRepository incidentRepository;

    public IncidentAssignmentService(
            IncidentAssignmentRepository assignmentRepository,
            SecurityIncidentRepository incidentRepository) {

        this.assignmentRepository = assignmentRepository;
        this.incidentRepository = incidentRepository;
    }

    @Transactional
    public IncidentAssignmentResponse assignIncident(
            Long incidentId,
            CreateIncidentAssignmentRequest request) {

        SecurityIncident incident = incidentRepository.findById(incidentId)
                .orElseThrow(() ->
                        new RuntimeException(
                                "Incident not found with ID: " + incidentId));

        String assignedTo = request.assignedTo().trim();

        List<IncidentAssignment> history =
                assignmentRepository
                        .findByIncidentIdOrderByAssignedAtDesc(incidentId);

        if (!history.isEmpty()
                && history.get(0).getAssignedTo()
                        .equalsIgnoreCase(assignedTo)) {

            throw new IllegalStateException(
                    "Incident is already assigned to this analyst.");
        }

        IncidentAssignment assignment = new IncidentAssignment();

        assignment.setIncident(incident);
        assignment.setAssignedTo(assignedTo);
        assignment.setAssignedBy(request.assignedBy().trim());

        assignment.setAssignmentNote(
                request.assignmentNote() == null
                        ? null
                        : request.assignmentNote().trim());

        IncidentAssignment savedAssignment =
                assignmentRepository.save(assignment);

        return convertToResponse(savedAssignment);
    }

    @Transactional(readOnly = true)
    public List<IncidentAssignmentResponse> getAssignmentHistory(
            Long incidentId) {

        if (!incidentRepository.existsById(incidentId)) {
            throw new RuntimeException(
                    "Incident not found with ID: " + incidentId);
        }

        return assignmentRepository
                .findByIncidentIdOrderByAssignedAtDesc(incidentId)
                .stream()
                .map(this::convertToResponse)
                .toList();
    }

    @Transactional(readOnly = true)
    public List<IncidentAssignmentResponse> getAssignmentsByAnalyst(
            String analyst) {

        if (analyst == null || analyst.isBlank()) {
            throw new IllegalArgumentException(
                    "Analyst identity is required");
        }

        return assignmentRepository
                .findByAssignedToOrderByAssignedAtDesc(analyst.trim())
                .stream()
                .map(this::convertToResponse)
                .toList();
    }

    private IncidentAssignmentResponse convertToResponse(
            IncidentAssignment assignment) {

        return new IncidentAssignmentResponse(
                assignment.getId(),
                assignment.getIncident().getId(),
                assignment.getAssignedTo(),
                assignment.getAssignedBy(),
                assignment.getAssignmentNote(),
                assignment.getAssignedAt()
        );
    }
}
