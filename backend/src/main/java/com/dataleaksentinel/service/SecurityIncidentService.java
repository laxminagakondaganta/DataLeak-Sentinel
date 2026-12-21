
package com.dataleaksentinel.service;

import com.dataleaksentinel.dto.IncidentStatusHistoryResponse;
import com.dataleaksentinel.entity.SecurityIncident;
import com.dataleaksentinel.entity.IncidentSeverity;
import com.dataleaksentinel.entity.IncidentStatus;
import com.dataleaksentinel.entity.IncidentStatusHistory;

import com.dataleaksentinel.repository.SecurityIncidentRepository;
import com.dataleaksentinel.repository.IncidentStatusHistoryRepository;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
public class SecurityIncidentService {

    private final SecurityIncidentRepository repository;
    private final IncidentStatusHistoryRepository historyRepository;

    public SecurityIncidentService(
            SecurityIncidentRepository repository,
            IncidentStatusHistoryRepository historyRepository) {

        this.repository = repository;
        this.historyRepository = historyRepository;
    }

    public SecurityIncident createIncident(SecurityIncident incident) {
        return repository.save(incident);
    }

    public List<SecurityIncident> getAllIncidents() {
        return repository.findAll();
    }

    public SecurityIncident getIncidentById(Long id) {
        return repository.findById(id)
                .orElseThrow(() ->
                        new RuntimeException(
                                "Incident not found with ID: " + id));
    }

    public List<SecurityIncident> getIncidentsByUsername(String username) {
        return repository.findByUsername(username);
    }

    public List<SecurityIncident> getIncidentsBySeverity(
            IncidentSeverity severity) {
        return repository.findBySeverity(severity);
    }

    public List<SecurityIncident> getIncidentsByStatus(
            IncidentStatus status) {
        return repository.findByStatus(status);
    }

    @Transactional
    public SecurityIncident updateIncidentStatus(
            Long id,
            IncidentStatus newStatus,
            String changedBy) {

        if (changedBy == null || changedBy.isBlank()) {
            throw new IllegalArgumentException(
                    "Analyst identity is required");
        }

        if (changedBy.length() > 100) {
            throw new IllegalArgumentException(
                    "Analyst identity cannot exceed 100 characters");
        }

        SecurityIncident incident = getIncidentById(id);
        IncidentStatus previousStatus = incident.getStatus();

        if (previousStatus == newStatus) {
            return incident;
        }

        incident.setStatus(newStatus);
        SecurityIncident updatedIncident = repository.save(incident);

        IncidentStatusHistory history = new IncidentStatusHistory();
        history.setIncident(updatedIncident);
        history.setPreviousStatus(previousStatus);
        history.setNewStatus(newStatus);
        history.setChangedBy(changedBy);
        history.setAction("STATUS_UPDATED");

        historyRepository.save(history);

        return updatedIncident;
    }

    @Transactional(readOnly = true)
    public List<IncidentStatusHistoryResponse> getStatusHistory(Long incidentId) {
        getIncidentById(incidentId);

        List<IncidentStatusHistory> historyRecords =
                historyRepository.findByIncidentIdOrderByChangedAtDesc(
                        incidentId);

        return historyRecords.stream()
                .map(history -> new IncidentStatusHistoryResponse(
                        history.getId(),
                        history.getIncident().getId(),
                        history.getPreviousStatus(),
                        history.getNewStatus(),
                        history.getChangedBy(),
                        history.getAction(),
                        history.getChangedAt()
                ))
                .toList();
    }

    public long getIncidentCount() {
        return repository.count();
    }

    public long getIncidentCountBySeverity(IncidentSeverity severity) {
        return repository.countBySeverity(severity);
    }

    public long getIncidentCountByStatus(IncidentStatus status) {
        return repository.countByStatus(status);
    }
}
