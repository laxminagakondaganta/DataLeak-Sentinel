package com.dataleaksentinel.service;

import com.dataleaksentinel.entity.EventType;
import com.dataleaksentinel.entity.IncidentEvidence;
import com.dataleaksentinel.entity.SecurityEvent;
import com.dataleaksentinel.entity.SecurityIncident;
import com.dataleaksentinel.repository.IncidentEvidenceRepository;
import com.dataleaksentinel.repository.SecurityEventRepository;
import com.dataleaksentinel.repository.SecurityIncidentRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
public class IncidentEvidenceService {

    private final IncidentEvidenceRepository evidenceRepository;
    private final SecurityIncidentRepository incidentRepository;
    private final SecurityEventRepository eventRepository;
    private final ObjectMapper objectMapper;

    public IncidentEvidenceService(
            IncidentEvidenceRepository evidenceRepository,
            SecurityIncidentRepository incidentRepository,
            SecurityEventRepository eventRepository,
            ObjectMapper objectMapper) {

        this.evidenceRepository = evidenceRepository;
        this.incidentRepository = incidentRepository;
        this.eventRepository = eventRepository;
        this.objectMapper = objectMapper;
    }
    @Transactional(readOnly = true)
    public List<IncidentEvidenceResponse> getEvidenceForIncident(
            Long incidentId) {

        incidentRepository.findById(incidentId)
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.NOT_FOUND,
                        "Incident not found"));

        return evidenceRepository.findByIncidentId(incidentId)
                .stream()
                .map(this::convertToResponse)
                .toList();
    }

    public long getEvidenceCount(Long incidentId) {

        incidentRepository.findById(incidentId)
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.NOT_FOUND,
                        "Incident not found"));

        return evidenceRepository.countByIncidentId(incidentId);
    }

    @Transactional
    public Map<String, Object> attachEventsToIncident(
            Long incidentId,
            List<Long> eventIds) {

        incidentRepository.findById(incidentId)
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.NOT_FOUND,
                        "Incident not found"));

        if (eventIds == null || eventIds.isEmpty()) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "At least one event ID is required");
        }

        Set<Long> requestedEventIds =
                new LinkedHashSet<>(eventIds);

        List<SecurityEvent> matchingEvents =
                eventRepository.findAllById(requestedEventIds);

        Set<Long> foundEventIds = new LinkedHashSet<>();

        int evidenceCreated = 0;
        int evidenceAlreadyPresent = 0;

        for (SecurityEvent event : matchingEvents) {

            foundEventIds.add(event.getId());

            String description =
                    "Security event attached as evidence for an "
                    + "automatically generated User Behaviour Analytics incident. "
                    + "Event ID: " + event.getId()
                    + "; File: " + event.getObjectName()
                    + "; Process: " + event.getProcessName()
                    + "; Access: " + event.getAccessType()
                    + "; Windows Event Record ID: "
                    + event.getEventRecordId();

            int inserted = evidenceRepository.insertEvidenceIfAbsent(
                    incidentId,
                    event.getId(),
                    "UBA_DETECTION",
                    description
            );

            if (inserted == 1) {
                evidenceCreated++;
            } else {
                evidenceAlreadyPresent++;
            }
        }

        List<Long> missingEventIds =
                new ArrayList<>(requestedEventIds);

        missingEventIds.removeAll(foundEventIds);

        return Map.of(
                "incidentId", incidentId,
                "requestedEventIds", requestedEventIds,
                "evidenceCreated", evidenceCreated,
                "evidenceAlreadyPresent", evidenceAlreadyPresent,
                "missingEventIds", missingEventIds
        );
    }

    @Transactional
    public Map<String, Object> backfillEvidence(
            Long incidentId,
            int windowMinutes) {

        if (windowMinutes < 1 || windowMinutes > 1440) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Window must be between 1 and 1440 minutes");
        }

        SecurityIncident incident = incidentRepository.findById(incidentId)
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.NOT_FOUND,
                        "Incident not found"));

        Instant endTime = incident.getCreatedAt();

        Instant startTime = endTime.minus(
                windowMinutes,
                ChronoUnit.MINUTES);
        List<SecurityEvent> existingEvents =
                eventRepository.findByEventTimestampBetween(
                        startTime,
                        endTime);

        int matchingEvents = 0;
        int evidenceCreated = 0;
        int evidenceAlreadyPresent = 0;

        for (SecurityEvent event : existingEvents) {

            if (event.getEventType() != EventType.FILE_ACCESS) {
                continue;
            }

            if (!sameValue(
                    event.getUsername(),
                    incident.getUsername())) {
                continue;
            }

            if (!sameValue(
                    event.getHostname(),
                    incident.getHostname())) {
                continue;
            }

            if (event.getObjectName() == null
                    || !event.getObjectName().toLowerCase()
                    .startsWith("c:\\sensitivedata\\")) {
                continue;
            }

            matchingEvents++;

            String description =
                    "Sensitive file access detected. "
                    + "File: " + event.getObjectName()
                    + "; Process: " + event.getProcessName()
                    + "; Access: " + event.getAccessType()
                    + "; Event Record ID: "
                    + event.getEventRecordId();

            int inserted = evidenceRepository.insertEvidenceIfAbsent(
                    incidentId,
                    event.getId(),
                    "FILE_ACCESS",
                    description
            );

            if (inserted == 1) {
                evidenceCreated++;
            } else {
                evidenceAlreadyPresent++;
            }
        }

        return Map.of(
                "incidentId", incidentId,
                "windowMinutes", windowMinutes,
                "matchingEvents", matchingEvents,
                "evidenceCreated", evidenceCreated,
                "evidenceAlreadyPresent", evidenceAlreadyPresent
        );
    }

    private boolean sameValue(String first, String second) {

        return first != null
                && second != null
                && first.equalsIgnoreCase(second);
    }

    private IncidentEvidenceResponse convertToResponse(
            IncidentEvidence evidence) {

        SecurityEvent event = evidence.getSecurityEvent();

        IncidentEvidenceResponse.NetworkDetails networkDetails =
                extractNetworkDetails(event);

        return new IncidentEvidenceResponse(
                evidence.getId(),
                evidence.getIncident().getId(),
                event.getId(),
                event.getUsername(),
                event.getHostname(),
                event.getEventType().name(),
                event.getEventRecordId(),
                event.getObjectName(),
                event.getProcessName(),
                event.getAccessType(),
                event.getEventTimestamp(),
                evidence.getEvidenceType(),
                evidence.getDescription(),
                evidence.getCollectedAt(),
                networkDetails
        );
    }

    private IncidentEvidenceResponse.NetworkDetails extractNetworkDetails(
            SecurityEvent event) {

        if (event.getEventType() != EventType.NETWORK_CONNECTION) {
            return null;
        }

        String rawEvent = event.getRawEvent();

        if (rawEvent == null || rawEvent.isBlank()) {
            return null;
        }

        try {
            JsonNode root = objectMapper.readTree(rawEvent);

            // Splunk responses may wrap the event inside "result".
            JsonNode result = root.path("result");

            if (result.isMissingNode() || result.isNull()) {
                result = root;
            }

            return new IncidentEvidenceResponse.NetworkDetails(
                    textValue(result, "orig_h"),
                    integerValue(result, "orig_p"),
                    textValue(result, "resp_h"),
                    integerValue(result, "resp_p"),
                    textValue(result, "proto"),
                    textValue(result, "service"),
                    doubleValue(result, "duration"),
                    longValue(result, "orig_bytes"),
                    longValue(result, "resp_bytes"),
                    textValue(result, "conn_state")
            );

        } catch (Exception exception) {

            return null;
        }
    }

    private String textValue(JsonNode node, String field) {

        JsonNode value = node.path(field);

        if (value.isMissingNode() || value.isNull()) {
            return null;
        }

        String text = value.asText();

        if (text.isBlank() || text.equals("-")) {
            return null;
        }

        return text;
    }

    private Integer integerValue(JsonNode node, String field) {

        String value = textValue(node, field);

        if (value == null) {
            return null;
        }

        try {
            return Integer.valueOf(value);
        } catch (NumberFormatException exception) {
            return null;
        }
    }

    private Long longValue(JsonNode node, String field) {

        String value = textValue(node, field);

        if (value == null) {
            return null;
        }

        try {
            return Long.valueOf(value);
        } catch (NumberFormatException exception) {
            return null;
        }
    }

    private Double doubleValue(JsonNode node, String field) {

        String value = textValue(node, field);

        if (value == null) {
            return null;
        }

        try {
            return Double.valueOf(value);
        } catch (NumberFormatException exception) {
            return null;
        }
    }
}
