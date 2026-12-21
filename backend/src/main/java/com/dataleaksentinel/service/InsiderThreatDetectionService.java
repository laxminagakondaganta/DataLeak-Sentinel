package com.dataleaksentinel.service;

import com.dataleaksentinel.entity.EventType;
import com.dataleaksentinel.entity.IncidentEvidence;
import com.dataleaksentinel.entity.IncidentSeverity;
import com.dataleaksentinel.entity.IncidentStatus;
import com.dataleaksentinel.entity.SecurityEvent;
import com.dataleaksentinel.entity.SecurityIncident;
import com.dataleaksentinel.repository.IncidentEvidenceRepository;
import com.dataleaksentinel.repository.SecurityEventRepository;
import com.dataleaksentinel.repository.SecurityIncidentRepository;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

@Service
public class InsiderThreatDetectionService {

    private static final int FILE_ACCESS_THRESHOLD = 3;
    private static final String SENSITIVE_DIRECTORY = "C:\\SensitiveData\\";
    private static final String RULE_ID =
            "INSIDER-BULK-SENSITIVE-FILE-ACCESS";

    private static final long NETWORK_DATA_THRESHOLD =
            10L * 1024 * 1024;

    private static final int NETWORK_DESTINATION_THRESHOLD = 20;

    private final SecurityEventRepository eventRepository;
    private final SecurityIncidentRepository incidentRepository;
    private final IncidentEvidenceRepository evidenceRepository;
    private final SplunkGateway splunkService;
    private final ObjectMapper objectMapper;

    public InsiderThreatDetectionService(
            SecurityEventRepository eventRepository,
            SecurityIncidentRepository incidentRepository,
            IncidentEvidenceRepository evidenceRepository,
            SplunkGateway splunkService,
            ObjectMapper objectMapper) {

        this.eventRepository = eventRepository;
        this.incidentRepository = incidentRepository;
        this.evidenceRepository = evidenceRepository;
        this.splunkService = splunkService;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public Map<String, Object> detectBulkSensitiveFileAccess(
            int windowMinutes) {

        if (windowMinutes < 1 || windowMinutes > 1440) {
            throw new IllegalArgumentException(
                    "Window must be between 1 and 1440 minutes");
        }

        Instant endTime = Instant.now();
        Instant startTime =
                endTime.minusSeconds(windowMinutes * 60L);

        List<SecurityEvent> recentEvents =
                eventRepository.findByEventTimestampBetween(
                        startTime, endTime);

        Map<String, List<SecurityEvent>> employeeActivity =
                new HashMap<>();

        for (SecurityEvent event : recentEvents) {

            if (event.getEventType() != EventType.FILE_ACCESS) {
                continue;
            }

            if (event.getUsername() == null
                    || event.getHostname() == null
                    || event.getObjectName() == null) {
                continue;
            }

            if (!isSensitiveFile(event.getObjectName())) {
                continue;
            }

            String employeeKey =
                    event.getUsername() + "|" + event.getHostname();

            employeeActivity.computeIfAbsent(
                    employeeKey,
                    key -> new ArrayList<>()
            ).add(event);
        }

        int incidentsCreated = 0;
        int incidentsAlreadyExisting = 0;
        int employeesEvaluated = 0;

        List<Map<String, Object>> detections =
                new ArrayList<>();

        for (List<SecurityEvent> employeeEvents
                : employeeActivity.values()) {

            employeesEvaluated++;

            SecurityEvent firstEvent = employeeEvents.get(0);

            String username = firstEvent.getUsername();
            String hostname = firstEvent.getHostname();

            Set<String> uniqueFiles = new HashSet<>();

            for (SecurityEvent event : employeeEvents) {
                uniqueFiles.add(
                        event.getObjectName().toLowerCase());
            }

            int uniqueFileCount = uniqueFiles.size();

            if (uniqueFileCount < FILE_ACCESS_THRESHOLD) {
                continue;
            }

            int riskScore =
                    calculateRiskScore(uniqueFileCount);

            IncidentSeverity severity =
                    determineSeverity(riskScore);

            String incidentTitle =
                    "Bulk Sensitive File Access Detected";

            if (incidentAlreadyExists(
                    username,
                    hostname,
                    incidentTitle,
                    startTime)) {

                incidentsAlreadyExisting++;
                continue;
            }

            SecurityIncident incident = new SecurityIncident();

            incident.setTitle(incidentTitle);

            incident.setDescription(
                    "Detection rule: " + RULE_ID
                    + ". Employee " + username
                    + " accessed " + uniqueFileCount
                    + " distinct files inside "
                    + SENSITIVE_DIRECTORY
                    + " within " + windowMinutes + " minutes. "
                    + "This activity requires investigation. "
                    + "File access alone does not prove data exfiltration."
            );

            incident.setUsername(username);
            incident.setHostname(hostname);
            incident.setSeverity(severity);
            incident.setStatus(IncidentStatus.OPEN);
            incident.setRiskScore(riskScore);

            SecurityIncident savedIncident =
                    incidentRepository.save(incident);

            int evidenceCount =
                    attachEvidence(savedIncident, employeeEvents);

            incidentsCreated++;

            Map<String, Object> detection =
                    new LinkedHashMap<>();

            detection.put("ruleId", RULE_ID);
            detection.put("incidentId", savedIncident.getId());
            detection.put("username", username);
            detection.put("hostname", hostname);
            detection.put("filesAccessed", uniqueFileCount);
            detection.put("evidenceRecords", evidenceCount);
            detection.put("riskScore", riskScore);
            detection.put("severity", severity);
            detection.put("windowMinutes", windowMinutes);
            detection.put("accessedFiles", uniqueFiles);

            detections.add(detection);
        }

        Map<String, Object> response =
                new LinkedHashMap<>();

        response.put("ruleId", RULE_ID);
        response.put("windowMinutes", windowMinutes);
        response.put("eventsEvaluated", recentEvents.size());
        response.put("employeesEvaluated", employeesEvaluated);
        response.put("incidentsCreated", incidentsCreated);
        response.put(
                "incidentsAlreadyExisting",
                incidentsAlreadyExisting);
        response.put("detections", detections);

        return response;
    }

    @Transactional
    public Map<String, Object> detectNetworkAnomalies(
            int limit) throws Exception {

        if (limit < 1 || limit > 500) {
            throw new IllegalArgumentException(
                    "Limit must be between 1 and 500");
        }

        String rawResponse =
                splunkService.searchNetworkConnections(limit);

        Map<String, NetworkActivity> activities =
                new HashMap<>();

        int eventsEvaluated = 0;
        int networkEventsSaved = 0;
        int duplicateNetworkEvents = 0;

        for (String line : rawResponse.split("\\R")) {

            if (line == null || line.isBlank()) {
                continue;
            }

            JsonNode root = objectMapper.readTree(line);
            JsonNode result = root.path("result");

            if (result.isMissingNode() || result.isNull()) {
                continue;
            }

            String sourceIp =
                    result.path("orig_h").asText("");

            String destinationIp =
                    result.path("resp_h").asText("");

            if (sourceIp.isBlank()
                    || destinationIp.isBlank()) {
                continue;
            }

            String timestamp =
                    result.path("_time").asText("");

            long sourceBytes =
                    parseLong(result.path("orig_bytes").asText("0"));

            long destinationBytes =
                    parseLong(result.path("resp_bytes").asText("0"));

            NetworkEventResult savedResult =
                    saveZeekConnection(result);

            if (savedResult.event() == null) {
                continue;
            }

            if (savedResult.created()) {
                networkEventsSaved++;
            } else {
                duplicateNetworkEvents++;
            }

            NetworkActivity activity =
                    activities.computeIfAbsent(
                            sourceIp,
                            key -> new NetworkActivity());

            activity.sourceIp = sourceIp;

            activity.totalSourceBytes +=
                    Math.max(0, sourceBytes);

            activity.totalDestinationBytes +=
                    Math.max(0, destinationBytes);

            activity.connectionCount++;

            if (!destinationIp.isBlank()) {
                activity.destinations.add(destinationIp);
            }

            if (!timestamp.isBlank()) {
                activity.latestTimestamp = timestamp;
            }

            activity.securityEvents.add(savedResult.event());

            Map<String, Object> connection =
                    new LinkedHashMap<>();

            connection.put("timestamp", timestamp);
            connection.put("sourceIp", sourceIp);
            connection.put(
                    "sourcePort",
                    result.path("orig_p").asText(""));
            connection.put("destinationIp", destinationIp);
            connection.put(
                    "destinationPort",
                    result.path("resp_p").asText(""));
            connection.put(
                    "protocol",
                    result.path("proto").asText(""));
            connection.put(
                    "service",
                    result.path("service").asText(""));
            connection.put("sourceBytes", sourceBytes);
            connection.put("destinationBytes", destinationBytes);
            connection.put(
                    "connectionState",
                    result.path("conn_state").asText(""));

            activity.connections.add(connection);

            eventsEvaluated++;
        }

        int incidentsCreated = 0;
        int incidentsAlreadyExisting = 0;

        List<Map<String, Object>> detections =
                new ArrayList<>();

        for (NetworkActivity activity : activities.values()) {

            List<String> triggeredRules =
                    new ArrayList<>();

            if (activity.totalSourceBytes
                    >= NETWORK_DATA_THRESHOLD) {
                triggeredRules.add("NET-001");
            }

            if (activity.destinations.size()
                    >= NETWORK_DESTINATION_THRESHOLD) {
                triggeredRules.add("NET-002");
            }

            for (String ruleId : triggeredRules) {

                int riskScore =
                        ruleId.equals("NET-001") ? 75 : 65;

                IncidentSeverity severity =
                        determineSeverity(riskScore);

                String title =
                        ruleId.equals("NET-001")
                        ? "High Network Data Transfer Detected"
                        : "High Network Destination Diversity Detected";

                String fingerprint =
                        createNetworkFingerprint(
                                ruleId,
                                activity.sourceIp,
                                activity.latestTimestamp);

                if (incidentRepository
                        .existsByDetectionFingerprint(fingerprint)) {

                    incidentsAlreadyExisting++;
                    continue;
                }

                String description =
                        "Detection rule: " + ruleId
                        + ". Zeek network telemetry identified source IP "
                        + activity.sourceIp
                        + ". Connections evaluated: "
                        + activity.connectionCount
                        + ". Unique destinations: "
                        + activity.destinations.size()
                        + ". Source-to-destination bytes: "
                        + activity.totalSourceBytes
                        + ". Destination-to-source bytes: "
                        + activity.totalDestinationBytes
                        + ". Latest observed event: "
                        + activity.latestTimestamp
                        + ". This activity requires analyst investigation. "
                        + "Network volume or destination diversity alone "
                        + "does not prove data exfiltration.";

                SecurityIncident incident =
                        new SecurityIncident();

                incident.setTitle(title);
                incident.setDescription(description);
                incident.setUsername(
                        "network:" + activity.sourceIp);
                incident.setHostname("Zeek");
                incident.setSeverity(severity);
                incident.setStatus(IncidentStatus.OPEN);
                incident.setRiskScore(riskScore);
                incident.setDetectionFingerprint(fingerprint);

                SecurityIncident savedIncident =
                        incidentRepository.save(incident);

                int evidenceCount =
                        attachNetworkEvidence(
                                savedIncident,
                                activity.securityEvents);

                incidentsCreated++;

                Map<String, Object> detection =
                        new LinkedHashMap<>();

                detection.put("ruleId", ruleId);
                detection.put("incidentId", savedIncident.getId());
                detection.put("sourceIp", activity.sourceIp);
                detection.put(
                        "connectionCount",
                        activity.connectionCount);
                detection.put(
                        "uniqueDestinations",
                        activity.destinations.size());
                detection.put(
                        "sourceBytes",
                        activity.totalSourceBytes);
                detection.put(
                        "destinationBytes",
                        activity.totalDestinationBytes);
                detection.put("riskScore", riskScore);
                detection.put("severity", severity);
                detection.put("evidenceRecords", evidenceCount);
                detection.put("destinations", activity.destinations);
                detection.put(
                        "sampleConnections",
                        activity.connections.stream()
                                .limit(5)
                                .toList());

                detections.add(detection);
            }
        }

        Map<String, Object> response =
                new LinkedHashMap<>();

        response.put(
                "ruleGroup",
                "NETWORK-ANOMALY-DETECTION");
        response.put("eventsEvaluated", eventsEvaluated);
        response.put("networkEventsSaved", networkEventsSaved);
        response.put(
                "duplicateNetworkEvents",
                duplicateNetworkEvents);
        response.put("sourcesEvaluated", activities.size());
        response.put("incidentsCreated", incidentsCreated);
        response.put(
                "incidentsAlreadyExisting",
                incidentsAlreadyExisting);
        response.put("detections", detections);

        return response;
    }

    private NetworkEventResult saveZeekConnection(
            JsonNode result) throws Exception {

        String sourceIp =
                result.path("orig_h").asText("");

        String destinationIp =
                result.path("resp_h").asText("");

        String uid =
                result.path("uid").asText("");

        String timestamp =
                result.path("_time").asText("");

        String recordId;

        if (!uid.isBlank()) {
            recordId = uid;
        } else {
            recordId = sourceIp + "|"
                    + destinationIp + "|"
                    + result.path("orig_p").asText("") + "|"
                    + result.path("resp_p").asText("") + "|"
                    + timestamp;
        }

        String eventSource = "zeek:conn";

        var existingEvent =
                eventRepository
                        .findByHostnameAndEventSourceAndEventRecordId(
                                "Zeek",
                                eventSource,
                                recordId);

        if (existingEvent.isPresent()) {
            return new NetworkEventResult(
                    existingEvent.get(), false);
        }

        Instant eventTime =
                parseEventTimestamp(timestamp);

        SecurityEvent event =
                new SecurityEvent();

        event.setUsername("network:" + sourceIp);
        event.setHostname("Zeek");
        event.setEventType(EventType.NETWORK_CONNECTION);
        event.setEventSource(eventSource);
        event.setEventRecordId(recordId);
        event.setEventTimestamp(eventTime);

        event.setObjectName(destinationIp);

        event.setProcessName(
                result.path("service").asText(""));

        event.setAccessType(
                result.path("proto").asText(""));

        event.setRawEvent(result.toString());

        SecurityEvent savedEvent =
                eventRepository.save(event);

        return new NetworkEventResult(savedEvent, true);
    }

    private Instant parseEventTimestamp(String timestamp) {
        if (timestamp == null || timestamp.isBlank()) {
            throw new IllegalArgumentException(
                    "Zeek event timestamp is missing"
            );
        }
        try {
            return Instant.parse(timestamp);
        } catch (Exception ignored) {

        }
        try {
            return OffsetDateTime.parse(timestamp).toInstant();
        } catch (Exception ignored) {

        }
        DateTimeFormatter formatter = DateTimeFormatter.ofPattern(
                "yyyy-MM-dd HH:mm:ss.SSS 'India Standard Time'"
        );

        try {
            return LocalDateTime.parse(timestamp, formatter)
                    .atZone(ZoneId.of("Asia/Kolkata"))
                    .toInstant();
        } catch (Exception exception) {
            throw new IllegalArgumentException(
                    "Unable to parse Zeek timestamp: " + timestamp,
                    exception
            );
        }
    }

    private int attachNetworkEvidence(
            SecurityIncident incident,
            List<SecurityEvent> networkEvents) {

        int evidenceCreated = 0;

        for (SecurityEvent event : networkEvents) {

            if (event == null) {
                continue;
            }

            boolean alreadyAttached =
                    evidenceRepository
                            .existsByIncidentIdAndSecurityEventId(
                                    incident.getId(),
                                    event.getId());

            if (alreadyAttached) {
                continue;
            }

            IncidentEvidence evidence =
                    new IncidentEvidence();

            evidence.setIncident(incident);
            evidence.setSecurityEvent(event);
            evidence.setEvidenceType("NETWORK_CONNECTION");

            evidence.setDescription(
                    "Zeek network connection evidence. "
                    + "Source: " + event.getUsername()
                    + "; Destination: " + event.getObjectName()
                    + "; Protocol: " + event.getAccessType()
                    + "; Service: " + event.getProcessName()
                    + "; Zeek UID: " + event.getEventRecordId());

            evidenceRepository.save(evidence);

            evidenceCreated++;
        }

        return evidenceCreated;
    }

    private long parseLong(String value) {

        try {
            return Long.parseLong(value);
        } catch (NumberFormatException exception) {
            return 0L;
        }
    }

    private String createNetworkFingerprint(
            String ruleId,
            String sourceIp,
            String timestamp) throws Exception {

        String value =
                ruleId + "|" + sourceIp + "|" + timestamp;

        byte[] hash =
                MessageDigest.getInstance("SHA-256")
                        .digest(
                                value.getBytes(StandardCharsets.UTF_8));

        StringBuilder fingerprint =
                new StringBuilder();

        for (byte item : hash) {
            fingerprint.append(
                    String.format("%02x", item));
        }

        return fingerprint.toString();
    }

    private static class NetworkActivity {

        private String sourceIp;
        private String latestTimestamp = "";

        private long totalSourceBytes;
        private long totalDestinationBytes;

        private int connectionCount;

        private final Set<String> destinations =
                new HashSet<>();

        private final List<Map<String, Object>> connections =
                new ArrayList<>();

        private final List<SecurityEvent> securityEvents =
                new ArrayList<>();
    }

    private record NetworkEventResult(
            SecurityEvent event,
            boolean created) {
    }

    private int attachEvidence(
            SecurityIncident incident,
            List<SecurityEvent> triggeringEvents) {

        int evidenceCount = 0;

        for (SecurityEvent event : triggeringEvents) {

            if (evidenceRepository
                    .existsByIncidentIdAndSecurityEventId(
                            incident.getId(),
                            event.getId())) {
                continue;
            }

            IncidentEvidence evidence =
                    new IncidentEvidence();

            evidence.setIncident(incident);
            evidence.setSecurityEvent(event);
            evidence.setEvidenceType("FILE_ACCESS");

            evidence.setDescription(
                    "Windows recorded access to sensitive file: "
                    + event.getObjectName()
                    + ". Process: "
                    + event.getProcessName()
                    + ". Access type: "
                    + event.getAccessType()
                    + ". Original Windows event record: "
                    + event.getEventRecordId());

            evidenceRepository.save(evidence);

            evidenceCount++;
        }

        return evidenceCount;
    }

    private boolean isSensitiveFile(String objectName) {

        return objectName
                .toLowerCase()
                .startsWith(SENSITIVE_DIRECTORY.toLowerCase());
    }

    private int calculateRiskScore(int uniqueFileCount) {

        return Math.min(100, 25 + (uniqueFileCount * 5));
    }

    private IncidentSeverity determineSeverity(int riskScore) {

        if (riskScore >= 80) {
            return IncidentSeverity.CRITICAL;
        }

        if (riskScore >= 60) {
            return IncidentSeverity.HIGH;
        }

        if (riskScore >= 40) {
            return IncidentSeverity.MEDIUM;
        }

        return IncidentSeverity.LOW;
    }

    private boolean incidentAlreadyExists(
            String username,
            String hostname,
            String title,
            Instant startTime) {

        return incidentRepository.findByUsername(username)
                .stream()
                .anyMatch(incident ->
                        title.equals(incident.getTitle())
                        && hostname.equals(incident.getHostname())
                        && incident.getCreatedAt() != null
                        && !incident.getCreatedAt().isBefore(startTime)
                        && (incident.getStatus() == IncidentStatus.OPEN
                        || incident.getStatus()
                                == IncidentStatus.INVESTIGATING));
    }
}
