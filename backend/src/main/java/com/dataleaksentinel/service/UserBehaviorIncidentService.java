
package com.dataleaksentinel.service;

import com.dataleaksentinel.entity.IncidentSeverity;
import com.dataleaksentinel.entity.IncidentStatus;
import com.dataleaksentinel.entity.SecurityIncident;
import com.dataleaksentinel.repository.SecurityIncidentRepository;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
public class UserBehaviorIncidentService {

    private final UserBehaviorDetectionService detectionService;
    private final SecurityIncidentRepository incidentRepository;
    private final IncidentEvidenceService evidenceService;

    public UserBehaviorIncidentService(
            UserBehaviorDetectionService detectionService,
            SecurityIncidentRepository incidentRepository,
            IncidentEvidenceService evidenceService) {

        this.detectionService = detectionService;
        this.incidentRepository = incidentRepository;
        this.evidenceService = evidenceService;
    }

    @Transactional
    public Map<String, Object> generateIncidents(int windowMinutes) {

        Map<String, Object> detectionResult =
                detectionService.detectUnusualBehavior(windowMinutes);

        List<?> findings =
                (List<?>) detectionResult.get("findings");

        List<Map<String, Object>> incidentResults =
                new ArrayList<>();

        int incidentsCreated = 0;
        int incidentsAlreadyExisting = 0;

        for (Object findingObject : findings) {

            if (!(findingObject instanceof Map<?, ?> finding)) {
                throw new IllegalStateException(
                        "Invalid UBA finding returned by detection service");
            }

            String ruleId = requiredText(finding, "ruleId");
            String ruleName = requiredText(finding, "ruleName");
            String username = requiredText(finding, "username");
            String hostname = requiredText(finding, "hostname");
            String severityText = requiredText(finding, "severity");
            String explanation = requiredText(finding, "explanation");

            List<Long> relatedEventIds =
                    extractEventIds(finding.get("relatedEventIds"));

            if (relatedEventIds.isEmpty()) {
                throw new IllegalStateException(
                        "UBA finding has no related event IDs: " + ruleId);
            }

            int riskScore = calculateRiskScore(ruleId);

            String fingerprint = generateFingerprint(
                    ruleId,
                    username,
                    hostname,
                    relatedEventIds);

            var existingIncident =
                    incidentRepository.findByDetectionFingerprint(fingerprint);

            if (existingIncident.isPresent()) {

                SecurityIncident incident = existingIncident.get();

                incidentsAlreadyExisting++;

                incidentResults.add(buildResult(
                        incident,
                        ruleId,
                        relatedEventIds.size(),
                        0,
                        true));

                continue;
            }

            SecurityIncident incident = new SecurityIncident();

            incident.setTitle(ruleName);

            incident.setDescription(
                    "Automatically generated User Behavior Analytics incident.\n"
                    + "Detection Rule: " + ruleId + "\n"
                    + "Finding: " + explanation + "\n"
                    + "Risk Score: " + riskScore + "/100\n"
                    + "Risk Calculation: " + getRiskExplanation(ruleId) + "\n"
                    + "Related Events: " + relatedEventIds.size() + "\n"
                    + "Note: This behaviour requires investigation and "
                    + "does not independently prove malicious activity "
                    + "or data exfiltration."
            );

            incident.setUsername(username);
            incident.setHostname(hostname);
            incident.setSeverity(
                    IncidentSeverity.valueOf(severityText));
            incident.setStatus(IncidentStatus.OPEN);
            incident.setRiskScore(riskScore);
            incident.setDetectionFingerprint(fingerprint);

            SecurityIncident savedIncident =
                    incidentRepository.saveAndFlush(incident);

            Map<String, Object> evidenceResult =
                    evidenceService.attachEventsToIncident(
                            savedIncident.getId(),
                            relatedEventIds);

            List<?> missingEventIds =
                    (List<?>) evidenceResult.get("missingEventIds");

            if (missingEventIds != null && !missingEventIds.isEmpty()) {
                throw new IllegalStateException(
                        "Some related events could not be attached: "
                                + missingEventIds);
            }

            int evidenceCreated =
                    ((Number) evidenceResult.get("evidenceCreated")).intValue();

            incidentsCreated++;

            incidentResults.add(buildResult(
                    savedIncident,
                    ruleId,
                    relatedEventIds.size(),
                    evidenceCreated,
                    false));
        }


        Map<String, Object> response = new LinkedHashMap<>();

        response.put("ruleGroup", "USER-BEHAVIOR-ANALYTICS");
        response.put("analysisWindowMinutes", windowMinutes);
        response.put("findingsProcessed", findings.size());
        response.put("incidentsCreated", incidentsCreated);
        response.put("incidentsAlreadyExisting",
                incidentsAlreadyExisting);
        response.put("incidentResults", incidentResults);

        return response;
    }

    private int calculateRiskScore(String ruleId) {

        return switch (ruleId) {
            case "UBA-001" -> 65;
            case "UBA-002" -> 40;
            case "UBA-003" -> 45;
            case "UBA-004" -> 80;

            default -> throw new IllegalArgumentException(
                    "Unknown UBA detection rule: " + ruleId);
        };
    }

    private String getRiskExplanation(String ruleId) {

        return switch (ruleId) {
            case "UBA-001" ->
                    "65 points assigned for excessive unique sensitive-file access.";

            case "UBA-002" ->
                    "40 points assigned for sensitive-file access outside working hours.";

            case "UBA-003" ->
                    "45 points assigned for repeated access to the same sensitive file.";

            case "UBA-004" ->
                    "80 points assigned for combined excessive and after-hours activity.";

            default -> "No risk calculation available.";
        };
    }


    private String generateFingerprint(
            String ruleId,
            String username,
            String hostname,
            List<Long> eventIds) {

        try {
            List<Long> sortedEventIds = new ArrayList<>(eventIds);
            sortedEventIds.sort(Comparator.naturalOrder());

            String canonicalValue =
                    ruleId.toUpperCase()
                    + "|" + username.toLowerCase()
                    + "|" + hostname.toLowerCase()
                    + "|" + sortedEventIds;

            MessageDigest digest =
                    MessageDigest.getInstance("SHA-256");

            byte[] hash = digest.digest(
                    canonicalValue.getBytes(StandardCharsets.UTF_8));

            return HexFormat.of().formatHex(hash);

        } catch (NoSuchAlgorithmException exception) {

            throw new IllegalStateException(
                    "SHA-256 fingerprint generation failed",
                    exception);
        }
    }

    private List<Long> extractEventIds(Object value) {

        if (!(value instanceof List<?> values)) {
            throw new IllegalStateException(
                    "UBA finding does not contain a valid relatedEventIds list");
        }

        Set<Long> uniqueEventIds = new LinkedHashSet<>();

        for (Object item : values) {

            if (!(item instanceof Number number)) {
                throw new IllegalStateException(
                        "Invalid event ID in UBA finding: " + item);
            }

            uniqueEventIds.add(number.longValue());
        }

        return new ArrayList<>(uniqueEventIds);
    }

    private String requiredText(Map<?, ?> finding, String fieldName) {

        Object value = finding.get(fieldName);

        if (value == null || value.toString().isBlank()) {
            throw new IllegalStateException(
                    "Missing required UBA finding field: " + fieldName);
        }

        return value.toString();
    }

    private Map<String, Object> buildResult(
            SecurityIncident incident,
            String ruleId,
            int relatedEventCount,
            int evidenceCreated,
            boolean alreadyExisting) {

        Map<String, Object> result = new LinkedHashMap<>();

        result.put("incidentId", incident.getId());
        result.put("ruleId", ruleId);
        result.put("title", incident.getTitle());
        result.put("username", incident.getUsername());
        result.put("hostname", incident.getHostname());
        result.put("severity", incident.getSeverity());
        result.put("riskScore", incident.getRiskScore());
        result.put("relatedEventCount", relatedEventCount);
        result.put("evidenceCreated", evidenceCreated);
        result.put("alreadyExisting", alreadyExisting);

        return result;
    }
}
