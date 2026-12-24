package com.dataleaksentinel.service;

import com.dataleaksentinel.entity.EventType;
import com.dataleaksentinel.entity.SecurityEvent;
import com.dataleaksentinel.repository.SecurityEventRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalTime;
import java.time.ZoneId;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

@Service
public class UserBehaviorDetectionService {

    private final SecurityEventRepository eventRepository;

    private static final ZoneId ORGANIZATION_TIMEZONE =
            ZoneId.of("Asia/Kolkata");

    private static final LocalTime WORK_START =
            LocalTime.of(9, 0);

    private static final LocalTime WORK_END =
            LocalTime.of(18, 0);

    private static final int EXCESSIVE_UNIQUE_FILES = 15;
    private static final int REPEATED_FILE_ACCESS = 5;

    public UserBehaviorDetectionService(
            SecurityEventRepository eventRepository) {
        this.eventRepository = eventRepository;
    }

    public Map<String, Object> detectUnusualBehavior(
            int windowMinutes) {
        return detectUnusualBehavior(windowMinutes, false);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> detectUnusualBehavior(
            int windowMinutes,
            boolean allTime) {

        Instant endTime;
        Instant startTime;

        List<SecurityEvent> events;

        if (allTime) {

            events = eventRepository
                    .findByEventTypeOrderByEventTimestampAsc(
                            EventType.FILE_ACCESS
                    );

            startTime = events.stream()
                    .map(SecurityEvent::getEventTimestamp)
                    .filter(Objects::nonNull)
                    .min(Instant::compareTo)
                    .orElse(null);

            endTime = events.stream()
                    .map(SecurityEvent::getEventTimestamp)
                    .filter(Objects::nonNull)
                    .max(Instant::compareTo)
                    .orElse(null);

        } else {

            if (windowMinutes < 1 || windowMinutes > 43200) {
                throw new IllegalArgumentException(
                        "Window must be between 1 and 43200 minutes."
                );
            }

            endTime = Instant.now();

            startTime = endTime.minus(
                    windowMinutes,
                    ChronoUnit.MINUTES
            );

            events = eventRepository.findByEventTimestampBetween(
                    startTime,
                    endTime
            );
        }

        Map<String, UserActivity> userActivities =
                new LinkedHashMap<>();

        int evaluatedEvents = 0;

        for (SecurityEvent event : events) {

            if (event.getEventType() != EventType.FILE_ACCESS) {
                continue;
            }

            if (event.getUsername() == null
                    || event.getHostname() == null
                    || event.getObjectName() == null
                    || event.getEventTimestamp() == null
                    || event.getId() == null) {
                continue;
            }

            if (!event.getObjectName()
                    .toLowerCase()
                    .startsWith("c:\\sensitivedata\\")) {
                continue;
            }

            String userKey =
                    event.getUsername()
                            + "@"
                            + event.getHostname();

            UserActivity activity =
                    userActivities.computeIfAbsent(
                            userKey,
                            key -> new UserActivity(
                                    event.getUsername(),
                                    event.getHostname()
                            )
                    );

            activity.addEvent(event);
            evaluatedEvents++;
        }

        List<Map<String, Object>> findings =
                new ArrayList<>();

        for (UserActivity activity : userActivities.values()) {
            findings.addAll(activity.evaluate());
        }

        Map<String, Object> response =
                new LinkedHashMap<>();

        response.put(
                "ruleGroup",
                "USER-BEHAVIOR-ANALYTICS"
        );

        response.put("allTime", allTime);

        response.put(
                "analysisMode",
                allTime ? "ALL_TIME" : "TIME_WINDOW"
        );

        response.put(
                "analysisWindowMinutes",
                allTime ? null : windowMinutes
        );

        response.put("startTime", startTime);
        response.put("endTime", endTime);

        response.put("eventsEvaluated", evaluatedEvents);
        response.put("usersEvaluated", userActivities.size());
        response.put("findingsCount", findings.size());
        response.put("findings", findings);

        return response;
    }

    private static class UserActivity {

        private final String username;
        private final String hostname;

        private final List<Long> allEventIds =
                new ArrayList<>();

        private final List<Long> afterHoursEventIds =
                new ArrayList<>();

        private final Map<String, List<Long>> fileAccessEventIds =
                new LinkedHashMap<>();

        private int totalFileAccesses;
        private int afterHoursAccesses;

        private UserActivity(
                String username,
                String hostname) {

            this.username = username;
            this.hostname = hostname;
        }

        private void addEvent(SecurityEvent event) {

            totalFileAccesses++;

            Long eventId = event.getId();

            allEventIds.add(eventId);

            String filePath =
                    event.getObjectName().toLowerCase();

            fileAccessEventIds
                    .computeIfAbsent(
                            filePath,
                            key -> new ArrayList<>()
                    )
                    .add(eventId);

            LocalTime accessTime = event.getEventTimestamp()
                    .atZone(ORGANIZATION_TIMEZONE)
                    .toLocalTime();

            boolean outsideWorkingHours =
                    accessTime.isBefore(WORK_START)
                            || !accessTime.isBefore(WORK_END);

            if (outsideWorkingHours) {

                afterHoursAccesses++;

                afterHoursEventIds.add(eventId);
            }
        }

        private List<Map<String, Object>> evaluate() {

            List<Map<String, Object>> userFindings =
                    new ArrayList<>();

            int uniqueFiles = fileAccessEventIds.size();

            List<Long> repeatedFileEventIds =
                    new ArrayList<>();

            int highestRepeatedAccess = 0;

            for (List<Long> eventIds :
                    fileAccessEventIds.values()) {

                if (eventIds.size() > highestRepeatedAccess) {

                    highestRepeatedAccess = eventIds.size();

                    repeatedFileEventIds =
                            new ArrayList<>(eventIds);
                }
            }

            boolean excessiveAccess =
                    uniqueFiles >= EXCESSIVE_UNIQUE_FILES;

            boolean afterHoursActivity =
                    afterHoursAccesses > 0;

            boolean repeatedAccess =
                    highestRepeatedAccess >= REPEATED_FILE_ACCESS;

            if (excessiveAccess) {

                userFindings.add(createFinding(
                        "UBA-001",
                        "Excessive Sensitive File Access",
                        "HIGH",
                        "The user accessed "
                                + uniqueFiles
                                + " different sensitive files "
                                + "in the selected analysis period.",
                        allEventIds
                ));
            }

            if (afterHoursActivity) {

                userFindings.add(createFinding(
                        "UBA-002",
                        "After-Hours Sensitive File Access",
                        "MEDIUM",
                        afterHoursAccesses
                                + " sensitive-file access events occurred "
                                + "outside configured working hours.",
                        afterHoursEventIds
                ));
            }

            if (repeatedAccess) {

                userFindings.add(createFinding(
                        "UBA-003",
                        "Repeated Sensitive File Access",
                        "MEDIUM",
                        "The same sensitive file was accessed "
                                + highestRepeatedAccess
                                + " times in the selected analysis period.",
                        repeatedFileEventIds
                ));
            }

            if (excessiveAccess && afterHoursActivity) {

                userFindings.add(createFinding(
                        "UBA-004",
                        "Combined Suspicious User Behaviour",
                        "HIGH",
                        "Excessive sensitive-file access and "
                                + "after-hours activity occurred "
                                + "in the selected analysis period.",
                        allEventIds
                ));
            }

            return userFindings;
        }

        private Map<String, Object> createFinding(
                String ruleId,
                String ruleName,
                String severity,
                String explanation,
                List<Long> relatedEventIds) {

            Map<String, Object> finding =
                    new LinkedHashMap<>();

            finding.put("ruleId", ruleId);
            finding.put("ruleName", ruleName);
            finding.put("username", username);
            finding.put("hostname", hostname);
            finding.put("severity", severity);

            finding.put(
                    "totalFileAccesses",
                    totalFileAccesses
            );

            finding.put(
                    "uniqueFilesAccessed",
                    fileAccessEventIds.size()
            );

            finding.put(
                    "afterHoursAccesses",
                    afterHoursAccesses
            );

            finding.put("explanation", explanation);

            finding.put(
                    "relatedEventIds",
                    new ArrayList<>(relatedEventIds)
            );

            finding.put("requiresInvestigation", true);

            return finding;
        }
    }
}
