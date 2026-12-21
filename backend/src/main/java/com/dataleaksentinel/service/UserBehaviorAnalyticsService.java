package com.dataleaksentinel.service;

import com.dataleaksentinel.entity.EventType;
import com.dataleaksentinel.entity.SecurityEvent;
import com.dataleaksentinel.repository.SecurityEventRepository;

import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.LocalTime;
import java.time.ZoneId;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
public class UserBehaviorAnalyticsService {

    private final SecurityEventRepository eventRepository;

    private static final ZoneId ORGANIZATION_TIMEZONE =
            ZoneId.of("Asia/Kolkata");

    private static final LocalTime WORK_START =
            LocalTime.of(9, 0);

    private static final LocalTime WORK_END =
            LocalTime.of(18, 0);

    public UserBehaviorAnalyticsService(
            SecurityEventRepository eventRepository) {

        this.eventRepository = eventRepository;
    }

    public Map<String, Object> analyzeUserActivity(int windowHours) {

        if (windowHours < 1 || windowHours > 8760) {
            throw new IllegalArgumentException(
                    "Window must be between 1 and 8760 hours");
        }

        Instant endTime = Instant.now();
        Instant startTime = endTime.minus(windowHours, ChronoUnit.HOURS);

        List<SecurityEvent> events =
                eventRepository.findByEventTimestampBetween(
                        startTime, endTime);

        Map<String, UserActivitySummary> userSummaries =
                new LinkedHashMap<>();

        int evaluatedEvents = 0;

        for (SecurityEvent event : events) {

            if (event.getEventType() != EventType.FILE_ACCESS) {
                continue;
            }

            if (event.getUsername() == null
                    || event.getHostname() == null
                    || event.getEventTimestamp() == null) {
                continue;
            }

            String userKey =
                    event.getUsername() + "@" + event.getHostname();

            UserActivitySummary summary =
                    userSummaries.computeIfAbsent(
                            userKey,
                            key -> new UserActivitySummary(
                                    event.getUsername(),
                                    event.getHostname()
                            )
                    );

            summary.addEvent(event);
            evaluatedEvents++;
        }

        List<Map<String, Object>> userResults = new ArrayList<>();

        for (UserActivitySummary summary : userSummaries.values()) {
            userResults.add(summary.toResponse());
        }

        Map<String, Object> response = new LinkedHashMap<>();

        response.put("analysisPeriodHours", windowHours);
        response.put("startTime", startTime);
        response.put("endTime", endTime);
        response.put("timezone", ORGANIZATION_TIMEZONE.toString());
        response.put("workingHours", "09:00 to 18:00");
        response.put("eventsEvaluated", evaluatedEvents);
        response.put("usersEvaluated", userResults.size());
        response.put("users", userResults);

        return response;
    }

    private static class UserActivitySummary {

        private final String username;
        private final String hostname;

        private final Set<String> uniqueFiles = new HashSet<>();

        private int totalFileAccesses;
        private int afterHoursAccesses;

        private Instant firstAccess;
        private Instant lastAccess;

        private UserActivitySummary(
                String username, String hostname) {

            this.username = username;
            this.hostname = hostname;
        }

        private void addEvent(SecurityEvent event) {

            totalFileAccesses++;

            if (event.getObjectName() != null) {
                uniqueFiles.add(
                        event.getObjectName().toLowerCase());
            }

            Instant eventTime = event.getEventTimestamp();

            if (firstAccess == null || eventTime.isBefore(firstAccess)) {
                firstAccess = eventTime;
            }

            if (lastAccess == null || eventTime.isAfter(lastAccess)) {
                lastAccess = eventTime;
            }

            LocalTime localTime = eventTime
                    .atZone(ORGANIZATION_TIMEZONE)
                    .toLocalTime();

            boolean outsideWorkingHours =
                    localTime.isBefore(WORK_START)
                    || !localTime.isBefore(WORK_END);

            if (outsideWorkingHours) {
                afterHoursAccesses++;
            }
        }

        private Map<String, Object> toResponse() {

            Map<String, Object> result = new LinkedHashMap<>();

            result.put("username", username);
            result.put("hostname", hostname);
            result.put("totalFileAccesses", totalFileAccesses);
            result.put("uniqueFilesAccessed", uniqueFiles.size());
            result.put("afterHoursAccesses", afterHoursAccesses);
            result.put("firstAccess", firstAccess);
            result.put("lastAccess", lastAccess);

            return result;
        }
    }
}
