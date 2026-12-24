package com.dataleaksentinel.service;

import com.dataleaksentinel.entity.SecurityEvent;
import com.dataleaksentinel.repository.SecurityEventRepository;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import java.util.Comparator;
import java.util.List;

@Service
@Profile("private-cloud")
public class PrivateCloudSplunkService implements SplunkGateway {

    private final SecurityEventRepository eventRepository;
    private final ObjectMapper objectMapper;

    public PrivateCloudSplunkService(
            SecurityEventRepository eventRepository,
            ObjectMapper objectMapper) {

        this.eventRepository = eventRepository;
        this.objectMapper = objectMapper;
    }

    private void validateLimit(int limit) {
        if (limit < 1 || limit > 500) {
            throw new IllegalArgumentException(
                    "Limit must be between 1 and 500");
        }
    }

    private List<SecurityEvent> getLatestEvents(
            String eventType, int limit) {

        validateLimit(limit);

        return eventRepository.findAll()
                .stream()
                .filter(event ->
                        event.getEventType() != null
                        && event.getEventType().name()
                                .equals(eventType))
                .sorted(Comparator.comparing(
                        SecurityEvent::getEventTimestamp,
                        Comparator.nullsLast(
                                Comparator.reverseOrder())))
                .limit(limit)
                .toList();
    }

    @Override
    public String getServerInfo() {
        return """
                {
                  "connected": false,
                  "mode": "PRIVATE_CLOUD_SHOWCASE",
                  "provider": "DataLeak Sentinel",
                  "message": "Displaying historical telemetry from PostgreSQL."
                }
                """;
    }

    @Override
    public String searchSecurityEvents(int limit) {

        List<SecurityEvent> events =
                getLatestEvents("FILE_ACCESS", limit);

        StringBuilder response = new StringBuilder();

        for (SecurityEvent event : events) {

            String rawEvent = event.getRawEvent();

            if (rawEvent == null || rawEvent.isBlank()) {
                continue;
            }

            try {
                ObjectNode root = objectMapper.createObjectNode();
                ObjectNode result = root.putObject("result");

                result.put("_raw", rawEvent);
                result.put("host",
                        event.getHostname() == null
                                ? ""
                                : event.getHostname());

                result.put("source",
                        event.getEventSource() == null
                                ? ""
                                : event.getEventSource());

                response.append(
                        objectMapper.writeValueAsString(root))
                        .append("\n");

            } catch (Exception exception) {
                throw new IllegalStateException(
                        "Failed to serialize Windows security event",
                        exception);
            }
        }

        return response.toString();
    }

    @Override
    public String searchNetworkConnections(int limit) {

        List<SecurityEvent> events =
                getLatestEvents("NETWORK_CONNECTION", limit);

        StringBuilder response = new StringBuilder();

        for (SecurityEvent event : events) {

            String rawEvent = event.getRawEvent();

            if (rawEvent == null || rawEvent.isBlank()) {
                continue;
            }

            try {
                JsonNode networkEvent =
                        objectMapper.readTree(rawEvent);

                if (networkEvent != null
                        && networkEvent.isObject()) {

                    response.append(
                            objectMapper.writeValueAsString(
                                    networkEvent))
                            .append("\n");
                }

            } catch (Exception exception) {
                throw new IllegalStateException(
                        "Failed to parse historical Zeek network event",
                        exception);
            }
        }

        return response.toString();
    }
}
