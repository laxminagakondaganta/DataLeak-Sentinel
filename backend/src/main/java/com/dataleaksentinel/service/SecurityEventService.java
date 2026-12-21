package com.dataleaksentinel.service;

import com.dataleaksentinel.entity.EventType;
import com.dataleaksentinel.entity.SecurityEvent;
import com.dataleaksentinel.repository.SecurityEventRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Service
public class SecurityEventService {

    private final SecurityEventRepository eventRepository;
    private final SplunkGateway splunkService;
    private final SplunkEventParser eventParser;

    public SecurityEventService(
            SecurityEventRepository eventRepository,
            SplunkGateway splunkService,
            SplunkEventParser eventParser
    ) {
        this.eventRepository = eventRepository;
        this.splunkService = splunkService;
        this.eventParser = eventParser;
    }

    public SecurityEvent saveEvent(SecurityEvent event) {
        return eventRepository.save(event);
    }

    public List<SecurityEvent> getAllEvents() {
        return eventRepository.findAll();
    }

    public long getEventCount() {
        return eventRepository.count();
    }

    @Transactional
    public Map<String, Integer> ingestSplunkEvents(int limit)
            throws Exception {

        if (limit < 1 || limit > 500) {
            throw new IllegalArgumentException(
                    "Limit must be between 1 and 500"
            );
        }

        String rawResponse =
                splunkService.searchSecurityEvents(limit);

        List<ParsedWindowsEvent> parsedEvents =
                eventParser.parseEvents(rawResponse);

        int inserted = 0;
        int duplicates = 0;
        int skipped = 0;

        for (ParsedWindowsEvent parsed : parsedEvents) {

            if (parsed.hostname() == null
                    || parsed.eventSource() == null
                    || parsed.eventRecordId() == null
                    || parsed.eventRecordId().isBlank()) {

                skipped++;
                continue;
            }

            if (!"4663".equals(parsed.eventId())) {
                skipped++;
                continue;
            }

            boolean alreadyExists =
                    eventRepository
                            .existsByHostnameAndEventSourceAndEventRecordId(
                                    parsed.hostname(),
                                    parsed.eventSource(),
                                    parsed.eventRecordId()
                            );

            if (alreadyExists) {
                duplicates++;
                continue;
            }

            SecurityEvent event = new SecurityEvent();

            event.setUsername(parsed.username());
            event.setHostname(parsed.hostname());
            event.setEventSource(parsed.eventSource());
            event.setEventTimestamp(parsed.eventTimestamp());

            event.setEventRecordId(parsed.eventRecordId());
            event.setObjectName(parsed.objectName());
            event.setProcessName(parsed.processName());
            event.setAccessMask(parsed.accessMask());
            event.setAccessType(parsed.accessType());
            event.setRawEvent(parsed.rawEvent());

            event.setEventType(EventType.FILE_ACCESS);

            eventRepository.save(event);

            inserted++;
        }

        Map<String, Integer> result = new HashMap<>();

        result.put("fetched", parsedEvents.size());
        result.put("inserted", inserted);
        result.put("duplicates", duplicates);
        result.put("skipped", skipped);

        return result;
    }
}
