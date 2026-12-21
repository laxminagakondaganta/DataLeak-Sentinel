
package com.dataleaksentinel.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import jakarta.validation.constraints.NotBlank;

import java.time.Instant;

@Entity
@Table(
    name = "security_events",
    uniqueConstraints = {
        @UniqueConstraint(
            name = "uk_security_event_source_record",
            columnNames = {
                "hostname",
                "event_source",
                "event_record_id"
            }
        )
    }
)
public class SecurityEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @NotBlank(message = "Username is required")
    @Column(nullable = false)
    private String username;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private EventType eventType;

    private String hostname;

    @Column(name = "event_source")
    private String eventSource;

    private Instant eventTimestamp;

    @Column(name = "event_record_id")
    private String eventRecordId;

    @Column(name = "object_name", length = 2000)
    private String objectName;

    @Column(name = "process_name", length = 1000)
    private String processName;

    @Column(name = "access_mask")
    private String accessMask;

    @Column(name = "access_type")
    private String accessType;

    @Column(name = "raw_event", columnDefinition = "TEXT")
    private String rawEvent;

    // Constructors

    public SecurityEvent() {
    }

    // Getters and Setters

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public EventType getEventType() {
        return eventType;
    }

    public void setEventType(EventType eventType) {
        this.eventType = eventType;
    }

    public String getHostname() {
        return hostname;
    }

    public void setHostname(String hostname) {
        this.hostname = hostname;
    }

    public String getEventSource() {
        return eventSource;
    }

    public void setEventSource(String eventSource) {
        this.eventSource = eventSource;
    }

    public Instant getEventTimestamp() {
        return eventTimestamp;
    }

    public void setEventTimestamp(Instant eventTimestamp) {
        this.eventTimestamp = eventTimestamp;
    }

    public String getEventRecordId() {
        return eventRecordId;
    }

    public void setEventRecordId(String eventRecordId) {
        this.eventRecordId = eventRecordId;
    }

    public String getObjectName() {
        return objectName;
    }

    public void setObjectName(String objectName) {
        this.objectName = objectName;
    }

    public String getProcessName() {
        return processName;
    }

    public void setProcessName(String processName) {
        this.processName = processName;
    }

    public String getAccessMask() {
        return accessMask;
    }

    public void setAccessMask(String accessMask) {
        this.accessMask = accessMask;
    }

    public String getAccessType() {
        return accessType;
    }

    public void setAccessType(String accessType) {
        this.accessType = accessType;
    }

    public String getRawEvent() {
        return rawEvent;
    }

    public void setRawEvent(String rawEvent) {
        this.rawEvent = rawEvent;
    }
}
