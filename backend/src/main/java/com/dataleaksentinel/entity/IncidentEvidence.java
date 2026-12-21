package com.dataleaksentinel.entity;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(
    name = "incident_evidence",
    uniqueConstraints = {
        @UniqueConstraint(
            name = "uk_incident_evidence",
            columnNames = {"incident_id", "event_id"}
        )
    }
)
public class IncidentEvidence {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "incident_id", nullable = false)
    private SecurityIncident incident;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "event_id", nullable = false)
    private SecurityEvent securityEvent;

    @Column(nullable = false)
    private String evidenceType;

    @Column(length = 2000)
    private String description;

    @Column(nullable = false, updatable = false)
    private Instant collectedAt;

    public IncidentEvidence() {
    }

    @PrePersist
    protected void onCreate() {
        if (collectedAt == null) {
            collectedAt = Instant.now();
        }
    }

    public Long getId() {
        return id;
    }

    public SecurityIncident getIncident() {
        return incident;
    }

    public void setIncident(SecurityIncident incident) {
        this.incident = incident;
    }

    public SecurityEvent getSecurityEvent() {
        return securityEvent;
    }

    public void setSecurityEvent(SecurityEvent securityEvent) {
        this.securityEvent = securityEvent;
    }

    public String getEvidenceType() {
        return evidenceType;
    }

    public void setEvidenceType(String evidenceType) {
        this.evidenceType = evidenceType;
    }

    public String getDescription() {
        return description;
    }

    public void setDescription(String description) {
        this.description = description;
    }

    public Instant getCollectedAt() {
        return collectedAt;
    }
}
