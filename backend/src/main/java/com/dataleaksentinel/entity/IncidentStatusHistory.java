
package com.dataleaksentinel.entity;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "incident_status_history")
public class IncidentStatusHistory {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "incident_id", nullable = false)
    private SecurityIncident incident;

    @Enumerated(EnumType.STRING)
    @Column(name = "previous_status", nullable = false)
    private IncidentStatus previousStatus;


    @Enumerated(EnumType.STRING)
    @Column(name = "new_status", nullable = false)
    private IncidentStatus newStatus;


    @Column(name = "changed_by", nullable = false, length = 100)
    private String changedBy;

    @Column(nullable = false, length = 50)
    private String action;

    @Column(name = "changed_at", nullable = false)
    private Instant changedAt;

    public IncidentStatusHistory() {
    }

    @PrePersist
    protected void onCreate() {
        changedAt = Instant.now();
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

    public IncidentStatus getPreviousStatus() {
        return previousStatus;
    }

    public void setPreviousStatus(IncidentStatus previousStatus) {
        this.previousStatus = previousStatus;
    }

    public IncidentStatus getNewStatus() {
        return newStatus;
    }

    public void setNewStatus(IncidentStatus newStatus) {
        this.newStatus = newStatus;
    }

    public String getChangedBy() {
        return changedBy;
    }

    public void setChangedBy(String changedBy) {
        this.changedBy = changedBy;
    }

    public String getAction() {
        return action;
    }

    public void setAction(String action) {
        this.action = action;
    }

    public Instant getChangedAt() {
        return changedAt;
    }
}
