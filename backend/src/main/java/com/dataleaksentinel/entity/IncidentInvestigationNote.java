
package com.dataleaksentinel.entity;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import java.time.Instant;

@Entity
@Table(name = "incident_investigation_notes")
public class IncidentInvestigationNote {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "incident_id", nullable = false)
    private SecurityIncident incident;


    @NotBlank(message = "Investigation note cannot be empty")
    @Size(max = 5000, message = "Note cannot exceed 5000 characters")
    @Column(nullable = false, length = 5000)
    private String note;

    @NotBlank(message = "Analyst identity is required")
    @Column(name = "created_by", nullable = false, length = 100)
    private String createdBy;


    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    public IncidentInvestigationNote() {
    }

    @PrePersist
    protected void onCreate() {
        createdAt = Instant.now();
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

    public String getNote() {
        return note;
    }

    public void setNote(String note) {
        this.note = note;
    }

    public String getCreatedBy() {
        return createdBy;
    }

    public void setCreatedBy(String createdBy) {
        this.createdBy = createdBy;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
