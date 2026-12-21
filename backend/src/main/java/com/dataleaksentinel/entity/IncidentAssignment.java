
package com.dataleaksentinel.entity;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import java.time.Instant;

@Entity
@Table(name = "incident_assignments")
public class IncidentAssignment {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "incident_id", nullable = false)
    private SecurityIncident incident;


    @NotBlank(message = "Assigned analyst is required")
    @Size(max = 100)
    @Column(name = "assigned_to", nullable = false, length = 100)
    private String assignedTo;


    @NotBlank(message = "Assigning analyst identity is required")
    @Size(max = 100)
    @Column(name = "assigned_by", nullable = false, length = 100)
    private String assignedBy;


    @Size(max = 1000)
    @Column(name = "assignment_note", length = 1000)
    private String assignmentNote;

    @Column(name = "assigned_at", nullable = false, updatable = false)
    private Instant assignedAt;

    public IncidentAssignment() {
    }

    @PrePersist
    protected void onCreate() {
        assignedAt = Instant.now();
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

    public String getAssignedTo() {
        return assignedTo;
    }

    public void setAssignedTo(String assignedTo) {
        this.assignedTo = assignedTo;
    }

    public String getAssignedBy() {
        return assignedBy;
    }

    public void setAssignedBy(String assignedBy) {
        this.assignedBy = assignedBy;
    }

    public String getAssignmentNote() {
        return assignmentNote;
    }

    public void setAssignmentNote(String assignmentNote) {
        this.assignmentNote = assignmentNote;
    }

    public Instant getAssignedAt() {
        return assignedAt;
    }
}
