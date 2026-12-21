package com.dataleaksentinel.repository;
import com.dataleaksentinel.entity.IncidentEvidence;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import java.util.List;

@Repository
public interface IncidentEvidenceRepository
        extends JpaRepository<IncidentEvidence, Long> {

    List<IncidentEvidence> findByIncidentId(Long incidentId);

    boolean existsByIncidentIdAndSecurityEventId(
            Long incidentId,
            Long securityEventId
    );

    long countByIncidentId(Long incidentId);

    @Modifying
    @Query(value = """
            INSERT INTO incident_evidence
                (incident_id, event_id, evidence_type, description, collected_at)
            VALUES
                (:incidentId, :eventId, :evidenceType, :description, CURRENT_TIMESTAMP)
            ON CONFLICT (incident_id, event_id) DO NOTHING
            """, nativeQuery = true)
    int insertEvidenceIfAbsent(
            @Param("incidentId") Long incidentId,
            @Param("eventId") Long eventId,
            @Param("evidenceType") String evidenceType,
            @Param("description") String description
    );
}
