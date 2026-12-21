
package com.dataleaksentinel.repository;

import com.dataleaksentinel.entity.SecurityIncident;
import com.dataleaksentinel.entity.IncidentStatus;
import com.dataleaksentinel.entity.IncidentSeverity;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface SecurityIncidentRepository
        extends JpaRepository<SecurityIncident, Long> {

    boolean existsByDetectionFingerprint(String detectionFingerprint);
    Optional<SecurityIncident> findByDetectionFingerprint(
            String detectionFingerprint);

    List<SecurityIncident> findByUsername(String username);

    List<SecurityIncident> findBySeverity(IncidentSeverity severity);

    List<SecurityIncident> findByStatus(IncidentStatus status);

    long countBySeverity(IncidentSeverity severity);

    long countByStatus(IncidentStatus status);
}
