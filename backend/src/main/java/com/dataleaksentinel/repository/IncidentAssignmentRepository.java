
package com.dataleaksentinel.repository;

import com.dataleaksentinel.entity.IncidentAssignment;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface IncidentAssignmentRepository
        extends JpaRepository<IncidentAssignment, Long> {

    List<IncidentAssignment>
            findByIncidentIdOrderByAssignedAtDesc(Long incidentId);

    List<IncidentAssignment>
            findByAssignedToOrderByAssignedAtDesc(String assignedTo);

    boolean existsByIncidentIdAndAssignedTo(
            Long incidentId,
            String assignedTo
    );
}
