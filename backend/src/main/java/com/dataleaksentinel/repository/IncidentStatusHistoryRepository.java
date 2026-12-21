package com.dataleaksentinel.repository;

import com.dataleaksentinel.entity.IncidentStatusHistory;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface IncidentStatusHistoryRepository
        extends JpaRepository<IncidentStatusHistory, Long> {


    List<IncidentStatusHistory> findByIncidentIdOrderByChangedAtDesc(
            Long incidentId);
}
