package com.dataleaksentinel.repository;

import com.dataleaksentinel.entity.IncidentInvestigationNote;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface IncidentInvestigationNoteRepository
        extends JpaRepository<IncidentInvestigationNote, Long> {


    List<IncidentInvestigationNote>
            findByIncidentIdOrderByCreatedAtDesc(Long incidentId);
}
