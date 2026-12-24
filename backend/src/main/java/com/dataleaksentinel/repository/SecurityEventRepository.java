package com.dataleaksentinel.repository;

import com.dataleaksentinel.entity.EventType;
import com.dataleaksentinel.entity.SecurityEvent;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

@Repository
public interface SecurityEventRepository
        extends JpaRepository<SecurityEvent, Long> {

    boolean existsByHostnameAndEventSourceAndEventRecordId(
            String hostname,
            String eventSource,
            String eventRecordId
    );

    Optional<SecurityEvent> findByHostnameAndEventSourceAndEventRecordId(
            String hostname,
            String eventSource,
            String eventRecordId
    );

    List<SecurityEvent> findByEventTimestampBetween(
            Instant startTime,
            Instant endTime
    );
    List<SecurityEvent> findByEventTypeOrderByEventTimestampAsc(
            EventType eventType
    );
}
