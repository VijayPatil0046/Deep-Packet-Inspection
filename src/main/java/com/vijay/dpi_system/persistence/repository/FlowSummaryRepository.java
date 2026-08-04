package com.vijay.dpi_system.persistence.repository;

import com.vijay.dpi_system.persistence.entity.FlowSummaryEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

/**
 * Spring Data JPA Repository interface for FlowSummaryEntity records.
 */
@Repository
public interface FlowSummaryRepository extends JpaRepository<FlowSummaryEntity, Long> {

    /**
     * Looks up an existing flow summary by its unique 5-tuple string representation.
     */
    Optional<FlowSummaryEntity> findByFlowKey(String flowKey);

    /**
     * Retrieves recent flow summaries ordered by lastSeen timestamp descending.
     */
    List<FlowSummaryEntity> findTop50ByOrderByLastSeenDesc();
}
