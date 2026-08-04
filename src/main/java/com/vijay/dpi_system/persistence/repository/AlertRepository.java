package com.vijay.dpi_system.persistence.repository;

import com.vijay.dpi_system.persistence.entity.AlertEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

/**
 * Spring Data JPA Repository interface for AlertEntity records.
 */
@Repository
public interface AlertRepository extends JpaRepository<AlertEntity, Long> {

    /**
     * Retrieves the most recent alerts ordered by timestamp descending.
     */
    List<AlertEntity> findTop50ByOrderByTimestampDesc();

    /**
     * Counts alerts matching a specific severity level.
     */
    long countBySeverity(String severity);
}
