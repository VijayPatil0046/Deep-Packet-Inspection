package com.vijay.dpi_system.persistence.service;

import com.vijay.dpi_system.persistence.entity.AlertEntity;
import com.vijay.dpi_system.persistence.repository.AlertRepository;
import com.vijay.dpi_system.rule.model.RuleEvaluationContext;
import com.vijay.dpi_system.rule.model.RuleResult;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Service managing persistence and retrieval of rule alert records.
 *
 * Maintains an in-memory buffer of recent alerts alongside JPA database
 * persistence for resilient real-time access.
 */
@Service
public class AlertService {

    private final AlertRepository alertRepository;
    private final List<AlertEntity> inMemoryAlerts = new CopyOnWriteArrayList<>();

    public AlertService(AlertRepository alertRepository) {
        this.alertRepository = alertRepository;
    }

    /**
     * Persists a RuleResult match into an AlertEntity record.
     *
     * @param result Matched RuleResult containing rule and context metadata
     * @return Saved AlertEntity
     */
    public AlertEntity saveAlert(RuleResult result) {
        if (result == null || result.getRule() == null) {
            return null;
        }

        RuleEvaluationContext ctx = result.getContext();
        AlertEntity entity = AlertEntity.builder()
                .ruleId(result.getRule().getId())
                .ruleName(result.getRuleName())
                .severity(result.getSeverity())
                .action(result.getRule().getActions() != null && !result.getRule().getActions().isEmpty()
                        ? result.getRule().getActions().get(0).getType() : "ALERT")
                .matchedCondition(result.getMatchedConditions() != null
                        ? String.join("; ", result.getMatchedConditions()) : "")
                .flowKey(ctx != null && ctx.getFlowKey() != null ? ctx.getFlowKey().toString() : "")
                .srcIp(ctx != null ? ctx.getSrcIp() : "")
                .srcPort(ctx != null ? ctx.getSrcPort() : 0)
                .dstIp(ctx != null ? ctx.getDstIp() : "")
                .dstPort(ctx != null ? ctx.getDstPort() : 0)
                .protocol(ctx != null ? ctx.getProtocol() : "")
                .sni(ctx != null ? ctx.getSniHostname() : "")
                .classifiedProtocol(ctx != null ? ctx.getClassifiedProtocol() : "")
                .timestamp(result.getTimestamp())
                .build();

        // Always keep in memory buffer
        inMemoryAlerts.add(0, entity);
        if (inMemoryAlerts.size() > 500) {
            inMemoryAlerts.remove(inMemoryAlerts.size() - 1);
        }

        // Try persisting to DB
        try {
            if (alertRepository != null) {
                return alertRepository.save(entity);
            }
        } catch (Exception e) {
            // DB persistence error logged quietly so packet capture flow remains uninterrupted
            System.err.println("[AlertService] Could not persist alert to database: " + e.getMessage());
        }

        return entity;
    }

    /**
     * Gets recent alerts from database or fallback in-memory cache.
     */
    public List<AlertEntity> getRecentAlerts() {
        try {
            if (alertRepository != null) {
                List<AlertEntity> dbAlerts = alertRepository.findTop50ByOrderByTimestampDesc();
                if (!dbAlerts.isEmpty()) {
                    return dbAlerts;
                }
            }
        } catch (Exception e) {
            // Fall back to in-memory alerts
        }
        return inMemoryAlerts;
    }

    public long getAlertCount() {
        try {
            if (alertRepository != null) {
                return alertRepository.count();
            }
        } catch (Exception e) {
            // Fallback
        }
        return inMemoryAlerts.size();
    }
}
