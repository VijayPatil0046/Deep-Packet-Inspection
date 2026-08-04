package com.vijay.dpi_system.rule.model;

import lombok.Builder;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

/**
 * Encapsulates the output of evaluating a single rule against a packet flow context.
 *
 * Contains match boolean, rule details, matched condition explanations, flow details,
 * and timestamp. Used by ActionHandlers to log, alert, or simulate traffic blocking.
 */
@Data
@Builder
public class RuleResult {

    private Rule rule;
    private boolean matched;
    private List<String> matchedConditions;
    private RuleEvaluationContext context;
    private LocalDateTime timestamp;

    public String getRuleName() {
        return rule != null ? rule.getName() : "Unknown Rule";
    }

    public String getSeverity() {
        return rule != null ? rule.getSeverity() : "MEDIUM";
    }
}
