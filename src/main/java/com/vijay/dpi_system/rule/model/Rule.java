package com.vijay.dpi_system.rule.model;

import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.AllArgsConstructor;

import java.util.ArrayList;
import java.util.List;

/**
 * Domain model representing an inspection rule loaded from configuration.
 *
 * This class encapsulates rule metadata (id, name, severity, description),
 * activation state, target conditions to evaluate, and action handlers
 * to trigger upon matching.
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class Rule {

    private String id;
    private String name;
    private String description;
    private String severity; // e.g. LOW, MEDIUM, HIGH, CRITICAL
    private boolean enabled = true;
    private List<RuleCondition> conditions = new ArrayList<>();
    private List<RuleAction> actions = new ArrayList<>();
}
