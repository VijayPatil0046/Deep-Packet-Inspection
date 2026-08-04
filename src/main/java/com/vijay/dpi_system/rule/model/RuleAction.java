package com.vijay.dpi_system.rule.model;

import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.AllArgsConstructor;

import java.util.HashMap;
import java.util.Map;

/**
 * Represents an action to execute when a rule successfully matches.
 *
 * Supported action types: ALERT, LOG, BLOCK_SIMULATION.
 * Parameters can hold extra metadata (such as log message format or alert channels).
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class RuleAction {

    private String type; // e.g., "ALERT", "LOG", "BLOCK_SIMULATION"
    private Map<String, String> parameters = new HashMap<>();
}
