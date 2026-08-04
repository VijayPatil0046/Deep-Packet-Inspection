package com.vijay.dpi_system.rule.action;

import com.vijay.dpi_system.rule.model.RuleAction;
import com.vijay.dpi_system.rule.model.RuleResult;

/**
 * Strategy interface for rule action handlers.
 *
 * Facilitates open-closed extension of action triggers (ALERT, LOG, BLOCK_SIMULATION).
 */
public interface ActionHandler {

    /**
     * Determines whether this handler executes the given action type.
     */
    boolean supports(String actionType);

    /**
     * Executes the action logic for a matched rule.
     */
    void execute(RuleAction action, RuleResult result);
}
