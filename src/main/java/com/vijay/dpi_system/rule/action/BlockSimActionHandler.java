package com.vijay.dpi_system.rule.action;

import com.vijay.dpi_system.rule.model.RuleAction;
import com.vijay.dpi_system.rule.model.RuleResult;

/**
 * Action handler for BLOCK_SIMULATION type actions.
 *
 * Prints a notification that traffic matching the rule would be blocked in active inline mode.
 * Crucially, does NOT actually drop or interfere with packet processing.
 */
public class BlockSimActionHandler implements ActionHandler {

    @Override
    public boolean supports(String actionType) {
        return "BLOCK_SIMULATION".equalsIgnoreCase(actionType);
    }

    @Override
    public void execute(RuleAction action, RuleResult result) {
        System.out.println("[SIMULATED BLOCK] Traffic matching rule '" + result.getRuleName()
                + "' would be BLOCKED: " + (result.getContext() != null ? result.getContext().getFlowKey() : "N/A"));
    }
}
