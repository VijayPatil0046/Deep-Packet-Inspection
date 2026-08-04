package com.vijay.dpi_system.rule.action;

import com.vijay.dpi_system.rule.model.RuleAction;
import com.vijay.dpi_system.rule.model.RuleResult;

/**
 * Action handler for LOG type actions.
 *
 * Logs rule matches with details without producing high-priority security alert blocks.
 */
public class LogActionHandler implements ActionHandler {

    @Override
    public boolean supports(String actionType) {
        return "LOG".equalsIgnoreCase(actionType);
    }

    @Override
    public void execute(RuleAction action, RuleResult result) {
        System.out.println("[RULE LOG] Matched rule '" + result.getRuleName() + "' on flow: "
                + (result.getContext() != null ? result.getContext().getFlowKey() : "N/A"));
    }
}
