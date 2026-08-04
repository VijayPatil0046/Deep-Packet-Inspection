package com.vijay.dpi_system.rule.action;

import com.vijay.dpi_system.rule.model.RuleAction;
import com.vijay.dpi_system.rule.model.RuleEvaluationContext;
import com.vijay.dpi_system.rule.model.RuleResult;

import java.time.format.DateTimeFormatter;

/**
 * Action handler for ALERT type actions.
 *
 * Prints a high-visibility formatted security alert to stdout in the format:
 * [ALERT][SEVERITY]
 * Rule: <Rule Name>
 * Host: <SNI Hostname if present>
 * Flow: <Flow details>
 * Timestamp: <Timestamp>
 */
public class AlertActionHandler implements ActionHandler {

    private static final DateTimeFormatter FORMATTER = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    @Override
    public boolean supports(String actionType) {
        return "ALERT".equalsIgnoreCase(actionType);
    }

    @Override
    public void execute(RuleAction action, RuleResult result) {
        RuleEvaluationContext ctx = result.getContext();
        String timestampStr = result.getTimestamp() != null ? result.getTimestamp().format(FORMATTER) : "";

        System.out.println("\n========================================");
        System.out.println("[" + action.getType().toUpperCase() + "][" + result.getSeverity().toUpperCase() + "]");
        System.out.println("Rule: " + result.getRuleName());
        if (ctx != null && ctx.getSniHostname() != null && !ctx.getSniHostname().isEmpty()) {
            System.out.println("Host: " + ctx.getSniHostname());
        }
        if (ctx != null) {
            System.out.println("Flow: " + ctx.getProtocol() + " " + ctx.getSrcIp() + ":" + ctx.getSrcPort()
                    + " -> " + ctx.getDstIp() + ":" + ctx.getDstPort());
        }
        if (result.getMatchedConditions() != null && !result.getMatchedConditions().isEmpty()) {
            System.out.println("Matched: " + String.join(", ", result.getMatchedConditions()));
        }
        System.out.println("Timestamp: " + timestampStr);
        System.out.println("========================================\n");
    }
}
