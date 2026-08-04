package com.vijay.dpi_system.rule.evaluator;

import com.vijay.dpi_system.rule.model.RuleCondition;
import com.vijay.dpi_system.rule.model.RuleEvaluationContext;

import java.util.Set;

/**
 * Handles standard condition field evaluation for DPI rule processing.
 *
 * Supported fields:
 * - protocol: matches transport layer protocol (e.g. TCP, UDP)
 * - srcIp / dstIp: matches IP addresses or wildcards
 * - srcPort / dstPort: matches port numbers
 * - sniHost / sni: matches TLS SNI hostnames (exact or substring match)
 * - packetCount: numerical comparison against flow packet count
 * - byteCount: numerical comparison against flow total bytes
 * - flowDuration: numerical comparison against flow active duration in seconds
 * - classifiedProtocol: matches deep packet classification (e.g. HTTP, TLS, UNKNOWN)
 */
public class DefaultConditionEvaluator implements ConditionEvaluator {

    private static final Set<String> SUPPORTED_FIELDS = Set.of(
            "protocol", "srcip", "dstip", "srcport", "dstport",
            "snihost", "sni", "packetcount", "bytecount", "flowduration", "classifiedprotocol"
    );

    @Override
    public boolean supports(String field) {
        if (field == null) return false;
        return SUPPORTED_FIELDS.contains(field.toLowerCase().trim());
    }

    @Override
    public boolean evaluate(RuleCondition condition, RuleEvaluationContext context) {
        if (condition == null || condition.getField() == null || condition.getOperator() == null) {
            return false;
        }

        String field = condition.getField().toLowerCase().trim();
        String operator = condition.getOperator().toUpperCase().trim();
        String targetValue = condition.getValue();

        return switch (field) {
            case "protocol" -> evaluateString(context.getProtocol(), operator, targetValue);
            case "srcip" -> evaluateString(context.getSrcIp(), operator, targetValue);
            case "dstip" -> evaluateString(context.getDstIp(), operator, targetValue);
            case "srcport" -> evaluateNumber(context.getSrcPort(), operator, targetValue);
            case "dstport" -> evaluateNumber(context.getDstPort(), operator, targetValue);
            case "snihost", "sni" -> evaluateString(context.getSniHostname(), operator, targetValue);
            case "packetcount" -> evaluateNumber(context.getPacketCount(), operator, targetValue);
            case "bytecount" -> evaluateNumber(context.getByteCount(), operator, targetValue);
            case "flowduration" -> evaluateNumber(context.getFlowDurationSeconds(), operator, targetValue);
            case "classifiedprotocol" -> evaluateString(context.getClassifiedProtocol(), operator, targetValue);
            default -> false;
        };
    }

    private boolean evaluateString(String actualValue, String operator, String targetValue) {
        if (actualValue == null) {
            return "NOT_EQUALS".equals(operator);
        }
        if (targetValue == null) {
            return false;
        }

        return switch (operator) {
            case "EQUALS" -> actualValue.equalsIgnoreCase(targetValue);
            case "NOT_EQUALS" -> !actualValue.equalsIgnoreCase(targetValue);
            case "CONTAINS" -> actualValue.toLowerCase().contains(targetValue.toLowerCase());
            case "STARTS_WITH" -> actualValue.toLowerCase().startsWith(targetValue.toLowerCase());
            case "ENDS_WITH" -> actualValue.toLowerCase().endsWith(targetValue.toLowerCase());
            default -> false;
        };
    }

    private boolean evaluateNumber(long actualValue, String operator, String targetValue) {
        if (targetValue == null) return false;
        try {
            long target = Long.parseLong(targetValue.trim());
            return switch (operator) {
                case "EQUALS" -> actualValue == target;
                case "NOT_EQUALS" -> actualValue != target;
                case "GREATER_THAN" -> actualValue > target;
                case "LESS_THAN" -> actualValue < target;
                case "GREATER_THAN_OR_EQUAL" -> actualValue >= target;
                case "LESS_THAN_OR_EQUAL" -> actualValue <= target;
                default -> false;
            };
        } catch (NumberFormatException e) {
            return false;
        }
    }
}
