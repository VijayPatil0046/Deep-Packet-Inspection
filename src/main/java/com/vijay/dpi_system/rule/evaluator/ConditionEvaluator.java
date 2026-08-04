package com.vijay.dpi_system.rule.evaluator;

import com.vijay.dpi_system.rule.model.RuleCondition;
import com.vijay.dpi_system.rule.model.RuleEvaluationContext;

/**
 * Strategy interface for rule condition evaluation.
 *
 * New condition fields or custom comparison logic can be implemented
 * by creating classes that implement this interface without altering core RuleEngine code.
 */
public interface ConditionEvaluator {

    /**
     * Determines whether this evaluator handles the given field name.
     */
    boolean supports(String field);

    /**
     * Evaluates a rule condition against the given telemetry context.
     *
     * @param condition Target condition metadata
     * @param context   Packet and flow context
     * @return true if condition matches, false otherwise
     */
    boolean evaluate(RuleCondition condition, RuleEvaluationContext context);
}
