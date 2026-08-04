package com.vijay.dpi_system.rule;

import com.vijay.dpi_system.rule.action.ActionHandler;
import com.vijay.dpi_system.rule.action.AlertActionHandler;
import com.vijay.dpi_system.rule.action.BlockSimActionHandler;
import com.vijay.dpi_system.rule.action.LogActionHandler;
import com.vijay.dpi_system.rule.evaluator.ConditionEvaluator;
import com.vijay.dpi_system.rule.evaluator.DefaultConditionEvaluator;
import com.vijay.dpi_system.rule.model.*;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Modular Rule Engine executing rule matches and action triggers.
 *
 * Evaluates parsed packets and flow context against rules loaded from configuration.
 * Adheres to Open-Closed Principle (OCP) by accepting injectable ConditionEvaluator
 * and ActionHandler strategies.
 */
public class RuleEngine {

    private final List<Rule> rules = new CopyOnWriteArrayList<>();
    private final List<ConditionEvaluator> conditionEvaluators = new CopyOnWriteArrayList<>();
    private final List<ActionHandler> actionHandlers = new CopyOnWriteArrayList<>();

    public RuleEngine() {
        // Register default evaluators and action handlers
        this.conditionEvaluators.add(new DefaultConditionEvaluator());
        this.actionHandlers.add(new AlertActionHandler());
        this.actionHandlers.add(new LogActionHandler());
        this.actionHandlers.add(new BlockSimActionHandler());

        // Load rules using RuleLoader
        RuleLoader loader = new RuleLoader();
        this.rules.addAll(loader.loadRules(null));
    }

    public RuleEngine(List<Rule> rules) {
        this();
        if (rules != null && !rules.isEmpty()) {
            this.rules.clear();
            this.rules.addAll(rules);
        }
    }

    /**
     * Registers a new condition evaluator strategy without modifying core engine logic.
     */
    public void registerConditionEvaluator(ConditionEvaluator evaluator) {
        if (evaluator != null) {
            this.conditionEvaluators.add(evaluator);
        }
    }

    /**
     * Registers a new action handler strategy without modifying core engine logic.
     */
    public void registerActionHandler(ActionHandler handler) {
        if (handler != null) {
            this.actionHandlers.add(handler);
        }
    }

    /**
     * Evaluates all active rules against the provided evaluation context.
     *
     * @param context Rich packet and flow context
     * @return List of RuleResult objects for rules that matched
     */
    public List<RuleResult> evaluate(RuleEvaluationContext context) {
        List<RuleResult> matchedResults = new ArrayList<>();
        if (context == null) {
            return matchedResults;
        }

        LocalDateTime now = LocalDateTime.now();
        if (context.getTimestamp() == null) {
            context.setTimestamp(now);
        }

        for (Rule rule : rules) {
            if (!rule.isEnabled()) {
                continue;
            }

            List<String> matchedConditionDescs = new ArrayList<>();
            boolean allMatched = true;

            if (rule.getConditions() == null || rule.getConditions().isEmpty()) {
                allMatched = false;
            } else {
                for (RuleCondition condition : rule.getConditions()) {
                    boolean conditionMatched = false;
                    for (ConditionEvaluator evaluator : conditionEvaluators) {
                        if (evaluator.supports(condition.getField())) {
                            if (evaluator.evaluate(condition, context)) {
                                conditionMatched = true;
                                matchedConditionDescs.add(condition.getField() + " "
                                        + condition.getOperator() + " " + condition.getValue());
                                break;
                            }
                        }
                    }

                    if (!conditionMatched) {
                        allMatched = false;
                        break;
                    }
                }
            }

            if (allMatched) {
                RuleResult result = RuleResult.builder()
                        .rule(rule)
                        .matched(true)
                        .matchedConditions(matchedConditionDescs)
                        .context(context)
                        .timestamp(now)
                        .build();

                // Trigger configured actions
                if (rule.getActions() != null) {
                    for (RuleAction action : rule.getActions()) {
                        for (ActionHandler handler : actionHandlers) {
                            if (handler.supports(action.getType())) {
                                handler.execute(action, result);
                            }
                        }
                    }
                }

                matchedResults.add(result);
            }
        }

        return matchedResults;
    }

    public List<Rule> getRules() {
        return rules;
    }

    public void setRules(List<Rule> newRules) {
        this.rules.clear();
        if (newRules != null) {
            this.rules.addAll(newRules);
        }
    }
}
