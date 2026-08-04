package com.vijay.dpi_system.rule;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vijay.dpi_system.rule.model.Rule;
import com.vijay.dpi_system.rule.model.RuleAction;
import com.vijay.dpi_system.rule.model.RuleCondition;

import java.io.File;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;

/**
 * Responsible for loading rules from external JSON configuration files.
 *
 * Facilitates rule updates during runtime or application startup without requiring code recompilation.
 */
public class RuleLoader {

    private final ObjectMapper objectMapper;

    public RuleLoader() {
        this.objectMapper = new ObjectMapper();
    }

    /**
     * Loads rules from an external JSON file path if present, otherwise falls back
     * to classpath resources or generates default rules.
     *
     * @param filePath External file path (optional)
     * @return List of parsed Rule objects
     */
    public List<Rule> loadRules(String filePath) {
        if (filePath != null && !filePath.isEmpty()) {
            File externalFile = new File(filePath);
            if (externalFile.exists()) {
                try {
                    return objectMapper.readValue(externalFile, new TypeReference<List<Rule>>() {});
                } catch (Exception e) {
                    System.err.println("Failed to load rules from external file " + filePath + ": " + e.getMessage());
                }
            }
        }

        // Try loading from classpath rules.json
        try (InputStream is = getClass().getClassLoader().getResourceAsStream("rules.json")) {
            if (is != null) {
                return objectMapper.readValue(is, new TypeReference<List<Rule>>() {});
            }
        } catch (Exception e) {
            System.err.println("Failed to load rules.json from classpath: " + e.getMessage());
        }

        // Fallback to default in-memory rules
        return getDefaultRules();
    }

    /**
     * Default rule definitions used if external configuration is absent.
     */
    public List<Rule> getDefaultRules() {
        List<Rule> defaultRules = new ArrayList<>();

        // Rule 1: Suspicious SNI Detection
        Rule sniRule = new Rule();
        sniRule.setId("RULE-001");
        sniRule.setName("Suspicious SNI Hostname");
        sniRule.setDescription("Detects TLS traffic accessing known untrusted domains");
        sniRule.setSeverity("HIGH");
        sniRule.setEnabled(true);
        sniRule.setConditions(List.of(
                new RuleCondition("sniHost", "CONTAINS", "example.com")
        ));
        sniRule.setActions(List.of(
                new RuleAction("ALERT", MapOf("channel", "console")),
                new RuleAction("BLOCK_SIMULATION", MapOf())
        ));
        defaultRules.add(sniRule);

        // Rule 2: High Byte Traffic Volume
        Rule volumeRule = new Rule();
        volumeRule.setId("RULE-002");
        volumeRule.setName("High Volume Flow");
        volumeRule.setDescription("Alerts on flows exceeding 1MB payload transfer");
        volumeRule.setSeverity("MEDIUM");
        volumeRule.setEnabled(true);
        volumeRule.setConditions(List.of(
                new RuleCondition("byteCount", "GREATER_THAN", "1048576")
        ));
        volumeRule.setActions(List.of(
                new RuleAction("LOG", MapOf())
        ));
        defaultRules.add(volumeRule);

        return defaultRules;
    }

    private static java.util.Map<String, String> MapOf(String k1, String v1) {
        return java.util.Map.of(k1, v1);
    }

    private static java.util.Map<String, String> MapOf() {
        return java.util.Map.of();
    }
}
