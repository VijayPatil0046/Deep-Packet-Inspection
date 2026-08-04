package com.vijay.dpi_system.rule.model;

import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.AllArgsConstructor;

/**
 * Encapsulates a single conditional requirement within a Rule.
 *
 * Supports fields such as protocol, srcIp, dstIp, srcPort, dstPort,
 * sniHost, packetCount, byteCount, flowDuration, and classifiedProtocol.
 * Operators include EQUALS, NOT_EQUALS, CONTAINS, GREATER_THAN, LESS_THAN, IN_SUBNET.
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class RuleCondition {

    private String field;    // e.g. "protocol", "dstPort", "sniHost", "byteCount"
    private String operator; // e.g. "EQUALS", "CONTAINS", "GREATER_THAN", "LESS_THAN", "IN_SUBNET"
    private String value;    // Target string or numerical comparison value
}
