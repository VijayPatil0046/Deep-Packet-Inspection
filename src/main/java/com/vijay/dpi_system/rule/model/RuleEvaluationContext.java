package com.vijay.dpi_system.rule.model;

import com.vijay.dpi_system.flow.FlowKey;
import com.vijay.dpi_system.flow.FlowStats;
import com.vijay.dpi_system.parser.model.ParsedPacket;
import lombok.Builder;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * Context object passing rich packet and flow telemetry to the Rule Engine.
 *
 * Combines parsed packet headers, current 5-tuple flow statistics,
 * deep packet classification result, and extracted TLS SNI hostname.
 */
@Data
@Builder
public class RuleEvaluationContext {

    private ParsedPacket packet;
    private FlowKey flowKey;
    private FlowStats flowStats;
    private String classifiedProtocol;
    private String sniHostname;
    private LocalDateTime timestamp;

    public String getProtocol() {
        return packet != null ? packet.getProtocol() : (flowKey != null ? flowKey.getProtocol() : "UNKNOWN");
    }

    public String getSrcIp() {
        return packet != null ? packet.getSrcIp() : (flowKey != null ? flowKey.getIpA() : "");
    }

    public String getDstIp() {
        return packet != null ? packet.getDstIp() : (flowKey != null ? flowKey.getIpB() : "");
    }

    public int getSrcPort() {
        return packet != null ? packet.getSrcPort() : (flowKey != null ? flowKey.getPortA() : 0);
    }

    public int getDstPort() {
        return packet != null ? packet.getDstPort() : (flowKey != null ? flowKey.getPortB() : 0);
    }

    public long getPacketCount() {
        return flowStats != null ? flowStats.getPacketCount() : 1;
    }

    public long getByteCount() {
        return flowStats != null ? flowStats.getByteCount() : (packet != null ? packet.getPayloadSize() : 0);
    }

    public long getFlowDurationSeconds() {
        if (flowStats == null || flowStats.getFirstSeen() == null || flowStats.getLastSeen() == null) {
            return 0;
        }
        return java.time.Duration.between(flowStats.getFirstSeen(), flowStats.getLastSeen()).getSeconds();
    }
}
