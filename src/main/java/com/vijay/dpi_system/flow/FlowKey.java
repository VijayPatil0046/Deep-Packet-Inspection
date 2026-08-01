package com.vijay.dpi_system.flow;

import java.util.Objects;

/**
 * Identifies a flow by its 5-tuple (src IP, dst IP, src port, dst port, protocol).
 *
 * Normalized so that both directions of a conversation (A->B and B->A)
 * produce the SAME key - otherwise every reply would be treated as a
 * brand new, unrelated flow instead of part of the same conversation.
 *
 * Normalization rule: order the two endpoints consistently (lower
 * ip:port pair first) regardless of which side sent this particular packet.
 */
public class FlowKey {

    private final String ipA;
    private final int portA;
    private final String ipB;
    private final int portB;
    private final String protocol;

    public FlowKey(String srcIp, int srcPort, String dstIp, int dstPort, String protocol) {
        // Compare "srcIp:srcPort" vs "dstIp:dstPort" lexicographically
        // so the same two endpoints always produce the same ordering,
        // no matter which one happens to be the sender for this packet.
        String src = srcIp + ":" + srcPort;
        String dst = dstIp + ":" + dstPort;

        if (src.compareTo(dst) <= 0) {
            this.ipA = srcIp;
            this.portA = srcPort;
            this.ipB = dstIp;
            this.portB = dstPort;
        } else {
            this.ipA = dstIp;
            this.portA = dstPort;
            this.ipB = srcIp;
            this.portB = srcPort;
        }
        this.protocol = protocol;
    }

    public String getIpA() {
        return ipA;
    }

    public int getPortA() {
        return portA;
    }

    public String getIpB() {
        return ipB;
    }

    public int getPortB() {
        return portB;
    }

    public String getProtocol() {
        return protocol;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof FlowKey)) return false;
        FlowKey flowKey = (FlowKey) o;
        return portA == flowKey.portA &&
                portB == flowKey.portB &&
                ipA.equals(flowKey.ipA) &&
                ipB.equals(flowKey.ipB) &&
                protocol.equals(flowKey.protocol);
    }

    @Override
    public int hashCode() {
        return Objects.hash(ipA, portA, ipB, portB, protocol);
    }

    @Override
    public String toString() {
        return protocol + " " + ipA + ":" + portA + " <-> " + ipB + ":" + portB;
    }
}