package com.vijay.dpi_system.parser.model;

import java.time.LocalDateTime;

/**
 * Plain POJO holding the fields extracted from a captured packet.
 * This is NOT a database entity - it's a lightweight in-memory
 * representation used for processing (parsing, flow tracking, etc.)
 * Persistence entities will be added separately in a later phase.
 */
public class ParsedPacket {

    private String srcIp;
    private String dstIp;
    private int srcPort;      // 0 if not TCP/UDP (e.g. ARP, ICMP)
    private int dstPort;
    private String protocol;  // "TCP", "UDP", "OTHER"
    private int payloadSize;
    private LocalDateTime timestamp;

    public ParsedPacket() {
        this.timestamp = LocalDateTime.now();
    }

    // Getters and setters

    public String getSrcIp() {
        return srcIp;
    }

    public void setSrcIp(String srcIp) {
        this.srcIp = srcIp;
    }

    public String getDstIp() {
        return dstIp;
    }

    public void setDstIp(String dstIp) {
        this.dstIp = dstIp;
    }

    public int getSrcPort() {
        return srcPort;
    }

    public void setSrcPort(int srcPort) {
        this.srcPort = srcPort;
    }

    public int getDstPort() {
        return dstPort;
    }

    public void setDstPort(int dstPort) {
        this.dstPort = dstPort;
    }

    public String getProtocol() {
        return protocol;
    }

    public void setProtocol(String protocol) {
        this.protocol = protocol;
    }

    public int getPayloadSize() {
        return payloadSize;
    }

    public void setPayloadSize(int payloadSize) {
        this.payloadSize = payloadSize;
    }

    public LocalDateTime getTimestamp() {
        return timestamp;
    }

    public void setTimestamp(LocalDateTime timestamp) {
        this.timestamp = timestamp;
    }

    @Override
    public String toString() {
        return "ParsedPacket{" +
                "srcIp='" + srcIp + '\'' +
                ", dstIp='" + dstIp + '\'' +
                ", srcPort=" + srcPort +
                ", dstPort=" + dstPort +
                ", protocol='" + protocol + '\'' +
                ", payloadSize=" + payloadSize +
                ", timestamp=" + timestamp +
                '}';
    }
}