package com.vijay.dpi_system.flow;

import java.time.LocalDateTime;

/**
 * Running statistics for one flow. One instance lives per FlowKey
 * inside FlowTracker's flow table, and gets updated every time
 * another packet belonging to that flow is seen.
 */
public class FlowStats {

    private long packetCount;
    private long byteCount;
    private final LocalDateTime firstSeen;
    private LocalDateTime lastSeen;

    public FlowStats() {
        this.firstSeen = LocalDateTime.now();
        this.lastSeen = this.firstSeen;
        this.packetCount = 0;
        this.byteCount = 0;
    }

    public void recordPacket(int payloadSize) {
        this.packetCount++;
        this.byteCount += payloadSize;
        this.lastSeen = LocalDateTime.now();
    }

    public long getPacketCount() {
        return packetCount;
    }

    public long getByteCount() {
        return byteCount;
    }

    public LocalDateTime getFirstSeen() {
        return firstSeen;
    }

    public LocalDateTime getLastSeen() {
        return lastSeen;
    }

    @Override
    public String toString() {
        return "packets=" + packetCount + ", bytes=" + byteCount +
                ", firstSeen=" + firstSeen + ", lastSeen=" + lastSeen;
    }
}