package com.vijay.dpi_system.flow;

import com.vijay.dpi_system.parser.model.ParsedPacket;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Maintains the flow table: a map of FlowKey -> FlowStats.
 *
 * ConcurrentHashMap is used (not a plain HashMap) because packet
 * capture and any future expiry/cleanup thread could touch this
 * table concurrently - worth mentioning in interviews as a
 * thread-safety consideration.
 *
 * Idle flows (no packets seen for IDLE_TIMEOUT) are periodically
 * swept out so the table doesn't grow forever during a long capture.
 */
public class FlowTracker {

    private static final Duration IDLE_TIMEOUT = Duration.ofMinutes(2);

    private final Map<FlowKey, FlowStats> flowTable = new ConcurrentHashMap<>();

    /**
     * Records a packet against its flow, creating a new flow entry
     * if this is the first packet seen for that 5-tuple.
     */
    public void record(ParsedPacket packet) {
        if (packet.getSrcIp() == null || packet.getDstIp() == null) {
            return;
        }

        FlowKey key = new FlowKey(
                packet.getSrcIp(),
                packet.getSrcPort(),
                packet.getDstIp(),
                packet.getDstPort(),
                packet.getProtocol()
        );

        FlowStats stats = flowTable.computeIfAbsent(key, k -> new FlowStats());
        stats.recordPacket(packet.getPayloadSize());
    }

    /**
     * Removes flows that haven't seen a packet within IDLE_TIMEOUT.
     * Call this periodically (e.g. on a schedule) rather than on
     * every packet, since it's an O(n) scan of the table.
     */
    public void expireIdleFlows() {
        LocalDateTime cutoff = LocalDateTime.now().minus(IDLE_TIMEOUT);
        flowTable.entrySet().removeIf(entry -> entry.getValue().getLastSeen().isBefore(cutoff));
    }

    public int getActiveFlowCount() {
        return flowTable.size();
    }

    public Map<FlowKey, FlowStats> getFlowTable() {
        return flowTable;
    }

    /**
     * Prints a snapshot of all currently tracked flows - useful for
     * a periodic console dashboard before the real dashboard (Phase 7) exists.
     */
    public void printSnapshot() {
        System.out.println("---- Active flows: " + flowTable.size() + " ----");
        flowTable.forEach((key, stats) ->
                System.out.println(key + " | " + stats)
        );
    }
}