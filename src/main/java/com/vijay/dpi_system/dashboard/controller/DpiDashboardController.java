package com.vijay.dpi_system.dashboard.controller;

import com.vijay.dpi_system.capture.PacketCaptureService;
import com.vijay.dpi_system.flow.FlowKey;
import com.vijay.dpi_system.flow.FlowStats;
import com.vijay.dpi_system.persistence.entity.AlertEntity;
import com.vijay.dpi_system.persistence.entity.FlowSummaryEntity;
import com.vijay.dpi_system.persistence.service.AlertService;
import com.vijay.dpi_system.persistence.service.FlowSummaryService;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.*;
import java.util.stream.Collectors;

/**
 * REST Controller exposing endpoints for real-time and historical DPI telemetry.
 *
 * Provides RESTful access to active flows, historical flow database, security alerts,
 * protocol distributions, top talkers, and extracted TLS SNIs.
 */
@RestController
@RequestMapping("/api")
@CrossOrigin(origins = "*")
public class DpiDashboardController {

    private final PacketCaptureService captureService;
    private final AlertService alertService;
    private final FlowSummaryService flowSummaryService;

    public DpiDashboardController(PacketCaptureService captureService,
                                  AlertService alertService,
                                  FlowSummaryService flowSummaryService) {
        this.captureService = captureService;
        this.alertService = alertService;
        this.flowSummaryService = flowSummaryService;
    }

    /**
     * Gets all currently active flows tracked in memory.
     */
    @GetMapping("/flows/active")
    public ResponseEntity<List<Map<String, Object>>> getActiveFlows() {
        Map<FlowKey, FlowStats> table = captureService.getPacketParser().getFlowTracker().getFlowTable();
        Map<FlowKey, String> sniTable = captureService.getPacketParser().getSniTracker().getAll();

        List<Map<String, Object>> result = new ArrayList<>();
        table.forEach((key, stats) -> {
            Map<String, Object> flowMap = new HashMap<>();
            flowMap.put("flowKey", key.toString());
            flowMap.put("srcIp", key.getIpA());
            flowMap.put("srcPort", key.getPortA());
            flowMap.put("dstIp", key.getIpB());
            flowMap.put("dstPort", key.getPortB());
            flowMap.put("protocol", key.getProtocol());
            flowMap.put("packetCount", stats.getPacketCount());
            flowMap.put("byteCount", stats.getByteCount());
            flowMap.put("firstSeen", stats.getFirstSeen());
            flowMap.put("lastSeen", stats.getLastSeen());
            flowMap.put("sni", sniTable.getOrDefault(key, "N/A"));
            result.add(flowMap);
        });

        return ResponseEntity.ok(result);
    }

    /**
     * Gets historical flow summaries from the database persistence service.
     */
    @GetMapping("/flows/history")
    public ResponseEntity<List<FlowSummaryEntity>> getHistoricalFlows() {
        return ResponseEntity.ok(flowSummaryService.getRecentFlows());
    }

    /**
     * Gets recent security alerts.
     */
    @GetMapping("/alerts")
    public ResponseEntity<List<AlertEntity>> getAlerts() {
        return ResponseEntity.ok(alertService.getRecentAlerts());
    }

    /**
     * Aggregates key metric statistics for dashboard visual charts and KPI cards.
     */
    @GetMapping("/stats/summary")
    public ResponseEntity<Map<String, Object>> getStatsSummary() {
        Map<FlowKey, FlowStats> table = captureService.getPacketParser().getFlowTracker().getFlowTable();
        Map<FlowKey, String> sniTable = captureService.getPacketParser().getSniTracker().getAll();
        List<AlertEntity> alerts = alertService.getRecentAlerts();

        long activeFlowCount = table.size();
        long totalPackets = table.values().stream().mapToLong(FlowStats::getPacketCount).sum();
        long totalBytes = table.values().stream().mapToLong(FlowStats::getByteCount).sum();
        long totalAlerts = alertService.getAlertCount();

        // Protocol Distribution
        Map<String, Long> protocolCounts = table.keySet().stream()
                .collect(Collectors.groupingBy(FlowKey::getProtocol, Collectors.counting()));

        // Top Talkers by byte count
        Map<String, Long> ipByteCounts = new HashMap<>();
        table.forEach((key, stats) -> {
            ipByteCounts.merge(key.getIpA(), stats.getByteCount(), Long::sum);
            ipByteCounts.merge(key.getIpB(), stats.getByteCount(), Long::sum);
        });

        List<Map<String, Object>> topTalkers = ipByteCounts.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .limit(10)
                .map(e -> {
                    Map<String, Object> m = new HashMap<>();
                    m.put("ip", e.getKey());
                    m.put("bytes", e.getValue());
                    return m;
                })
                .collect(Collectors.toList());

        // Unique Extracted SNI Hostnames
        List<Map<String, String>> sniList = sniTable.entrySet().stream()
                .map(e -> {
                    Map<String, String> m = new HashMap<>();
                    m.put("flow", e.getKey().toString());
                    m.put("hostname", e.getValue());
                    return m;
                })
                .collect(Collectors.toList());

        // Rule Match counts by Rule Name
        Map<String, Long> ruleMatchCounts = alerts.stream()
                .collect(Collectors.groupingBy(AlertEntity::getRuleName, Collectors.counting()));

        Map<String, Object> summary = new HashMap<>();
        summary.put("activeFlowCount", activeFlowCount);
        summary.put("totalPackets", totalPackets);
        summary.put("totalBytes", totalBytes);
        summary.put("totalAlerts", totalAlerts);
        summary.put("protocolDistribution", protocolCounts);
        summary.put("topTalkers", topTalkers);
        summary.put("sniHostnames", sniList);
        summary.put("ruleMatches", ruleMatchCounts);
        summary.put("activeInterfaceIndex", captureService.getActiveInterfaceIndex());
        summary.put("activeInterfaceName", captureService.getActiveInterfaceName());

        return ResponseEntity.ok(summary);
    }

    /**
     * Lists all available network interfaces detected on the host system.
     */
    @GetMapping("/interfaces")
    public ResponseEntity<Map<String, Object>> getInterfaces() {
        Map<String, Object> resp = new HashMap<>();
        try {
            resp.put("activeInterfaceIndex", captureService.getActiveInterfaceIndex());
            resp.put("activeInterfaceName", captureService.getActiveInterfaceName());
            resp.put("interfaces", captureService.getAvailableInterfaces());
        } catch (Exception e) {
            resp.put("error", e.getMessage());
        }
        return ResponseEntity.ok(resp);
    }
}
