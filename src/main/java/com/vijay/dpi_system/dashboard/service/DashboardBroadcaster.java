package com.vijay.dpi_system.dashboard.service;

import com.vijay.dpi_system.dashboard.controller.DpiDashboardController;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.util.Map;

/**
 * Periodically broadcasts real-time telemetry updates over WebSocket STOMP.
 *
 * Pushes live metric summaries and active flow table snapshots to connected UI clients
 * without requiring browser page refreshes.
 */
@Service
public class DashboardBroadcaster {

    private final SimpMessagingTemplate messagingTemplate;
    private final DpiDashboardController dashboardController;

    public DashboardBroadcaster(SimpMessagingTemplate messagingTemplate,
                                DpiDashboardController dashboardController) {
        this.messagingTemplate = messagingTemplate;
        this.dashboardController = dashboardController;
    }

    /**
     * Broadcasts dashboard summary statistics every 2 seconds.
     */
    @Scheduled(fixedRate = 2000)
    public void broadcastSummary() {
        try {
            Map<String, Object> summary = dashboardController.getStatsSummary().getBody();
            if (summary != null) {
                messagingTemplate.convertAndSend("/topic/telemetry", (Object) summary);
            }
        } catch (Exception e) {
            // Log quietly if no clients connected
        }
    }
}
