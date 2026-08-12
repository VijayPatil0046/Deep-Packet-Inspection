package com.vijay.dpi_system.capture;

import com.vijay.dpi_system.parser.PacketParser;
import com.vijay.dpi_system.persistence.service.AlertService;
import com.vijay.dpi_system.persistence.service.FlowSummaryService;
import org.pcap4j.core.*;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Phase 1: opens a live network interface using pcap4j and starts
 * capturing packets in promiscuous mode, handing each one to
 * PacketListenerImpl as it arrives.
 *
 * Managed as a Spring Service with full access to Rule Engine and persistence services.
 */
@Service
public class PacketCaptureService {

    private static final int SNAPLEN = 65536;        // max bytes captured per packet
    private static final int READ_TIMEOUT_MS = 10;   // pcap read timeout

    private final PacketParser packetParser;
    private String activeInterfaceName = "N/A";
    private int activeInterfaceIndex = -1;

    public PacketCaptureService(AlertService alertService, FlowSummaryService flowSummaryService) {
        this.packetParser = new PacketParser();
        this.packetParser.setAlertService(alertService);
        this.packetParser.setFlowSummaryService(flowSummaryService);
    }

    public PacketCaptureService() {
        this.packetParser = new PacketParser();
    }

    public PacketParser getPacketParser() {
        return packetParser;
    }

    public String getActiveInterfaceName() {
        return activeInterfaceName;
    }

    public int getActiveInterfaceIndex() {
        return activeInterfaceIndex;
    }

    /**
     * Lists all available network interfaces so you can pick the
     * right one to capture on (run this once to see index/name mapping).
     */
    public List<Map<String, Object>> getAvailableInterfaces() throws PcapNativeException {
        List<Map<String, Object>> result = new ArrayList<>();
        List<PcapNetworkInterface> devices = Pcaps.findAllDevs();

        if (devices == null || devices.isEmpty()) {
            return result;
        }

        int i = 0;
        for (PcapNetworkInterface device : devices) {
            Map<String, Object> map = new HashMap<>();
            map.put("index", i);
            map.put("name", device.getName());
            map.put("description", device.getDescription() != null ? device.getDescription() : "No description");
            map.put("isLoopback", device.isLoopBack());
            result.add(map);
            i++;
        }
        return result;
    }

    public void listInterfaces() throws PcapNativeException {
        List<PcapNetworkInterface> devices = Pcaps.findAllDevs();

        if (devices == null || devices.isEmpty()) {
            System.out.println("No network interfaces found. " +
                    "Make sure Npcap/libpcap is installed and running with administrator rights.");
            return;
        }

        System.out.println("\n=== AVAILABLE NETWORK INTERFACES ===");
        int i = 0;
        for (PcapNetworkInterface device : devices) {
            System.out.println("  [" + i + "] " + device.getName() + " - "
                    + (device.getDescription() != null ? device.getDescription() : "N/A"));
            i++;
        }
        System.out.println("====================================\n");
    }

    /**
     * Automatically identifies the best physical or wireless internet interface,
     * skipping loopback and inactive devices.
     */
    public int findBestDefaultInterfaceIndex() {
        try {
            List<PcapNetworkInterface> devices = Pcaps.findAllDevs();
            if (devices == null || devices.isEmpty()) return 0;

            for (int i = 0; i < devices.size(); i++) {
                PcapNetworkInterface dev = devices.get(i);
                String desc = dev.getDescription() != null ? dev.getDescription().toLowerCase() : "";
                String name = dev.getName() != null ? dev.getName().toLowerCase() : "";

                // Skip loopback adapter
                if (dev.isLoopBack() || desc.contains("loopback") || name.contains("loopback")) {
                    continue;
                }

                // Prefer device with an active IPv4 address assigned
                if (dev.getAddresses() != null) {
                    for (PcapAddress addr : dev.getAddresses()) {
                        if (addr.getAddress() instanceof java.net.Inet4Address) {
                            return i;
                        }
                    }
                }
            }
        } catch (Exception e) {
            // Fallback
        }
        return 0;
    }

    /**
     * Starts capturing on the given interface name directly.
     */
    public void startCapture(String interfaceName, int packetCount)
            throws PcapNativeException, NotOpenException, InterruptedException {

        PcapNetworkInterface nif = Pcaps.getDevByName(interfaceName);

        if (nif == null) {
            System.out.println("Interface not found: " + interfaceName);
            return;
        }

        this.activeInterfaceName = nif.getName() + " (" + nif.getDescription() + ")";
        runCaptureLoop(nif, packetCount);
    }

    /**
     * Starts capturing using interface index.
     */
    public void startCaptureByIndex(int index, int packetCount)
            throws PcapNativeException, NotOpenException, InterruptedException {

        List<PcapNetworkInterface> devices = Pcaps.findAllDevs();

        if (devices == null || devices.isEmpty()) {
            System.out.println("No network interfaces found.");
            return;
        }

        if (index < 0 || index >= devices.size()) {
            System.out.println("Invalid interface index: " + index);
            return;
        }

        this.activeInterfaceIndex = index;
        PcapNetworkInterface nif = devices.get(index);
        this.activeInterfaceName = nif.getName() + " (" + (nif.getDescription() != null ? nif.getDescription() : "N/A") + ")";
        runCaptureLoop(nif, packetCount);
    }

    private void runCaptureLoop(PcapNetworkInterface nif, int packetCount)
            throws PcapNativeException, NotOpenException, InterruptedException {

        PcapHandle handle = nif.openLive(
                SNAPLEN,
                PcapNetworkInterface.PromiscuousMode.PROMISCUOUS,
                READ_TIMEOUT_MS
        );

        PacketListenerImpl listener = new PacketListenerImpl(packetParser);

        System.out.println(">>> CAPTURING ON INTERFACE [" + activeInterfaceIndex + "]: " + nif.getName()
                + " (" + nif.getDescription() + ")");

        try {
            handle.loop(packetCount, listener);
        } catch (PcapNativeException | InterruptedException e) {
            System.out.println("Capture stopped: " + e.getMessage());
        } finally {
            handle.close();
        }
    }
}