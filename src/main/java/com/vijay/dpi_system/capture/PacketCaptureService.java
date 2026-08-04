package com.vijay.dpi_system.capture;

import com.vijay.dpi_system.parser.PacketParser;
import com.vijay.dpi_system.persistence.service.AlertService;
import com.vijay.dpi_system.persistence.service.FlowSummaryService;
import org.pcap4j.core.*;
import org.springframework.stereotype.Service;

import java.util.List;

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

    /**
     * Lists all available network interfaces so you can pick the
     * right one to capture on (run this once to see index/name mapping).
     * On Windows, names look like \Device\NPF_{GUID} - use the index
     * instead of typing that string by hand.
     */
    public void listInterfaces() throws PcapNativeException {
        List<PcapNetworkInterface> devices = Pcaps.findAllDevs();

        if (devices.isEmpty()) {
            System.out.println("No network interfaces found. " +
                    "Make sure Npcap/libpcap is installed and you're running with admin/root rights.");
            return;
        }

        int i = 0;
        for (PcapNetworkInterface device : devices) {
            System.out.println(i + ": " + device.getName() + " - " + device.getDescription());
            i++;
        }
    }

    /**
     * Starts capturing on the given interface name directly.
     * packetCount = -1 means capture indefinitely until stopped.
     */
    public void startCapture(String interfaceName, int packetCount)
            throws PcapNativeException, NotOpenException, InterruptedException {

        PcapNetworkInterface nif = Pcaps.getDevByName(interfaceName);

        if (nif == null) {
            System.out.println("Interface not found: " + interfaceName
                    + ". Call listInterfaces() first to see valid names.");
            return;
        }

        runCaptureLoop(nif, packetCount);
    }

    /**
     * Starts capturing using the index printed by listInterfaces(),
     * so you don't have to copy/paste the raw device name string.
     */
    public void startCaptureByIndex(int index, int packetCount)
            throws PcapNativeException, NotOpenException, InterruptedException {

        List<PcapNetworkInterface> devices = Pcaps.findAllDevs();

        if (devices.isEmpty()) {
            System.out.println("No network interfaces found. " +
                    "Make sure Npcap/libpcap is installed and you're running with admin/root rights.");
            return;
        }

        if (index < 0 || index >= devices.size()) {
            System.out.println("Invalid interface index: " + index
                    + ". Call listInterfaces() first to see valid indices (0 to "
                    + (devices.size() - 1) + ").");
            return;
        }

        PcapNetworkInterface nif = devices.get(index);
        runCaptureLoop(nif, packetCount);
    }

    /**
     * Shared capture loop logic used by both startCapture() and
     * startCaptureByIndex() so the actual pcap4j handling lives in one place.
     */
    private void runCaptureLoop(PcapNetworkInterface nif, int packetCount)
            throws PcapNativeException, NotOpenException, InterruptedException {

        PcapHandle handle = nif.openLive(
                SNAPLEN,
                PcapNetworkInterface.PromiscuousMode.PROMISCUOUS,
                READ_TIMEOUT_MS
        );

        PacketListenerImpl listener = new PacketListenerImpl(packetParser);

        System.out.println("Starting capture on: " + nif.getName()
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