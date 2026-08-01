package com.vijay.dpi_system.capture;

import com.vijay.dpi_system.parser.PacketParser;
import org.pcap4j.core.PacketListener;
import org.pcap4j.packet.Packet;

/**
 * Phase 1: pcap4j calls gotPacket(...) for every packet captured
 * on the interface. This hands each packet off to the Phase 2/3
 * parser instead of doing any parsing itself - capture and parsing
 * stay as separate responsibilities.
 *
 * Takes the PacketParser as a constructor argument (instead of
 * creating its own) so the SAME parser/flow tracker instance can
 * be accessed from outside the capture loop, e.g. for periodic
 * flow table snapshots.
 */
public class PacketListenerImpl implements PacketListener {

    private final PacketParser packetParser;

    public PacketListenerImpl(PacketParser packetParser) {
        this.packetParser = packetParser;
    }

    @Override
    public void gotPacket(Packet packet) {
        packetParser.parse(packet);
    }
}