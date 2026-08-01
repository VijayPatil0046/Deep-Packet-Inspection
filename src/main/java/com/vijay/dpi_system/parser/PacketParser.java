package com.vijay.dpi_system.parser;

import com.vijay.dpi_system.flow.FlowTracker;
import com.vijay.dpi_system.flow.TcpStreamReassembler;
import com.vijay.dpi_system.parser.model.ParsedPacket;
import com.vijay.dpi_system.util.PacketPrinter;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;

/**
 * Phase 2: extracts IP/TCP/UDP header fields into a ParsedPacket.
 * Phase 3: also feeds every parsed packet into the FlowTracker, and
 * feeds TCP segments into the TcpStreamReassembler.
 *
 * Not every packet has an IP layer (e.g. ARP) and not every IP
 * packet has TCP/UDP (e.g. ICMP) - both cases are handled safely
 * instead of throwing NullPointerExceptions.
 */
public class PacketParser {

    private final FlowTracker flowTracker;
    private final TcpStreamReassembler tcpReassembler;

    public PacketParser() {
        this.flowTracker = new FlowTracker();
        this.tcpReassembler = new TcpStreamReassembler();
    }

    public void parse(Packet packet) {
        if (packet == null) {
            return;
        }

        IpV4Packet ipPacket = packet.get(IpV4Packet.class);

        // No IP layer at all (e.g. ARP) - nothing to parse yet, skip for now
        if (ipPacket == null) {
            return;
        }

        IpV4Packet.IpV4Header ipHeader = ipPacket.getHeader();

        TcpPacket tcpPacket = ipPacket.get(TcpPacket.class);
        UdpPacket udpPacket = ipPacket.get(UdpPacket.class);

        ParsedPacket parsed = new ParsedPacket();
        parsed.setSrcIp(ipHeader.getSrcAddr().getHostAddress());
        parsed.setDstIp(ipHeader.getDstAddr().getHostAddress());

        if (tcpPacket != null) {
            TcpPacket.TcpHeader tcpHeader = tcpPacket.getHeader();
            parsed.setProtocol("TCP");
            parsed.setSrcPort(tcpHeader.getSrcPort().valueAsInt());
            parsed.setDstPort(tcpHeader.getDstPort().valueAsInt());
            parsed.setPayloadSize(
                    tcpPacket.getPayload() != null ? tcpPacket.getPayload().length() : 0
            );

            // Phase 3: feed this segment into the reassembler for its direction
            byte[] reassembled = tcpReassembler.handleSegment(
                    tcpPacket, parsed.getSrcIp(), parsed.getDstIp()
            );
            if (reassembled.length > 0) {
                // Reassembled contiguous bytes are ready here - Phase 4's
                // classifier and Phase 5's TLS parser will consume this
                // instead of raw per-segment payloads.
            }

        } else if (udpPacket != null) {
            UdpPacket.UdpHeader udpHeader = udpPacket.getHeader();
            parsed.setProtocol("UDP");
            parsed.setSrcPort(udpHeader.getSrcPort().valueAsInt());
            parsed.setDstPort(udpHeader.getDstPort().valueAsInt());
            parsed.setPayloadSize(
                    udpPacket.getPayload() != null ? udpPacket.getPayload().length() : 0
            );
        } else {
            // IP packet without TCP/UDP on top (e.g. ICMP) - still worth logging
            parsed.setProtocol("OTHER");
            parsed.setSrcPort(0);
            parsed.setDstPort(0);
            parsed.setPayloadSize(
                    ipPacket.getPayload() != null ? ipPacket.getPayload().length() : 0
            );
        }

        // Phase 3: record this packet against its flow
        flowTracker.record(parsed);

        PacketPrinter.print(parsed);
    }

    /**
     * Exposes the flow tracker so calling code (e.g. a scheduled task)
     * can print snapshots or trigger idle-flow expiry.
     */
    public FlowTracker getFlowTracker() {
        return flowTracker;
    }
}