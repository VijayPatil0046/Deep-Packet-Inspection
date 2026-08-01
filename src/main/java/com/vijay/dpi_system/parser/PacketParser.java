package com.vijay.dpi_system.parser;

import com.vijay.dpi_system.parser.model.ParsedPacket;
import com.vijay.dpi_system.util.PacketPrinter;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;

/**
 * Phase 2: takes a raw captured Packet (from pcap4j) and extracts
 * IP/TCP/UDP header fields into a ParsedPacket.
 *
 * Not every packet has an IP layer (e.g. ARP) and not every IP
 * packet has TCP/UDP (e.g. ICMP) - both cases are handled safely
 * instead of throwing NullPointerExceptions.
 */
public class PacketParser {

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

        PacketPrinter.print(parsed);
    }
}