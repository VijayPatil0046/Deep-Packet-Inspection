package com.vijay.dpi_system.util;

import com.vijay.dpi_system.parser.model.ParsedPacket;

/**
 * Formats and prints a ParsedPacket to the console.
 * This is a stand-in for real logging/DB persistence, which
 * gets added in a later phase.
 */
public class PacketPrinter {

    public static void print(ParsedPacket packet) {
        if (packet == null) {
            return;
        }

        String line = String.format(
                "[%s] %s:%d -> %s:%d | %d bytes",
                packet.getProtocol(),
                packet.getSrcIp(),
                packet.getSrcPort(),
                packet.getDstIp(),
                packet.getDstPort(),
                packet.getPayloadSize()
        );

        System.out.println(line);
    }
}