package com.vijay.dpi_system.util;

import com.vijay.dpi_system.classifier.model.ClassificationResult;
import com.vijay.dpi_system.parser.model.ParsedPacket;

/**
 * Formats and prints packet/classification info to the console.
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

    /**
     * Phase 4: prints the result of classifying reassembled payload,
     * with a visible tag when the signature disagrees with the port.
     */
    public static void printClassification(ParsedPacket packet, ClassificationResult result) {
        if (packet == null || result == null) {
            return;
        }

        String tag = result.isMismatch() ? " !! PORT MISMATCH !!" : "";

        String line = String.format(
                "  [CLASSIFY] %s:%d -> %s:%d | %s%s",
                packet.getSrcIp(),
                packet.getSrcPort(),
                packet.getDstIp(),
                packet.getDstPort(),
                result,
                tag
        );

        System.out.println(line);
    }
}