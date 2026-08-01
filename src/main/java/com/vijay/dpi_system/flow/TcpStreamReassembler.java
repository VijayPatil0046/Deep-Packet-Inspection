package com.vijay.dpi_system.flow;

import org.pcap4j.packet.TcpPacket;

import java.util.Map;
import java.util.NavigableMap;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Reassembles TCP byte streams from individual segments.
 *
 * TCP segments can arrive out of order (network reordering, retransmits),
 * so each segment carries a sequence number marking its position in the
 * overall stream. This class buffers segments per direction and only
 * "releases" (flushes) bytes once they form a contiguous run starting
 * at the next expected sequence number - out-of-order segments wait in
 * the buffer until the gap before them is filled.
 *
 * Tracked PER DIRECTION (not per flow) because each side of a TCP
 * connection has its own independent sequence number space.
 */
public class TcpStreamReassembler {

    /**
     * Per-direction reassembly state.
     */
    private static class StreamState {
        Long expectedSeq = null; // null until we see the first segment
        // Buffers segments that arrived before their turn, keyed by sequence number
        final NavigableMap<Long, byte[]> outOfOrderBuffer = new TreeMap<>();
    }

    // Keyed by "srcIp:srcPort->dstIp:dstPort" - one entry per direction
    private final Map<String, StreamState> streams = new ConcurrentHashMap<>();

    /**
     * Feeds one TCP segment into the reassembler. Returns the reassembled
     * bytes that are now contiguous and ready to use (may be empty if
     * this segment is out of order and still waiting on earlier data).
     */
    public byte[] handleSegment(TcpPacket tcpPacket, String srcIp, String dstIp) {
        byte[] payload = tcpPacket.getPayload() != null ? tcpPacket.getPayload().getRawData() : new byte[0];

        if (payload.length == 0) {
            // Pure ACK/control segment, nothing to reassemble
            return new byte[0];
        }

        long seq = tcpPacket.getHeader().getSequenceNumberAsLong();
        String directionKey = srcIp + ":" + tcpPacket.getHeader().getSrcPort().valueAsInt()
                + "->" + dstIp + ":" + tcpPacket.getHeader().getDstPort().valueAsInt();

        StreamState state = streams.computeIfAbsent(directionKey, k -> new StreamState());

        if (state.expectedSeq == null) {
            // First segment seen for this direction - treat its sequence number as the starting point
            state.expectedSeq = seq;
        }

        // Buffer this segment at its sequence position
        state.outOfOrderBuffer.put(seq, payload);

        return flushContiguous(state);
    }

    /**
     * Walks the buffered segments in sequence order and releases any
     * that form a contiguous run starting from expectedSeq. Stops at
     * the first gap.
     */
    private byte[] flushContiguous(StreamState state) {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();

        while (state.outOfOrderBuffer.containsKey(state.expectedSeq)) {
            byte[] segment = state.outOfOrderBuffer.remove(state.expectedSeq);
            out.writeBytes(segment);
            state.expectedSeq += segment.length;
        }

        return out.toByteArray();
    }
}