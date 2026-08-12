package com.vijay.dpi_system.flow;

import org.pcap4j.packet.TcpPacket;

import java.util.Map;
import java.util.NavigableMap;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Reassembles TCP byte streams from individual segments.
 *
 * Handles sequence number gaps and dropped packets defensively by auto-advancing expectedSeq
 * if buffers accumulate, preventing the reassembler from stalling indefinitely.
 */
public class TcpStreamReassembler {

    private static class StreamState {
        Long expectedSeq = null;
        final NavigableMap<Long, byte[]> outOfOrderBuffer = new TreeMap<>();
    }

    private final Map<String, StreamState> streams = new ConcurrentHashMap<>();

    public byte[] handleSegment(TcpPacket tcpPacket, String srcIp, String dstIp) {
        byte[] payload = tcpPacket.getPayload() != null ? tcpPacket.getPayload().getRawData() : new byte[0];

        if (payload.length == 0) {
            return new byte[0];
        }

        long seq = tcpPacket.getHeader().getSequenceNumberAsLong();
        String directionKey = srcIp + ":" + tcpPacket.getHeader().getSrcPort().valueAsInt()
                + "->" + dstIp + ":" + tcpPacket.getHeader().getDstPort().valueAsInt();

        StreamState state = streams.computeIfAbsent(directionKey, k -> new StreamState());

        if (state.expectedSeq == null) {
            state.expectedSeq = seq;
        }

        state.outOfOrderBuffer.put(seq, payload);

        // Recovery mechanism: if buffer accumulates segments without matching expectedSeq,
        // advance expectedSeq to earliest available sequence key so stream doesn't freeze.
        if (!state.outOfOrderBuffer.containsKey(state.expectedSeq) && !state.outOfOrderBuffer.isEmpty()) {
            if (state.outOfOrderBuffer.size() > 5 || seq < state.expectedSeq) {
                state.expectedSeq = state.outOfOrderBuffer.firstKey();
            }
        }

        return flushContiguous(state);
    }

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