package com.vijay.dpi_system.classifier;

import com.vijay.dpi_system.classifier.model.ClassificationResult;
import com.vijay.dpi_system.classifier.signatures.SignatureMatcher;

import java.util.Map;

/**
 * Classifies reassembled payload by signature, and compares the result
 * against what the port number alone would suggest - flagging a
 * mismatch when they disagree (a real detection technique: traffic
 * that doesn't match its expected port protocol is often worth a
 * closer look).
 */
public class ProtocolClassifier {

    // Well-known port -> expected protocol mapping, used only as a
    // baseline expectation to compare the real signature match against.
    private static final Map<Integer, String> PORT_PROTOCOL_MAP = Map.of(
            80, "HTTP",
            443, "TLS",
            21, "FTP",
            8080, "HTTP"
    );

    public ClassificationResult classify(byte[] reassembledPayload, int srcPort, int dstPort) {
        String detected = SignatureMatcher.detect(reassembledPayload);
        String portGuess = guessByPort(srcPort, dstPort);

        return new ClassificationResult(detected, portGuess);
    }

    private String guessByPort(int srcPort, int dstPort) {
        if (PORT_PROTOCOL_MAP.containsKey(dstPort)) {
            return PORT_PROTOCOL_MAP.get(dstPort);
        }
        if (PORT_PROTOCOL_MAP.containsKey(srcPort)) {
            return PORT_PROTOCOL_MAP.get(srcPort);
        }
        return "UNKNOWN";
    }
}