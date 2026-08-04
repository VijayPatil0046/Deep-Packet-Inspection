package com.vijay.dpi_system.classifier.model;

/**
 * Result of classifying one chunk of reassembled payload: what the
 * signature matcher detected vs what the port number would suggest,
 * plus whether the two disagree.
 */
public class ClassificationResult {

    private final String detectedProtocol; // e.g. "HTTP", "TLS", "FTP", "UNKNOWN"
    private final String portBasedGuess;    // e.g. "HTTP" (from port 80), "TLS" (from port 443)
    private final boolean mismatch;

    public ClassificationResult(String detectedProtocol, String portBasedGuess) {
        this.detectedProtocol = detectedProtocol;
        this.portBasedGuess = portBasedGuess;
        // Only flag a mismatch when we actually detected something concrete
        // AND had a port-based expectation to compare it against.
        this.mismatch = !detectedProtocol.equals("UNKNOWN")
                && !portBasedGuess.equals("UNKNOWN")
                && !detectedProtocol.equals(portBasedGuess);
    }

    public String getDetectedProtocol() {
        return detectedProtocol;
    }

    public String getPortBasedGuess() {
        return portBasedGuess;
    }

    public boolean isMismatch() {
        return mismatch;
    }

    @Override
    public String toString() {
        return "detected=" + detectedProtocol + ", portGuess=" + portBasedGuess
                + (mismatch ? " [MISMATCH]" : "");
    }
}