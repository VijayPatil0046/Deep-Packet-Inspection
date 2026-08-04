package com.vijay.dpi_system.classifier.signatures;

import java.nio.charset.StandardCharsets;

/**
 * Detects application-layer protocols by inspecting the actual bytes
 * of reassembled payload, instead of trusting the port number.
 *
 * This is the "deep" part of Deep Packet Inspection - a firewall
 * that only checks ports would be fooled by traffic tunneled over
 * an unexpected port; signature matching looks at what's actually there.
 */
public class SignatureMatcher {

    private static final String[] HTTP_METHODS = {
            "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH "
    };

    private static final String[] FTP_COMMANDS = {
            "USER ", "PASS ", "RETR ", "STOR ", "LIST", "PASV", "PORT ", "QUIT"
    };

    public static boolean isHttp(byte[] payload) {
        if (payload.length < 4) return false;

        String start = new String(payload, 0, Math.min(payload.length, 16), StandardCharsets.US_ASCII);

        for (String method : HTTP_METHODS) {
            if (start.startsWith(method)) return true;
        }
        // HTTP responses start with "HTTP/1." or "HTTP/2"
        return start.startsWith("HTTP/1.") || start.startsWith("HTTP/2");
    }

    public static boolean isTls(byte[] payload) {
        if (payload.length < 3) return false;

        int contentType = payload[0] & 0xFF;
        int majorVersion = payload[1] & 0xFF;

        // TLS record content types: 20=ChangeCipherSpec, 21=Alert,
        // 22=Handshake, 23=Application Data
        boolean validContentType = contentType == 20 || contentType == 21
                || contentType == 22 || contentType == 23;

        // TLS major version byte is always 0x03 (for TLS 1.0 through 1.3,
        // which all report themselves as version "3.x" for compatibility)
        boolean validVersion = majorVersion == 0x03;

        return validContentType && validVersion;
    }

    public static boolean isFtp(byte[] payload) {
        if (payload.length < 4) return false;

        String start = new String(payload, 0, Math.min(payload.length, 8), StandardCharsets.US_ASCII);

        for (String command : FTP_COMMANDS) {
            if (start.startsWith(command)) return true;
        }
        return false;
    }

    /**
     * Runs all signature checks and returns the first match, or
     * "UNKNOWN" if nothing matched. Order matters only in the rare
     * case of ambiguous payloads - TLS is checked first since its
     * signature is the most structurally specific (byte values, not text).
     */
    public static String detect(byte[] payload) {
        if (payload == null || payload.length == 0) {
            return "UNKNOWN";
        }
        if (isTls(payload)) return "TLS";
        if (isHttp(payload)) return "HTTP";
        if (isFtp(payload)) return "FTP";
        return "UNKNOWN";
    }
}