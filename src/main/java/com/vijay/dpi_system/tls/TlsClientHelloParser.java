package com.vijay.dpi_system.tls;

import java.nio.charset.StandardCharsets;

/**
 * Parses TLS ClientHello messages to extract the SNI (Server Name Indication) hostname.
 *
 * Designed with robust, tolerant parsing:
 * - Scans leading bytes for TLS Handshake signature (0x16 0x03 ... 0x01)
 * - Tolerates truncated tail extensions so SNI (which appears early in extension block) is extracted
 * - Handles both reassembled streams and raw TCP segment payloads safely without throwing exceptions.
 */
public class TlsClientHelloParser {

    private static final int CONTENT_TYPE_HANDSHAKE = 0x16;
    private static final int HANDSHAKE_TYPE_CLIENT_HELLO = 0x01;
    private static final int EXTENSION_TYPE_SNI = 0x0000;
    private static final int SNI_ENTRY_TYPE_HOSTNAME = 0x00;

    /**
     * Extracts the SNI hostname from a byte array containing a TLS ClientHello.
     *
     * @param data Payload byte array
     * @return SNI hostname string if present and valid, null otherwise.
     */
    public static String extractSNI(byte[] data) {
        if (data == null || data.length < 9) {
            return null;
        }

        // Scan for starting position of TLS Record Header (0x16 0x03)
        int recordStart = -1;
        int maxScan = Math.min(data.length - 9, 64);
        for (int i = 0; i <= maxScan; i++) {
            if ((data[i] & 0xFF) == CONTENT_TYPE_HANDSHAKE && (data[i + 1] & 0xFF) == 0x03) {
                // Verify handshake type ClientHello (0x01) at offset i + 5
                if (i + 5 < data.length && (data[i + 5] & 0xFF) == HANDSHAKE_TYPE_CLIENT_HELLO) {
                    recordStart = i;
                    break;
                }
            }
        }

        if (recordStart == -1) {
            return null;
        }

        try {
            int pos = recordStart + 5; // Skip TLS Record Header (5 bytes)

            // Handshake header: Type (1 byte) + Length (3 bytes)
            int handshakeType = data[pos] & 0xFF;
            if (handshakeType != HANDSHAKE_TYPE_CLIENT_HELLO) {
                return null;
            }
            pos += 4; // Skip Handshake Header

            // Client Version (2 bytes) + Random (32 bytes)
            pos += 2 + 32;
            if (pos >= data.length) return null;

            // Session ID (1 byte length prefix)
            int sessionIdLen = data[pos] & 0xFF;
            pos += 1 + sessionIdLen;
            if (pos + 2 > data.length) return null;

            // Cipher Suites (2 bytes length prefix)
            int cipherSuitesLen = readUint16(data, pos);
            pos += 2 + cipherSuitesLen;
            if (pos + 1 > data.length) return null;

            // Compression Methods (1 byte length prefix)
            int compressionMethodsLen = data[pos] & 0xFF;
            pos += 1 + compressionMethodsLen;
            if (pos + 2 > data.length) return null;

            // Extensions Block (2 bytes length prefix)
            int extensionsLen = readUint16(data, pos);
            pos += 2;

            // Use Math.min so we don't abort if tail extensions are truncated in a single segment
            int extensionsEnd = Math.min(pos + extensionsLen, data.length);

            while (pos + 4 <= extensionsEnd) {
                int extType = readUint16(data, pos);
                int extLen = readUint16(data, pos + 2);
                int extDataStart = pos + 4;

                if (extType == EXTENSION_TYPE_SNI) {
                    return parseSniExtension(data, extDataStart, extLen);
                }

                pos = extDataStart + extLen;
            }

            return null;

        } catch (Exception e) {
            return null;
        }
    }

    private static String parseSniExtension(byte[] data, int start, int len) {
        if (start + len > data.length || len < 5) {
            return null;
        }

        int pos = start;
        // Server Name List Length (2 bytes)
        pos += 2;

        if (pos >= data.length) return null;
        int entryType = data[pos] & 0xFF;
        pos += 1;

        if (entryType != SNI_ENTRY_TYPE_HOSTNAME) {
            return null;
        }

        if (pos + 2 > data.length) return null;
        int hostnameLen = readUint16(data, pos);
        pos += 2;

        if (pos + hostnameLen > data.length || hostnameLen <= 0) {
            return null;
        }

        String hostname = new String(data, pos, hostnameLen, StandardCharsets.US_ASCII).trim();
        return isValidHostname(hostname) ? hostname : null;
    }

    private static boolean isValidHostname(String host) {
        if (host == null || host.isEmpty() || host.length() > 255) return false;
        // Simple valid hostname check (contains a dot or valid domain characters)
        return host.matches("^[a-zA-Z0-9.-]+$");
    }

    private static int readUint16(byte[] data, int offset) {
        if (offset + 1 >= data.length) return 0;
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }
}