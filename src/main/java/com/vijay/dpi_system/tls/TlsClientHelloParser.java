package com.vijay.dpi_system.tls;

import java.nio.charset.StandardCharsets;

/**
 * Parses a TLS ClientHello message to extract the SNI (Server Name
 * Indication) hostname - the one piece of the handshake that is
 * still sent in plaintext, even over an otherwise fully encrypted
 * connection.
 *
 * All parsing is defensive: TCP reassembly may hand us an incomplete
 * or malformed ClientHello (e.g. split across more segments than
 * we've buffered yet), so every read is bounds-checked and any
 * failure returns null rather than throwing.
 */
public class TlsClientHelloParser {

    private static final int CONTENT_TYPE_HANDSHAKE = 0x16;
    private static final int HANDSHAKE_TYPE_CLIENT_HELLO = 0x01;
    private static final int EXTENSION_TYPE_SNI = 0x0000;
    private static final int SNI_ENTRY_TYPE_HOSTNAME = 0x00;

    /**
     * Attempts to extract the SNI hostname from a byte buffer that
     * is expected to start with a TLS record containing a ClientHello.
     * Returns null if this isn't a ClientHello, or if no SNI extension
     * is present, or if the buffer is too short/malformed to parse safely.
     */
    public static String extractSNI(byte[] data) {
        try {
            if (data == null || data.length < 6) {
                return null;
            }

            int contentType = data[0] & 0xFF;
            if (contentType != CONTENT_TYPE_HANDSHAKE) {
                return null;
            }

            int handshakeType = data[5] & 0xFF;
            if (handshakeType != HANDSHAKE_TYPE_CLIENT_HELLO) {
                return null;
            }

            // Record header (5 bytes) + handshake header (4 bytes) = offset 9
            int pos = 9;

            // Client version (2 bytes) + random (32 bytes)
            pos += 2 + 32;
            if (pos >= data.length) return null;

            // Session ID: 1-byte length prefix, then that many bytes
            int sessionIdLen = data[pos] & 0xFF;
            pos += 1 + sessionIdLen;
            if (pos + 2 > data.length) return null;

            // Cipher suites: 2-byte length prefix, then that many bytes
            int cipherSuitesLen = readUint16(data, pos);
            pos += 2 + cipherSuitesLen;
            if (pos + 1 > data.length) return null;

            // Compression methods: 1-byte length prefix, then that many bytes
            int compressionMethodsLen = data[pos] & 0xFF;
            pos += 1 + compressionMethodsLen;
            if (pos + 2 > data.length) return null;

            // Extensions block: 2-byte total length, then a sequence of extensions
            int extensionsLen = readUint16(data, pos);
            pos += 2;
            int extensionsEnd = pos + extensionsLen;
            if (extensionsEnd > data.length) return null;

            while (pos + 4 <= extensionsEnd) {
                int extType = readUint16(data, pos);
                int extLen = readUint16(data, pos + 2);
                int extDataStart = pos + 4;

                if (extDataStart + extLen > data.length) {
                    return null; // extension body runs past what we have
                }

                if (extType == EXTENSION_TYPE_SNI) {
                    return parseSniExtension(data, extDataStart, extLen);
                }

                pos = extDataStart + extLen;
            }

            return null; // no SNI extension present in this ClientHello

        } catch (Exception e) {
            // Any unexpected slicing issue - treat as "couldn't parse", not a crash
            return null;
        }
    }

    private static String parseSniExtension(byte[] data, int start, int len) {
        if (len < 5) return null;

        int pos = start;
        // server_name_list length (2 bytes) - not needed beyond bounds checking
        pos += 2;

        int entryType = data[pos] & 0xFF;
        pos += 1;
        if (entryType != SNI_ENTRY_TYPE_HOSTNAME) {
            return null; // not a hostname entry (SNI spec allows other types, unused in practice)
        }

        int hostnameLen = readUint16(data, pos);
        pos += 2;

        if (pos + hostnameLen > data.length) return null;

        return new String(data, pos, hostnameLen, StandardCharsets.US_ASCII);
    }

    private static int readUint16(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }
}