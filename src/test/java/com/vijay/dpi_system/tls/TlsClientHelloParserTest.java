package com.vijay.dpi_system.tls;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit test for verifying SNI hostname extraction from synthetic TLS ClientHello packets.
 */
public class TlsClientHelloParserTest {

    @Test
    public void testExtractSniFromValidClientHello() {
        // Construct a synthetic TLS ClientHello containing SNI = "example.com"
        byte[] payload = createSyntheticClientHello("example.com");
        String extracted = TlsClientHelloParser.extractSNI(payload);

        assertEquals("example.com", extracted);
    }

    @Test
    public void testExtractSniFromGoogleDotCom() {
        byte[] payload = createSyntheticClientHello("google.com");
        String extracted = TlsClientHelloParser.extractSNI(payload);

        assertEquals("google.com", extracted);
    }

    @Test
    public void testNonTlsPayloadReturnsNull() {
        byte[] httpData = "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n".getBytes();
        String extracted = TlsClientHelloParser.extractSNI(httpData);

        assertNull(extracted);
    }

    /**
     * Helper to build a valid synthetic TLS ClientHello message containing SNI extension.
     */
    private byte[] createSyntheticClientHello(String hostname) {
        byte[] hostBytes = hostname.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        int sniExtLen = 2 + 1 + 2 + hostBytes.length; // listLen + entryType + hostLen + hostname
        int extBlockLen = 2 + 2 + sniExtLen; // extType + extLen + body

        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();

        // 1. TLS Record Header (5 bytes): 0x16 (Handshake), 0x03 0x01 (TLS 1.0), length
        out.write(0x16);
        out.write(0x03);
        out.write(0x01);
        int totalLen = 4 + 2 + 32 + 1 + 2 + 1 + 2 + extBlockLen;
        out.write((totalLen >> 8) & 0xFF);
        out.write(totalLen & 0xFF);

        // 2. Handshake Header (4 bytes): 0x01 (ClientHello), length (3 bytes)
        out.write(0x01);
        int hsBodyLen = totalLen - 4;
        out.write((hsBodyLen >> 16) & 0xFF);
        out.write((hsBodyLen >> 8) & 0xFF);
        out.write(hsBodyLen & 0xFF);

        // 3. Client Version (2 bytes) & Random (32 bytes)
        out.write(0x03); out.write(0x03);
        out.write(new byte[32], 0, 32);

        // 4. Session ID (1 byte length = 0)
        out.write(0x00);

        // 5. Cipher Suites (2 bytes length = 2, suite = 0x002f)
        out.write(0x00); out.write(0x02);
        out.write(0x00); out.write(0x2f);

        // 6. Compression Methods (1 byte length = 1, method = 0x00)
        out.write(0x01);
        out.write(0x00);

        // 7. Extensions Length (2 bytes)
        out.write((extBlockLen >> 8) & 0xFF);
        out.write(extBlockLen & 0xFF);

        // 8. SNI Extension (Type 0x0000, Length = sniExtLen)
        out.write(0x00); out.write(0x00);
        out.write((sniExtLen >> 8) & 0xFF);
        out.write(sniExtLen & 0xFF);

        // SNI List Length (2 bytes)
        int listLen = 1 + 2 + hostBytes.length;
        out.write((listLen >> 8) & 0xFF);
        out.write(listLen & 0xFF);

        // SNI Entry Type (0x00 Hostname)
        out.write(0x00);

        // Hostname Length (2 bytes)
        out.write((hostBytes.length >> 8) & 0xFF);
        out.write(hostBytes.length & 0xFF);

        // Hostname bytes
        out.write(hostBytes, 0, hostBytes.length);

        return out.toByteArray();
    }
}
