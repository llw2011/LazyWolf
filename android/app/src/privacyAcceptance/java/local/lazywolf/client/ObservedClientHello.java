package local.lazywolf.client;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import local.lazywolf.client.filter.PrivacyDomains;

/** Read the explicit outer SNI of the first TLS ClientHello. Never infer a name from an IP. */
final class ObservedClientHello {
    private final byte[] header = new byte[5];
    private byte[] record;
    private int used;
    private boolean done;

    String accept(byte[] input, int length) {
        if (done || length == 0) return null;
        int offset = 0;
        if (record == null) {
            int take = Math.min(header.length - used, length);
            System.arraycopy(input, 0, header, used, take);
            used += take;
            if (header[0] != 22 || (used >= 2 && header[1] != 3)) { done = true; return null; }
            if (used < header.length) return null;
            int size = u16(header, 3);
            if (size < 44 || size > 16384) { done = true; return null; }
            record = new byte[size];
            used = 0;
            offset = take;
        }
        int take = Math.min(record.length - used, length - offset);
        System.arraycopy(input, offset, record, used, take);
        used += take;
        if (used < record.length) return null;
        done = true;
        try { return serverName(record); }
        finally { Arrays.fill(record, (byte) 0); record = null; }
    }

    private static String serverName(byte[] data) {
        int end = 4 + ((data[1] & 255) << 16) + u16(data, 2);
        if (data[0] != 1 || end > data.length || end < 44 || data[4] != 3) return null;
        int sessionLength = data[38] & 255;
        int p = 39 + sessionLength;
        if (sessionLength > 32 || p + 2 > end) return null;
        int suites = u16(data, p);
        p += 2 + suites;
        if (suites < 2 || (suites & 1) != 0 || p >= end) return null;
        int compression = data[p] & 255;
        p += 1 + compression;
        if (compression == 0 || p + 2 > end || p + 2 + u16(data, p) != end) return null;
        p += 2;
        String serverName = null;
        while (p < end) {
            if (p + 4 > end) return null;
            int type = u16(data, p), size = u16(data, p + 2);
            p += 4;
            if (p + size > end) return null;
            if (type == 0) {
                if (serverName != null || size < 6 || u16(data, p) != size - 2 ||
                        data[p + 2] != 0 || u16(data, p + 3) != size - 5 || size - 5 > 253) return null;
                for (int i = p + 5; i < p + size; i++) {
                    int c = data[i] & 255;
                    if (!(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
                            c == '.' || c == '-')) return null;
                }
                try { serverName = PrivacyDomains.canonical(new String(data, p + 5, size - 5, StandardCharsets.US_ASCII)); }
                catch (IllegalArgumentException ignored) { return null; }
            }
            p += size;
        }
        return serverName;
    }
    private static int u16(byte[] bytes, int i) { return (bytes[i] & 255) << 8 | (bytes[i + 1] & 255); }
}
