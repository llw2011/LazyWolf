package local.lazywolf.client.vpn.filter;

import java.net.InetAddress;
import java.net.UnknownHostException;

/** Strict IPv4 datagrams from the system's TUN (no packet-info/offload headers). */
final class IpPacket {
    static final int TCP = 6, UDP = 17;
    final byte[] bytes;
    final int length, ipHeader, protocol, source, destination;
    IpPacket(byte[] bytes, int length) {
        this.bytes = bytes;
        this.length = length;
        ipHeader = (bytes[0] & 15) * 4;
        protocol = bytes[9] & 255;
        source = word(bytes, 12);
        destination = word(bytes, 16);
    }
    static IpPacket parse(byte[] frame, int n) {
        if (n < 20 || n > frame.length || (frame[0] & 0xf0) != 0x40 ||
                (frame[0] & 15) < 5 || (frame[0] & 15) * 4 > n || half(frame, 2) != n) return null;
        return new IpPacket(frame, n);
    }
    boolean tcp() {
        if (protocol != TCP || fragmented() || ipHeader + 20 > length) return false;
        int tcpHeader = (bytes[ipHeader + 12] & 0xf0) >>> 2;
        return tcpHeader >= 20 && ipHeader + tcpHeader <= length;
    }
    boolean udp() {
        return protocol == UDP && !fragmented() && ipHeader + 8 <= length &&
                half(bytes, ipHeader + 4) == length - ipHeader;
    }
    int sourcePort() { return half(bytes, ipHeader); }
    int destinationPort() { return half(bytes, ipHeader + 2); }
    int sequence() { return word(bytes, ipHeader + 4); }
    boolean initialSyn() { return (bytes[ipHeader + 13] & 0x17) == 2; }
    private boolean fragmented() { return (half(bytes, 6) & 0xbfff) != 0; }

    void reflect(int from, int to, int fromPort, int toPort) {
        putWord(bytes, 12, from); putWord(bytes, 16, to);
        putHalf(bytes, ipHeader, fromPort); putHalf(bytes, ipHeader + 2, toPort);
        tcpChecksums(bytes, length, ipHeader);
    }
    // RFC 9293: a reset in response to an unacknowledged SYN acknowledges the
    // entire segment, including data (TCP Fast Open) and the SYN itself.
    int rejectNewSyn() {
        if (!tcp() || !initialSyn()) return 0;
        int fromPort = sourcePort(), toPort = destinationPort();
        int payload = length - ipHeader - ((bytes[ipHeader + 12] & 0xf0) >>> 2);
        int ack = sequence() + payload + 1;
        java.util.Arrays.fill(bytes, 0, 40, (byte)0);
        bytes[0] = 0x45; putHalf(bytes, 2, 40); bytes[8] = 64; bytes[9] = TCP;
        putWord(bytes, 12, destination); putWord(bytes, 16, source);
        putHalf(bytes, 20, toPort); putHalf(bytes, 22, fromPort); putWord(bytes, 28, ack);
        bytes[32] = 0x50; bytes[33] = 0x14;
        tcpChecksums(bytes, 40, 20);
        return 40;
    }
    private static void tcpChecksums(byte[] bytes, int length, int ipHeader) {
        ipChecksum(bytes, ipHeader); putHalf(bytes, ipHeader + 16, 0);
        putHalf(bytes, ipHeader + 16, checksum(sum(sum(TCP + length - ipHeader, bytes, 12, 8), bytes, ipHeader, length - ipHeader)));
    }
    static byte[] udpReply(int from, int to, int fromPort, int toPort, byte[] payload, int count) {
        if (count < 0 || count > payload.length || count > 65507) throw new IllegalArgumentException();
        byte[] out = new byte[28 + count];
        out[0] = 0x45; out[8] = 64; out[9] = UDP;
        putHalf(out, 2, out.length); putWord(out, 12, from); putWord(out, 16, to);
        ipChecksum(out, 20);
        putHalf(out, 20, fromPort); putHalf(out, 22, toPort); putHalf(out, 24, count + 8);
        System.arraycopy(payload, 0, out, 28, count);
        int check = checksum(sum(sum(UDP + count + 8, out, 12, 8), out, 20, 8 + count));
        putHalf(out, 26, check == 0 ? 65535 : check);
        return out;
    }
    static int address(String literal) {
        String[] octets = literal.split("\\.", -1);
        if (octets.length != 4) throw new IllegalArgumentException();
        int addr = 0;
        for (String octet : octets) {
            if (octet.isEmpty() || octet.length() > 3) throw new IllegalArgumentException();
            int value = 0;
            for (int i = 0; i < octet.length(); ++i) {
                int digit = octet.charAt(i) - '0';
                if (digit < 0 || digit > 9) throw new IllegalArgumentException();
                value = value * 10 + digit;
            }
            if (value > 255) throw new IllegalArgumentException();
            addr = addr << 8 | value;
        }
        return addr;
    }
    static InetAddress inet(int addr) {
        try { return InetAddress.getByAddress(new byte[]{(byte)(addr >>> 24), (byte)(addr >>> 16), (byte)(addr >>> 8), (byte)addr}); }
        catch (UnknownHostException impossible) { throw new AssertionError(impossible); }
    }
    static boolean contains(int network, int prefix, int addr) {
        return prefix == 0 || (addr >>> (32 - prefix)) == (network >>> (32 - prefix));
    }
    // Special-use, local and multicast destinations must never use a public relay.
    private static final int[][] RESERVED = {
            {0x00000000, 8}, {0x0a000000, 8}, {0x64400000, 10}, {0x7f000000, 8},
            {0xa9fe0000, 16}, {0xac100000, 12}, {0xc0000000, 24}, {0xc0000200, 24},
            {0xc01fc400, 24}, {0xc034c100, 24}, {0xc0586300, 24}, {0xc0a80000, 16},
            {0xc0af3000, 24}, {0xc6120000, 15}, {0xc6336400, 24}, {0xcb007100, 24},
            {0xe0000000, 3}
    };
    static boolean publicAddress(int addr) {
        for (int[] block : RESERVED) if (contains(block[0], block[1], addr)) return false;
        return true;
    }
    static int half(byte[] b, int i) { return (b[i] & 255) << 8 | (b[i + 1] & 255); }
    static int word(byte[] b, int i) { return half(b, i) << 16 | half(b, i + 2); }
    static void putHalf(byte[] b, int i, int v) { b[i] = (byte)(v >>> 8); b[i + 1] = (byte)v; }
    private static void putWord(byte[] b, int i, int v) { putHalf(b, i, v >>> 16); putHalf(b, i + 2, v); }
    private static void ipChecksum(byte[] b, int length) {
        putHalf(b, 10, 0); putHalf(b, 10, checksum(sum(0, b, 0, length)));
    }
    private static int sum(int sum, byte[] bytes, int offset, int count) {
        for (; count >= 2; offset += 2, count -= 2) sum += half(bytes, offset);
        if (count == 1) sum += (bytes[offset] & 255) << 8;
        return sum;
    }
    private static int checksum(int sum) {
        while ((sum >>> 16) != 0) sum = (sum & 65535) + (sum >>> 16);
        return ~sum & 65535;
    }
}
