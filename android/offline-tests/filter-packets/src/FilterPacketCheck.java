package local.lazywolf.client.vpn.filter;

import java.nio.ByteBuffer;
import java.util.Arrays;

/** Checks complete packets with a byte-based checksum independent from the production implementation. */
public final class FilterPacketCheck {
    private static int assertions;
    private static void check(boolean ok, String why) {
        assertions++;
        if (!ok) throw new AssertionError(why);
    }
    private static int fold(byte[] bytes) {
        int sum = 0;
        for (int i = 0; i < bytes.length; i++) {
            sum += (bytes[i] & 255) << ((i & 1) == 0 ? 8 : 0);
            sum = (sum & 65535) + (sum >>> 16);
        }
        return sum;
    }
    private static void checksum(byte[] raw) {
        IpPacket p = IpPacket.parse(raw, raw.length);
        check(p != null && fold(Arrays.copyOf(raw, p.ipHeader)) == 65535, "IPv4 checksum");
        int transport = raw.length - p.ipHeader;
        ByteBuffer pseudo = ByteBuffer.allocate(12 + transport);
        pseudo.put(raw, 12, 8).put((byte)0).put((byte)p.protocol).putShort((short)transport)
                .put(raw, p.ipHeader, transport);
        check(fold(pseudo.array()) == 65535, "transport checksum");
    }
    public static void main(String[] args) {
        int local = IpPacket.address("10.66.66.5"), web = IpPacket.address("1.1.1.1");
        byte[] tcp = ByteBuffer.allocate(43).put((byte)0x45).put((byte)0).putShort((short)43)
                .putInt(0x12404000).put((byte)64).put((byte)6).putShort((short)0).putInt(local).putInt(web)
                .putShort((short)35123).putShort((short)443).putInt(99).putInt(0).putShort((short)0x5002)
                .putShort((short)4096).putInt(0).put(new byte[]{1, 2, 3}).array();
        IpPacket p = IpPacket.parse(tcp, tcp.length);
        check(p != null && p.tcp() && p.initialSyn() && p.sequence() == 99 && p.sourcePort() == 35123, "SYN parse");
        byte[] denied = tcp.clone();
        int rstSize = IpPacket.parse(denied, denied.length).rejectNewSyn();
        check(rstSize == 40, "RST size");
        denied = Arrays.copyOf(denied, rstSize);
        checksum(denied);
        IpPacket rst = IpPacket.parse(denied, denied.length);
        check(rst.source == web && rst.destination == local && rst.sourcePort() == 443 && rst.destinationPort() == 35123
                && denied[33] == 0x14 && IpPacket.word(denied, 28) == 103, "RST tuple and ack includes TFO data");
        check(rst.rejectNewSyn() == 0, "never answer a reset with a reset");
        p.reflect(IpPacket.address("203.0.113.42"), local, 24001, 34009);
        checksum(tcp);
        p = IpPacket.parse(tcp, tcp.length);
        check(p.sourcePort() == 24001 && p.destinationPort() == 34009 && p.destination == local, "outbound alias");
        p.reflect(web, local, 443, 35123);
        checksum(tcp);
        check(tcp[40] == 1 && tcp[42] == 3, "TCP preserved odd payload");
        tcp[6] = 0x20;
        check(!IpPacket.parse(tcp, tcp.length).tcp(), "fragment refused for public relay");
        tcp[6] = 0;
        tcp[32] = (byte)0xf0;
        check(!IpPacket.parse(tcp, tcp.length).tcp(), "bad TCP option length");
        tcp[3]--;
        check(IpPacket.parse(tcp, tcp.length) == null, "truncated IPv4");
        byte[] udp = IpPacket.udpReply(web, local, 443, 35001, new byte[]{9, 18, 27}, 3);
        checksum(udp);
        p = IpPacket.parse(udp, udp.length);
        check(p.udp() && p.source == web && p.destination == local && p.sourcePort() == 443
                && p.destinationPort() == 35001 && udp[30] == 27, "UDP return tuple and payload");
        udp[25]++;
        check(!IpPacket.parse(udp, udp.length).udp(), "bad UDP length");
        checksum(IpPacket.udpReply(web, local, 443, 35001, new byte[0], 0));
        for (String rejected : new String[]{"0.0.0.1", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1",
                "172.31.255.255", "192.0.0.8", "192.0.2.53", "192.88.99.1", "192.168.1.1", "198.18.1.2",
                "198.51.100.1", "203.0.113.42", "224.0.0.1", "255.255.255.255"})
            check(!IpPacket.publicAddress(IpPacket.address(rejected)), "special-use range");
        check(IpPacket.publicAddress(web) && IpPacket.publicAddress(IpPacket.address("104.154.89.105")), "normal public");
        check(IpPacket.contains(IpPacket.address("10.66.67.0"), 25, IpPacket.address("10.66.67.127"))
                && !IpPacket.contains(IpPacket.address("10.66.67.0"), 25, IpPacket.address("10.66.67.128")), "route clipping");
        byte[] dns = {0, 5, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'w','w','w', 0, 0, 1, 0, 1};
        check(FilterDns.questionEnd(dns) == dns.length, "valid standard question");
        dns[12] = (byte)0xc0;
        check(FilterDns.questionEnd(dns) < 0, "compressed pointer not trusted");
        dns[12] = 3; dns[2] = (byte)0x80;
        check(FilterDns.questionEnd(dns) < 0, "response rejected");
        System.out.println("PASS filter packet checks: " + assertions);
    }
}
