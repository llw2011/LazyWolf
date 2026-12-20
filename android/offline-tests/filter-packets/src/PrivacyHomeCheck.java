package local.lazywolf.client.vpn.filter;

public final class PrivacyHomeCheck {
    private static int checks;
    private static void check(boolean pass,String why){checks++;if(!pass)throw new AssertionError(why);}
    private static IpPacket packet(int from,int to,int sourcePort,int targetPort) {
        byte[] bytes=IpPacket.udpReply(from,to,sourcePort,targetPort,new byte[]{1,2,3},3);
        return IpPacket.parse(bytes,bytes.length);
    }
    public static void main(String[] args) {
        int local=IpPacket.address("10.66.66.5"),home=IpPacket.address("10.66.67.2");
        IpPacket out=packet(local,home,41000,443),in=packet(home,local,443,41000);
        int[] seen={0};
        PrivacyHomeGate.Owner owner=(protocol,key)->{
            check(protocol==IpPacket.UDP,"actual UDP protocol");
            check(key.localPort==41000&&key.remotePort==443&&key.dst==home,"owner tuple is always app to home");
            seen[0]++;return 10123;
        };
        PrivacyHomeGate allowed=new PrivacyHomeGate(uid->uid==10123,owner,10999);
        check(allowed.allows(out,false),"allowed upload");
        check(allowed.allows(in,true),"allowed return");
        check(seen[0]==2,"both directions recheck owner");
        PrivacyHomeGate blocked=new PrivacyHomeGate(uid->false,owner,10999);
        check(!blocked.allows(out,false),"blocked upload never reaches WireGuard");
        check(!blocked.allows(in,true),"blocked return never reaches app");
        int[] outgoingDenials = {0};
        PrivacyHomeGate directed = new PrivacyHomeGate(uid -> false, uid -> { outgoingDenials[0]++; return false; }, owner, 10999);
        check(!directed.allows(in, true) && outgoingDenials[0] == 0, "return checks are silent");
        check(!directed.allows(out, false) && outgoingDenials[0] == 1, "outbound denial attributed once");
        byte[] frame = new byte[40];
        frame[0] = 0x45; frame[9] = IpPacket.TCP; frame[32] = 0x50;
        IpPacket.putHalf(frame, 2, 40); IpPacket.putHalf(frame, 20, 41000); IpPacket.putHalf(frame, 22, 443);
        PrivacyHomeGate tcpGate = new PrivacyHomeGate(uid -> false, uid -> { outgoingDenials[0]++; return false; },
                (protocol, key) -> 10123, 10999);
        IpPacket tcp = IpPacket.parse(frame, frame.length);
        for (int response : new int[]{16, 20, 17}) {
            frame[33] = (byte)response;
            check(!tcpGate.allows(tcp, false) && outgoingDenials[0] == 1, "TCP response/control denied quietly");
        }
        frame[33] = 2;
        check(!tcpGate.allows(tcp, false) && outgoingDenials[0] == 2, "outbound TCP SYN credited");
        check(!new PrivacyHomeGate(uid->true,(p,k)->-1,10999).allows(out,false),"unknown UID fails closed");
        check(!new PrivacyHomeGate(uid->true,(p,k)->10999,10999).allows(out,false),"own UID cannot masquerade");
        check(!new PrivacyHomeGate(uid->{throw new IllegalStateException();},owner,10999).allows(out,false),"policy failure closes");
        check(!new PrivacyHomeGate(uid->true,(p,k)->{throw new IllegalStateException();},10999).allows(out,false),"owner failure closes");
        out.bytes[6]=0x20;
        IpPacket fragment=IpPacket.parse(out.bytes,out.bytes.length);
        check(!allowed.allows(fragment,false),"fragment cannot bypass identity");
        check(new PrivacyHomeGate(null,(p,k)->{throw new AssertionError();},10999).allows(fragment,false),"legacy home path preserved without privacy rules");
        out.bytes[6]=0;out.bytes[9]=1;
        IpPacket icmp=IpPacket.parse(out.bytes,out.bytes.length);
        check(!allowed.allows(icmp,false),"unattributable protocol refused in privacy mode");
        System.out.println("Home privacy checks passed: "+checks);
    }
}
