package local.lazywolf.client.vpn.filter;

import java.util.function.IntPredicate;

/** Pure packet/owner policy used for both directions of the home tunnel. */
final class PrivacyHomeGate {
    interface Owner { int find(int protocol, Tuple tuple); }
    private final IntPredicate allowed;
    private final Owner owner;
    private final int ownUid;
    PrivacyHomeGate(IntPredicate allowed, Owner owner, int ownUid) {
        this.allowed=allowed;this.owner=owner;this.ownUid=ownUid;
    }
    boolean allows(IpPacket packet, boolean returning) {
        if (allowed==null) return true;
        if (!packet.tcp() && !packet.udp()) return false;
        Tuple key=returning ? new Tuple(packet.destinationPort(),packet.source,packet.sourcePort())
                : new Tuple(packet.sourcePort(),packet.destination,packet.destinationPort());
        if (key.localPort==0 || key.remotePort==0) return false;
        try {
            int uid=owner.find(packet.protocol,key);
            return uid>=0 && uid!=ownUid && allowed.test(uid);
        } catch (RuntimeException ignored) { return false; }
    }
}
