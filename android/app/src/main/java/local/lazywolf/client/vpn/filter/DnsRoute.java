package local.lazywolf.client.vpn.filter;

/** Keep resolver routing separate from the special system-broker UID permission. */
final class DnsRoute {
    static final int VIRTUAL = 0xc0000235; // 192.0.2.53
    private volatile boolean domainRules;
    DnsRoute(boolean domainRules) { this.domainRules = domainRules; }
    void setDomainRules(boolean domainRules) { this.domainRules = domainRules; }
    static boolean broker(int address, int port) { return address == VIRTUAL && port == 53; }
    static boolean resolverMayBroker(boolean virtualDns, boolean enabled, int uid, int resolverUid, int ownUid) {
        return virtualDns && enabled && resolverUid > 0 && uid == resolverUid && uid != ownUid;
    }
    static boolean attributableRequest(boolean fromApp, boolean virtualDns, int uid, int resolverUid) {
        return fromApp && !virtualDns && uid >= 0 && uid != resolverUid;
    }
    boolean canReplyLocallyToDenied(int address, int port) { return domainRules && broker(address, port); }
    boolean resolves(int address, int port, boolean publicDestination) {
        return broker(address, port) || domainRules && port == 53 && publicDestination;
    }
}
