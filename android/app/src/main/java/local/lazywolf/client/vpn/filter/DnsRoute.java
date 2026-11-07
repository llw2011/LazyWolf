package local.lazywolf.client.vpn.filter;

/** Keep resolver routing separate from the special system-broker UID permission. */
final class DnsRoute {
    static final int VIRTUAL = 0xc0000235; // 192.0.2.53
    private final boolean domainRules;
    DnsRoute(boolean domainRules) { this.domainRules = domainRules; }
    static boolean broker(int address, int port) { return address == VIRTUAL && port == 53; }
    boolean canReplyLocallyToDenied(int address, int port) { return domainRules && broker(address, port); }
    boolean resolves(int address, int port, boolean publicDestination) {
        return broker(address, port) || domainRules && port == 53 && publicDestination;
    }
}
