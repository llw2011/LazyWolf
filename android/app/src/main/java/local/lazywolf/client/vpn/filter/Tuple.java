package local.lazywolf.client.vpn.filter;

/** The local IP is fixed for a session; TCP and UDP have separate tables. */
final class Tuple {
    final int localPort, dst, remotePort;
    Tuple(int localPort, int dst, int remotePort) {
        this.localPort = localPort; this.dst = dst; this.remotePort = remotePort;
    }
    @Override public int hashCode() { return 31 * (31 * dst + localPort) + remotePort; }
    @Override public boolean equals(Object obj) {
        if (!(obj instanceof Tuple)) return false;
        Tuple other = (Tuple)obj;
        return localPort == other.localPort && dst == other.dst && remotePort == other.remotePort;
    }
}
