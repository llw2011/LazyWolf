package local.lazywolf.client.vpn.filter;

import android.net.ConnectivityManager;
import android.net.IpPrefix;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import java.net.Inet4Address;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/** Snapshot of the physical Network and its directly attached IPv4 destinations. */
@android.annotation.TargetApi(29)
final class FilterPath {
    static final FilterPath NONE = new FilterPath(null, Collections.emptyList());
    final Network network;
    final List<IpPrefix> local;
    private FilterPath(Network network, List<IpPrefix> local) { this.network = network; this.local = local; }

    @SuppressWarnings("deprecation")
    static FilterPath read(ConnectivityManager cm) {
        Network active = cm.getActiveNetwork();
        if (physical(cm, active)) return snapshot(cm, active);
        Network best = null;
        int bestScore = -1;
        for (Network n : cm.getAllNetworks()) {
            NetworkCapabilities cap = cm.getNetworkCapabilities(n);
            if (!physical(cap)) continue;
            int score = (cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) ? 4 : 0)
                    + (cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) ? 2 : 0);
            if (score > bestScore) { best = n; bestScore = score; }
        }
        return best == null ? NONE : snapshot(cm, best);
    }
    private static boolean physical(ConnectivityManager cm, Network n) {
        return n != null && physical(cm.getNetworkCapabilities(n));
    }
    private static boolean physical(NetworkCapabilities cap) {
        return cap != null && cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                && cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN);
    }
    private static FilterPath snapshot(ConnectivityManager cm, Network n) {
        LinkProperties properties = cm.getLinkProperties(n);
        if (properties == null) return NONE;
        List<IpPrefix> local = new ArrayList<>();
        for (RouteInfo r : properties.getRoutes()) {
            IpPrefix p = r.getDestination();
            if (p.getAddress() instanceof Inet4Address && p.getPrefixLength() != 0 && !r.hasGateway())
                local.add(p);
        }
        return new FilterPath(n, local);
    }
    boolean publicDestination(int addr) {
        if (network == null || !IpPacket.publicAddress(addr)) return false;
        for (IpPrefix prefix : local) if (IpPacket.contains(IpPacket.word(prefix.getAddress().getAddress(), 0),
                prefix.getPrefixLength(), addr)) return false;
        return true;
    }
    boolean same(FilterPath other) { return Objects.equals(network, other.network) && local.equals(other.local); }
}
