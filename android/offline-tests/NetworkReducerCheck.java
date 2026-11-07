package local.lazywolf.client.vpn;

import java.net.InetAddress;
import java.util.List;
import java.util.Set;

/** Runs the production reducer on a JVM; does not access device networks. */
public final class NetworkReducerCheck {
    private static InetAddress ip(int a, int b, int c, int d) throws Exception {
        return InetAddress.getByAddress(new byte[] {(byte) a, (byte) b, (byte) c, (byte) d});
    }

    private static void present(Object value, String message) {
        if (value == null) throw new AssertionError(message);
    }

    private static void absent(Object value, String message) {
        if (value != null) throw new AssertionError(message);
    }

    public static void main(String[] args) throws Exception {
        var state = new AvailableNetworkState<String>();
        var addr = ip(192, 0, 2, 10);
        var dnsA = ip(192, 0, 2, 53);
        var dnsB = ip(192, 0, 2, 54);
        var routeA = new DefaultRouteHint("192.0.2.1", "wifi0", 1);
        var routeB = new DefaultRouteHint("192.0.2.2", "wifi0", 1);
        var addresses = List.of(addr);

        present(NetWatcherKt.ipv4DefaultRouteHint(addr, 0, "192.0.2.1", "wifi0", 1),
            "IPv4 default route was ignored");
        absent(NetWatcherKt.ipv4DefaultRouteHint(addr, 24, "192.0.2.1", "wifi0", 1),
            "non-default route was included");
        absent(NetWatcherKt.ipv4DefaultRouteHint(InetAddress.getByAddress(new byte[16]), 0, null, null, null),
            "IPv6 default route was included");
        if (routeA.toString().contains("192.0.2.1") || routeA.toString().contains("wifi0"))
            throw new AssertionError("route diagnostic leaked gateway or interface");

        present(state.initial(), "initial snapshot missing");
        absent(state.available("wifi"), "unready network became visible");
        absent(state.capabilities("wifi", false), "addressless network became visible");
        var first = state.linkProperties("wifi", addresses, List.of(dnsA, dnsB), Set.of(routeA));
        present(first, "ready network was not published");
        if (!first.getAddresses().equals("192.0.2.10")) throw new AssertionError("wrong address");
        absent(state.linkProperties("wifi", addresses, List.of(dnsA, dnsB, dnsA), Set.of(routeA)),
            "duplicate DNS or unchanged route caused a notification");
        present(state.linkProperties("wifi", addresses, List.of(dnsB, dnsA), Set.of(routeA)),
            "DNS priority change was lost");
        present(state.linkProperties("wifi", addresses, List.of(dnsB, dnsA), Set.of(routeA, routeB)),
            "new default route was lost");
        absent(state.linkProperties("wifi", addresses, List.of(dnsB, dnsA), Set.of(routeB, routeA)),
            "route ordering caused a duplicate notification");
        present(state.linkProperties("wifi", addresses, List.of(dnsB, dnsA), Set.of(routeB)),
            "default route removal was lost");

        absent(state.available("vpn"), "VPN appeared before metadata");
        absent(state.capabilities("vpn", true), "VPN appeared in physical networks");
        absent(state.linkProperties("vpn", addresses, List.of(dnsA), Set.of(routeA)),
            "VPN link properties affected physical networks");
        absent(state.available("mobile"), "unready mobile network appeared");
        absent(state.capabilities("mobile", false), "addressless mobile network appeared");
        present(state.linkProperties("mobile", addresses, List.of(dnsA), Set.of(routeA)),
            "same-address physical replacement was lost");
        present(state.lost("wifi"), "loss of one ready network was lost");
        absent(state.linkProperties("wifi", addresses, List.of(dnsA), Set.of(routeA)),
            "late properties revived a lost network");
        present(state.lost("mobile"), "loss of final network was lost");
        System.out.println("Production network reducer checks passed");
    }
}
