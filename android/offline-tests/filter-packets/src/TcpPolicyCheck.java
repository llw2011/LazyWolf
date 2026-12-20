package local.lazywolf.client.vpn.filter;

import android.net.Network;
import android.net.VpnService;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

/** Exercise the production TCP mapping and revocation on a host with no Android VPN. */
public final class TcpPolicyCheck {
    private static final int WEB = IpPacket.address("192.0.2.8");
    private static final int APP = 10001, OTHER = 10002, RESOLVER = 1051;

    private static void check(boolean ok, String what) {
        if (!ok) throw new AssertionError(what);
    }

    private static IpPacket packet(Tuple tuple, boolean syn) {
        byte[] bytes = new byte[40];
        bytes[0] = 0x45; bytes[9] = 6; bytes[32] = 0x50; bytes[33] = (byte) (syn ? 2 : 16);
        ByteBuffer.wrap(bytes).putInt(16, tuple.dst);
        IpPacket.putHalf(bytes, 20, tuple.localPort);
        IpPacket.putHalf(bytes, 22, tuple.remotePort);
        return new IpPacket(bytes, bytes.length);
    }

    private static void admit(FilterTcp tcp, FilterEngine engine, int uid, Tuple tuple) {
        engine.nextUid = uid;
        tcp.reflect(packet(tuple, true), 1);
        check(tcp.reflect(packet(tuple, false), 2) == 40, "newly admitted flow");
    }

    private static Field field(Class<?> type, String name) throws ReflectiveOperationException {
        Field field = type.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }

    private static void revokeEstablished() throws Exception {
        FilterEngine engine = new FilterEngine();
        Tuple app = new Tuple(31000, WEB, 443), other = new Tuple(31001, WEB, 443);
        Tuple broker = new Tuple(31002, DnsRoute.VIRTUAL, 53), directDns = new Tuple(31003, WEB, 53);
        InetAddress loopback = InetAddress.getByName("127.0.0.1");
        try (FilterTcp tcp = new FilterTcp(engine);
             ServerSocket listener = new ServerSocket(0, 1, loopback);
             Socket client = new Socket(loopback, listener.getLocalPort());
             Socket upstream = listener.accept()) {
            admit(tcp, engine, APP, app);
            admit(tcp, engine, OTHER, other);
            admit(tcp, engine, RESOLVER, broker);
            admit(tcp, engine, OTHER, directDns);
            // Attach real, connected sockets at the point reached after the Android kernel
            // accepts the reflected flow. No platform socket protection is available here.
            Map<?, ?> outgoing = (Map<?, ?>) field(FilterTcp.class, "outgoing").get(tcp);
            Object flow = outgoing.get(app);
            field(flow.getClass(), "client").set(flow, client);
            field(flow.getClass(), "upstream").set(flow, upstream);
            client.setSoTimeout(5000);
            upstream.getOutputStream().write(7);
            check(client.getInputStream().read() == 7, "data before restriction");

            engine.blockedUid = APP;
            engine.domainRules = true;
            tcp.recheckPolicy(uid -> uid == OTHER, RESOLVER);
            check(client.isClosed() && upstream.isClosed(), "both ends closed on revoke");
            check(tcp.reflect(packet(app, false), 3) == 0, "established blocked flow");
            check(tcp.reflect(packet(other, false), 3) == 40, "unrelated flow preserved");
            check(tcp.reflect(packet(broker, false), 3) == 40, "system DNS broker preserved");
            check(tcp.reflect(packet(directDns, false), 3) == 0, "old raw port 53 mapping removed");
            engine.blockedUid = -1;
            tcp.recheckPolicy(uid -> true, RESOLVER);
            check(tcp.reflect(packet(app, false), 4) == 0, "restoring cannot revive an old stream");
            admit(tcp, engine, APP, app);
        }
    }

    private static void revokeDuringSyn() throws Exception {
        FilterEngine engine = new FilterEngine();
        Tuple tuple = new Tuple(32000, WEB, 443);
        try (FilterTcp tcp = new FilterTcp(engine)) {
            engine.nextUid = APP;
            engine.pauseAdmission = true;
            Thread syn = new Thread(() -> tcp.reflect(packet(tuple, true), 1));
            Thread save = new Thread(() -> {
                engine.blockedUid = APP;
                tcp.recheckPolicy(uid -> uid != APP, RESOLVER);
            });
            AtomicReference<Throwable> failure = new AtomicReference<>();
            syn.setUncaughtExceptionHandler((thread, error) -> failure.set(error));
            save.setUncaughtExceptionHandler((thread, error) -> failure.set(error));
            syn.start();
            try {
                check(engine.checked.await(5, TimeUnit.SECONDS), "SYN stopped after its old decision");
                save.start();
                // The save either took the mapping lock or is waiting for the paused SYN.
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                while (save.isAlive() && save.getState() != Thread.State.BLOCKED) {
                    check(System.nanoTime() < deadline, "save reached mapping lock");
                    Thread.yield();
                }
            } finally {
                engine.resume.countDown();
                syn.join(5000); save.join(5000);
            }
            check(!syn.isAlive() && !save.isAlive(), "admission and save completed");
            if (failure.get() != null) throw new AssertionError("concurrent policy check", failure.get());
            check(tcp.reflect(packet(tuple, false), 2) == 0, "racing SYN cannot outlive restriction");
        }
    }

    public static void main(String[] args) throws Exception {
        revokeEstablished();
        revokeDuringSyn();
        System.out.println("PASS TCP policy changes: established sockets, unrelated app, DNS, restore, racing SYN");
    }
}

/** Host fixture for the Android UID lookup and physical network used by FilterTcp. */
final class FilterEngine {
    final int local = IpPacket.address("127.0.0.1");
    final AtomicLong tcpUp = new AtomicLong(), tcpDown = new AtomicLong();
    final VpnService service = null;
    final FilterDns dns = null;
    final FlowObservation observation = null;
    final CountDownLatch checked = new CountDownLatch(1), resume = new CountDownLatch(1);
    final Network network = null;
    int nextUid;
    volatile int blockedUid = -1;
    boolean domainRules, pauseAdmission;

    int outboundOwner(int protocol, Tuple key) {
        int decision = nextUid == blockedUid ? -1 : nextUid;
        if (pauseAdmission) {
            checked.countDown();
            try {
                if (!resume.await(10, TimeUnit.SECONDS)) throw new AssertionError("SYN did not resume");
            } catch (InterruptedException e) { throw new AssertionError(e); }
        }
        return decision;
    }
    static boolean brokerDns(Tuple key) { return DnsRoute.broker(key.dst, key.remotePort); }
    boolean resolvesDns(int dst, int port) { return new DnsRoute(domainRules).resolves(dst, port, true); }
    boolean canReachPublic(int dst) { return true; }
    boolean canDispatchDns(int uid, Tuple key) { return uid != blockedUid; }
    FilterEngine path() { return this; }
    void signal() {}
    void fail() { throw new AssertionError("unexpected engine failure"); }
}
