package local.lazywolf.client.vpn.filter;

import android.net.Network;
import android.os.SystemClock;
import java.io.Closeable;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.function.IntPredicate;

/** Reflect authorized TCP into one local kernel listener; only protected upstreams leave the VPN. */
@android.annotation.TargetApi(29)
final class FilterTcp implements Closeable {
    static final int PEER = 0xcb00712a; // reserved TEST-NET-3; never a real upstream destination
    private static final int MAX_MAPPINGS = 512;
    private final FilterEngine engine;
    private final ServerSocket listener;
    private final Map<Tuple, Flow> outgoing = new HashMap<>();
    private final Map<Integer, Flow> aliases = new HashMap<>();
    private final ExecutorService copies = Executors.newCachedThreadPool();
    private final Semaphore streams = new Semaphore(32);
    private int nextAlias = 1024;
    private boolean closed;

    FilterTcp(FilterEngine engine) throws IOException {
        this.engine = engine;
        listener = new ServerSocket();
        try { listener.bind(new InetSocketAddress(IpPacket.inet(engine.local), 0), 32); }
        catch (IOException e) { listener.close(); throw e; }
    }
    void start() { new Thread(this::accept, "lazywolf-filter-tcp").start(); }

    // Called only by the TUN pump. Return the length of the packet to reinject.
    int reflect(IpPacket p, long now) {
        if (p.destination == PEER) {
            synchronized (this) {
                Flow f = aliases.get(p.destinationPort());
                if (closed || f == null || p.sourcePort() != listener.getLocalPort() || outgoing.get(f.key) != f)
                    return 0;
                f.lastSeen = now;
                p.reflect(f.key.dst, engine.local, f.key.remotePort, f.key.localPort);
                return p.length;
            }
        }
        if (p.sourcePort() == 0 || p.destinationPort() == 0) return 0;
        Tuple key = new Tuple(p.sourcePort(), p.destination, p.destinationPort());
        synchronized (this) {
            if (closed) return 0;
            boolean dns = engine.resolvesDns(key.dst, key.remotePort);
            if (!dns && !engine.canReachPublic(key.dst)) return 0;
            Flow f = outgoing.get(key);
            if (p.initialSyn()) {
                // Admission and insertion share the lock with policy changes. A SYN checked
                // before a save must not install a stale mapping after revocation finishes.
                int uid = engine.outboundOwner(IpPacket.TCP, key);
                if (uid < 0) { if (f != null) remove(f); return dns ? 0 : p.rejectNewSyn(); }
                if (f == null || f.sequence != p.sequence() || f.uid != uid) {
                    if (f != null) remove(f);
                    if (aliases.size() >= MAX_MAPPINGS) return 0;
                    do { nextAlias = nextAlias == 65535 ? 1024 : nextAlias + 1; }
                    while (aliases.containsKey(nextAlias));
                    f = new Flow(key, nextAlias, p.sequence(), uid, engine.path().network, dns, now);
                    aliases.put(f.alias, f);
                    outgoing.put(key, f);
                }
            }
            if (f == null) return 0;
            f.lastSeen = now;
            p.reflect(PEER, engine.local, f.alias, listener.getLocalPort());
            return p.length;
        }
    }

    private void accept() {
        try {
            while (true) {
                Socket socket = listener.accept();
                Flow flow;
                synchronized (this) {
                    flow = aliases.get(socket.getPort());
                    if (closed || flow == null || flow.accepted || outgoing.get(flow.key) != flow ||
                            !socket.getInetAddress().equals(IpPacket.inet(PEER)) || !streams.tryAcquire()) {
                        socket.close(); continue;
                    }
                    flow.accepted = true;
                    flow.stages = 1;
                    flow.client = socket;
                }
                try { copies.execute(() -> relay(flow)); }
                catch (RuntimeException e) { done(flow); }
            }
        } catch (IOException e) {
            synchronized (this) { if (!closed) engine.fail(); }
        }
    }
    private void relay(Flow f) {
        try {
            Socket client = f.client;
            if (f.dns) {
                DataInputStream in = new DataInputStream(client.getInputStream());
                DataOutputStream out = new DataOutputStream(client.getOutputStream());
                for (;;) {
                    int length = in.readUnsignedShort();
                    if (length < 17 || length > FilterDns.MAX_QUERY || !f.network.equals(engine.path().network)) break;
                    byte[] query = new byte[length]; in.readFully(query);
                    byte[] reply = engine.dns.resolve(f.network, query, 65535,
                            () -> !client.isClosed() && f.network.equals(engine.path().network) &&
                                    engine.canDispatchDns(f.uid, f.key));
                    if (!f.network.equals(engine.path().network)) break;
                    out.writeShort(reply.length); out.write(reply); out.flush();
                }
                return;
            }
            Socket upstream = new Socket();
            synchronized (this) {
                if (closed || outgoing.get(f.key) != f) { upstream.close(); return; }
                f.upstream = upstream;
            }
            upstream.bind(new InetSocketAddress(0)); // create native fd before protect()
            if (!engine.service.protect(upstream) || !f.network.equals(engine.path().network) ||
                    !engine.canReachPublic(f.key.dst)) throw new IOException();
            f.network.bindSocket(upstream);
            upstream.connect(new InetSocketAddress(IpPacket.inet(f.key.dst), f.key.remotePort), 8000);
            FlowObservation.Stream observed = engine.observation == null ? null :
                    engine.observation.connected(f.uid, f.key.dst, f.key.remotePort);
            synchronized (this) { f.stages++; }
            try {
                copies.execute(() -> {
                    try { copy(client, upstream, engine.tcpUp, observed, true); }
                    catch (IOException e) { f.closeSockets(); }
                    finally { done(f); }
                });
            } catch (RuntimeException e) { done(f); throw e; }
            copy(upstream, client, engine.tcpDown, observed, false);
        } catch (IOException | RuntimeException e) { f.closeSockets(); }
        finally { done(f); }
    }

    private static void copy(Socket from, Socket to, java.util.concurrent.atomic.AtomicLong bytes,
                             FlowObservation.Stream observed, boolean upload) throws IOException {
        InputStream in = from.getInputStream();
        OutputStream out = to.getOutputStream();
        byte[] buf = new byte[8192];
        for (int n; (n = in.read(buf)) >= 0;) {
            out.write(buf, 0, n);
            bytes.addAndGet(n);
            if (observed != null) {
                if (upload) observed.uploaded(buf, n);
                else observed.downloaded(n);
            }
        }
        if (!to.isClosed()) to.shutdownOutput();
    }
    private synchronized void done(Flow f) {
        if (--f.stages != 0) return;
        f.closeSockets();
        f.finished = SystemClock.elapsedRealtime();
        streams.release();
        engine.signal();
    }
    synchronized long expire(long now) {
        long next = Long.MAX_VALUE;
        for (Flow f : new ArrayList<>(aliases.values())) {
            // Retain return mappings during FIN/ACK, then reclaim the synthetic port.
            long until = f.finished != 0 ? f.finished + 30000 :
                    f.lastSeen + (f.accepted ? 300000 : 15000);
            if (until <= now) remove(f);
            else next = Math.min(next, until);
        }
        return next;
    }
    private void remove(Flow f) {
        outgoing.remove(f.key, f); aliases.remove(f.alias, f);
        f.closeSockets();
    }
    synchronized void recheckPolicy(IntPredicate allowed, int resolverUid) {
        Map<Integer, Boolean> decisions = new HashMap<>();
        for (Flow f : new ArrayList<>(outgoing.values())) {
            boolean broker = f.uid == resolverUid && FilterEngine.brokerDns(f.key);
            if ((!broker && !decisions.computeIfAbsent(f.uid, allowed::test)) ||
                    f.dns != engine.resolvesDns(f.key.dst, f.key.remotePort)) remove(f);
        }
    }
    synchronized void discardFlows() {
        for (Flow f : aliases.values()) f.closeSockets();
        outgoing.clear(); aliases.clear();
    }
    @Override public void close() {
        synchronized (this) { closed = true; discardFlows(); }
        quietly(listener);
        copies.shutdownNow();
    }
    private static void quietly(Closeable c) { if (c != null) try { c.close(); } catch (IOException ignored) {} }

    private static final class Flow {
        final Tuple key;
        final int alias, sequence, uid;
        final Network network;
        final boolean dns;
        long lastSeen, finished;
        int stages;
        boolean accepted;
        volatile Socket client, upstream;
        Flow(Tuple key, int alias, int sequence, int uid, Network network, boolean dns, long now) {
            this.key = key; this.alias = alias; this.sequence = sequence; this.uid = uid;
            this.network = network; this.dns = dns; this.lastSeen = now;
        }
        void closeSockets() { quietly(client); quietly(upstream); }
    }
}
