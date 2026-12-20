package local.lazywolf.client.vpn.filter;

import android.annotation.TargetApi;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import java.io.Closeable;
import java.io.FileDescriptor;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.IntPredicate;
import local.lazywolf.client.vpn.TunPlan;

/** One pump owns every raw fd. Workers return data via bounded queues, never by closing a live TUN. */
@TargetApi(29)
final class FilterEngine implements Closeable {
    interface OutboundAdmission { boolean allows(int uid, boolean home); }
    static final int DNS = 0xc0000235;
    private static final long UDP_IDLE_MS = 60000;
    private static final int MAX_UDP = 64;
    final VpnService service;
    final int local;
    final FilterDns dns;
    final FlowObservation observation;
    private final OutboundAdmission outbound;
    final AtomicLong tcpUp = new AtomicLong(), tcpDown = new AtomicLong();
    private final AtomicLong udpUp = new AtomicLong(), udpDown = new AtomicLong(), homeUp = new AtomicLong(), homeDown = new AtomicLong();
    private final AtomicLong policyDenied = new AtomicLong(), unknownDenied = new AtomicLong();
    private final AtomicLong dnsBrokerChecks = new AtomicLong();
    private final AtomicLong dnsLocalDeniedReplies = new AtomicLong();
    private final AtomicLong homePrivacyDenied = new AtomicLong();
    private final boolean allowResolverDns;
    private final ConnectivityManager connectivity;
    private final int mtu, resolverUid;
    private final int[][] home;
    private final IntPredicate allowed;
    private final PrivacyHomeGate homePrivacy;
    private final DnsRoute dnsRoute;
    private final Runnable onFailure;
    private final CountDownLatch closeRequested = new CountDownLatch(1), released = new CountDownLatch(1);
    private final ThreadPoolExecutor dnsWorkers = new ThreadPoolExecutor(1, 4, 15, TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(16), r -> new Thread(r, "lazywolf-filter-dns"));
    private final ArrayBlockingQueue<DnsReply> answers = new ArrayBlockingQueue<>(32);
    private final Map<Tuple, UdpFlow> udp = new HashMap<>();
    private final Object state = new Object();
    private final ParcelFileDescriptor realTun;
    private ParcelFileDescriptor bridge, pendingWorker, wakeRead, wakeWrite;
    private FilterTcp tcp;
    private volatile boolean closing, failed, peerGone, networkChanged = true;
    private boolean watching;
    private volatile FilterPath physical = FilterPath.NONE;
    private final FilterPolicyDispatch dispatch = new FilterPolicyDispatch();

    private FilterEngine(VpnService service, ParcelFileDescriptor tun, TunPlan plan, IntPredicate allowed,
                         boolean allowResolverDns, IntPredicate privacyAllowed, Set<String> blockedDomains,
                         FlowObservation observation, OutboundAdmission outbound, Runnable onFailure) {
        this.realTun = tun; this.service = service; this.allowed = allowed; this.onFailure = onFailure;
        this.observation = observation;
        this.outbound = outbound;
        this.allowResolverDns = allowResolverDns;
        resolverUid = Process.getUidForName("dns");
        this.homePrivacy = new PrivacyHomeGate(privacyAllowed,
                uid -> outbound != null && uid != resolverUid ? outbound.allows(uid, true) : privacyAllowed.test(uid),
                this::connectionOwner, Process.myUid());
        this.dnsRoute = new DnsRoute(!blockedDomains.isEmpty());
        this.dns = new FilterDns(blockedDomains);
        this.local = IpPacket.address(plan.getAddress()); this.mtu = plan.getMtu();
        home = new int[plan.getRoutes().size()][2];
        for (int i = 0; i < home.length; i++) {
            TunPlan.Route r = plan.getRoutes().get(i);
            int addr = IpPacket.address(r.getAddress()), prefix = r.getPrefixLength();
            if (prefix < 24 || prefix > 32 || !IpPacket.contains(0x0a424200, 23, addr))
                throw new IllegalArgumentException("filter_routes");
            home[i][0] = addr; home[i][1] = prefix;
        }
        connectivity = service.getSystemService(ConnectivityManager.class);
    }

    void applyPolicy(Set<String> domains) {
        dispatch.change(() -> {
            dns.replaceDomains(domains);
            dnsRoute.setDomainRules(!domains.isEmpty());
        });
        tcp.recheckPolicy(this::allowsApp, allowResolverDns && resolverUid > 0 ? resolverUid : -1);
    }

    static FilterEngine start(VpnService service, ParcelFileDescriptor tun, TunPlan plan,
                              IntPredicate allowed, boolean allowResolverDns, IntPredicate privacyAllowed,
                              Set<String> blockedDomains, FlowObservation observation, OutboundAdmission outbound,
                              Runnable onFailure) throws IOException {
        FilterEngine engine = null;
        try {
            engine = new FilterEngine(service, tun, plan, allowed, allowResolverDns, privacyAllowed, blockedDomains, observation, outbound, onFailure);
            engine.open();
            return engine;
        } catch (Exception | LinkageError error) {
            if (engine == null) quietly(tun);
            else engine.cleanup();
            throw new IOException("filter_start");
        }
    }
    private void open() throws Exception {
        ParcelFileDescriptor[] data = socketPair(OsConstants.SOCK_SEQPACKET);
        bridge = data[0]; pendingWorker = data[1];
        ParcelFileDescriptor[] signal = socketPair(OsConstants.SOCK_STREAM);
        wakeRead = signal[0]; wakeWrite = signal[1];
        // The service establishes the real TUN with Builder.setBlocking(false).
        // Socket creation flags are available on API 29; Os.fcntlInt is API 30.
        tcp = new FilterTcp(this);
        connectivity.registerNetworkCallback(new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), callback);
        watching = true;
        tcp.start();
        new Thread(this::pump, "lazywolf-filter-tun").start();
    }
    private static ParcelFileDescriptor[] socketPair(int type) throws IOException, ErrnoException {
        FileDescriptor left = new FileDescriptor(), right = new FileDescriptor();
        try {
            Os.socketpair(OsConstants.AF_UNIX, type | OsConstants.SOCK_NONBLOCK, 0, left, right);
            ParcelFileDescriptor first = ParcelFileDescriptor.dup(left);
            try { return new ParcelFileDescriptor[]{first, ParcelFileDescriptor.dup(right)}; }
            catch (IOException | RuntimeException e) { first.close(); throw e; }
        } finally { closeRaw(left); closeRaw(right); }
    }
    private final ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
        @Override public void onAvailable(Network n) { changed(); }
        @Override public void onLost(Network n) { changed(); }
        @Override public void onCapabilitiesChanged(Network n, NetworkCapabilities c) { changed(); }
        @Override public void onLinkPropertiesChanged(Network n, LinkProperties p) { changed(); }
        private void changed() { networkChanged = true; signal(); }
    };
    private void updatePhysical() {
        networkChanged = false;
        FilterPath next = FilterPath.read(connectivity);
        if (!physical.same(next)) {
            physical = next;
            tcp.discardFlows(); clearUdp();
        }
    }
    FilterPath path() { return physical; }
    boolean canReachPublic(int address) { return !closing && !failed && !peerGone && physical.publicDestination(address); }
    // Domain rules cover ordinary public DNS too. Otherwise an application
    // could bypass them simply by using its own UDP/TCP port-53 resolver.
    boolean resolvesDns(int address, int port) {
        return dnsRoute.resolves(address, port, canReachPublic(address));
    }
    static boolean brokerDns(Tuple key) { return DnsRoute.broker(key.dst, key.remotePort); }
    int outboundOwner(int protocol, Tuple key) {
        return owner(protocol, key, true);
    }
    private int replyOwner(int protocol, Tuple key) {
        return owner(protocol, key, false);
    }
    private int owner(int protocol, Tuple key, boolean fromApp) {
        boolean dnsTarget = brokerDns(key);
        int uid = connectionOwner(protocol, key);
        if (uid < 0) { unknownDenied.incrementAndGet(); return -1; }
        // Only the dedicated system resolver may broker queries for applications.
        // Returned DNS traffic does not imply authorization for a public socket.
        if (DnsRoute.resolverMayBroker(dnsTarget, allowResolverDns, uid, resolverUid, Process.myUid())) {
            dnsBrokerChecks.incrementAndGet(); return uid;
        }
        if (allowsApp(uid, DnsRoute.attributableRequest(fromApp, dnsTarget, uid, resolverUid))) return uid;
        policyDenied.incrementAndGet();
        if (observation != null) observation.denied(uid, protocol, key.dst, key.remotePort);
        return -1;
    }
    private boolean allowsApp(int uid) {
        return allowsApp(uid, false);
    }
    private boolean allowsApp(int uid, boolean outboundRequest) {
        if (uid == Process.myUid()) return false;
        try { return outboundRequest && outbound != null ? outbound.allows(uid, false) : allowed.test(uid); }
        catch (RuntimeException ignored) { return false; }
    }
    boolean canDispatchDns(int uid, Tuple key) {
        if (uid < 0 || closing || failed || peerGone || !resolvesDns(key.dst, key.remotePort)) return false;
        return DnsRoute.resolverMayBroker(brokerDns(key), allowResolverDns, uid, resolverUid, Process.myUid()) ||
                allowsApp(uid);
    }
    private int connectionOwner(int protocol, Tuple key) {
        try {
            return connectivity.getConnectionOwnerUid(protocol,
                    new InetSocketAddress(IpPacket.inet(local), key.localPort),
                    new InetSocketAddress(IpPacket.inet(key.dst), key.remotePort));
        } catch (RuntimeException e) { return -1; }
    }
    // Explicit privacy restrictions include the home tunnel. Old public-only
    // settings retain their home behavior when there is no privacy restriction.
    // Android cannot attribute ICMP/fragments with this API; while this gate is
    // active they must not become an unattributed route around a blocked UID.
    private boolean homeAllowed(IpPacket packet, boolean returning) {
        if (homePrivacy.allows(packet, returning)) return true;
        homePrivacyDenied.incrementAndGet(); return false;
    }
    ParcelFileDescriptor takeWorkerFd() throws IOException {
        synchronized (state) {
            if (closing || failed || peerGone || pendingWorker == null) throw new IOException("filter_closed");
            ParcelFileDescriptor out = pendingWorker;
            pendingWorker = null;
            return out;
        }
    }
    void signal() {
        synchronized (state) {
            if (wakeWrite != null) try { Os.write(wakeWrite.getFileDescriptor(), WAKE, 0, 1); }
            catch (ErrnoException | IOException ignored) { /* A full nonblocking pipe is readable. */ }
        }
    }
    private static final byte[] WAKE = {1};
    void fail() { failed = true; signal(); }

    private void pump() {
        try {
            loop();
        } catch (Exception | LinkageError e) { failed = true; }
        finally {
            // Native worker death is reconciled by the existing controller. Drop
            // all flows now and keep the real VPN alive as a black hole until the
            // controller explicitly stops or replaces it. Never spin on peer HUP.
            stopRelays();
            quietly(bridge);
            if (!closing) {
                if (failed && !peerGone) {
                    new android.os.Handler(android.os.Looper.getMainLooper()).post(() -> {
                        if (!closing) onFailure.run();
                    });
                }
                boolean interrupted = false;
                while (!closing) try { closeRequested.await(); } catch (InterruptedException e) { interrupted = true; }
                if (interrupted) Thread.currentThread().interrupt();
            }
            cleanup(); released.countDown();
        }
    }
    private void loop() throws Exception {
        byte[] packet = new byte[65535], signalBytes = new byte[256];
        while (!closing && !failed && !peerGone) {
            if (networkChanged) updatePhysical();
            long now = SystemClock.elapsedRealtime(), next = tcp.expire(now);
            for (Iterator<UdpFlow> it = udp.values().iterator(); it.hasNext();) {
                UdpFlow f = it.next();
                long until = f.lastSeen + UDP_IDLE_MS;
                if (until <= now) { it.remove(); f.close(); } else next = Math.min(next, until);
            }
            ArrayList<UdpFlow> flows = new ArrayList<>(udp.values());
            StructPollfd[] fds = new StructPollfd[3 + flows.size()];
            fds[0] = watch(realTun); fds[1] = watch(bridge); fds[2] = watch(wakeRead);
            for (int i = 0; i < flows.size(); i++) fds[i + 3] = watch(flows.get(i).fd);
            int timeout = next == Long.MAX_VALUE ? -1 : (int)Math.min(Integer.MAX_VALUE, Math.max(0, next - SystemClock.elapsedRealtime()));
            try { Os.poll(fds, timeout); }
            catch (ErrnoException e) { if (e.errno == OsConstants.EINTR) continue; throw e; }
            if (closing || failed) return;
            if (bad(fds[1])) { peerGone = true; return; }
            if (bad(fds[0]) || bad(fds[2])) { fail(); return; }
            if (ready(fds[2])) {
                read(wakeRead, signalBytes);
                if (networkChanged) updatePhysical();
                for (DnsReply reply; (reply = answers.poll()) != null;) deliverDnsReply(reply);
            }
            if (ready(fds[1])) {
                int n = read(bridge, packet);
                if (n == 0) { peerGone = true; return; }
                IpPacket p = IpPacket.parse(packet, n);
                if (p != null && p.length <= mtu && p.destination == local && isHome(p.source) && homeAllowed(p, true)) {
                    if (write(realTun, packet, n)) homeDown.incrementAndGet();
                }
            }
            if (ready(fds[0])) {
                int n = read(realTun, packet);
                if (n == 0) { fail(); return; }
                IpPacket p = IpPacket.parse(packet, n);
                if (p != null && p.source == local && p.length <= mtu) fromApp(p);
            }
            for (int i = 0; i < flows.size(); i++) {
                UdpFlow f = flows.get(i);
                if (udp.get(f.key) != f) continue;
                if (bad(fds[i + 3])) { dropUdp(f); continue; }
                if (ready(fds[i + 3])) receiveUdp(f, packet);
            }
        }
    }
    private void fromApp(IpPacket p) throws Exception {
        if (isHome(p.destination)) {
            if (!homeAllowed(p, false)) return;
            try { if (write(bridge, p.bytes, p.length)) homeUp.incrementAndGet(); }
            catch (ErrnoException e) {
                if (e.errno == OsConstants.EPIPE || e.errno == OsConstants.ECONNRESET) peerGone = true;
                else throw e;
            }
            return;
        }
        if (physical.network == null) return;
        if (p.tcp()) {
            int length = tcp.reflect(p, SystemClock.elapsedRealtime());
            if (length != 0) write(realTun, p.bytes, length);
        } else if (p.udp()) sendUdp(p);
    }
    private boolean isHome(int addr) {
        for (int[] r : home) if (IpPacket.contains(r[0], r[1], addr)) return true;
        return false;
    }
    private void sendUdp(IpPacket p) throws Exception {
        long generation = dispatch.generation();
        Tuple key = new Tuple(p.sourcePort(), p.destination, p.destinationPort());
        boolean dnsTarget = resolvesDns(key.dst, key.remotePort);
        if (key.localPort == 0 || key.remotePort == 0 || (!dnsTarget && !canReachPublic(key.dst))) return;
        int uid = outboundOwner(IpPacket.UDP, key);
        UdpFlow f = udp.get(key);
        if (f != null && f.uid != uid) { dropUdp(f); f = null; }
        int offset = p.ipHeader + 8, count = p.length - offset;
        if (uid < 0) {
            if (dnsRoute.canReplyLocallyToDenied(key.dst, key.remotePort) && count >= 17 && count <= FilterDns.MAX_QUERY) {
                // Synchronous negative replies only. An unowned or denied socket
                // never reaches DNS workers, a physical Network or a relay.
                byte[] reply;
                try { reply = dns.blockedQuestionReply(Arrays.copyOfRange(p.bytes, offset, p.length)); }
                catch (IOException invalidQuery) { return; }
                if (reply != null) {
                    byte[] frame = IpPacket.udpReply(key.dst, local, key.remotePort, key.localPort, reply, reply.length);
                    if (write(realTun, frame, frame.length)) dnsLocalDeniedReplies.incrementAndGet();
                }
            }
            return;
        }
        if (dnsTarget) {
            if (count < 17 || count > FilterDns.MAX_QUERY) return;
            byte[] query = Arrays.copyOfRange(p.bytes, offset, p.length);
            FilterPath path = physical;
            try { dnsWorkers.execute(() -> {
                try {
                    byte[] answer = dns.resolve(path.network, query, mtu - 28,
                            () -> generation == dispatch.generation() && path == physical && canDispatchDns(uid, key));
                    if (closing || failed || peerGone || path != physical) return;
                    byte[] frame = IpPacket.udpReply(key.dst, local, key.remotePort, key.localPort, answer, answer.length);
                    if (answers.offer(new DnsReply(path, key, uid, generation, frame))) signal();
                } catch (IOException ignored) {}
            }); } catch (RejectedExecutionException ignored) {}
            return;
        }
        try {
            if (f == null) {
                if (udp.size() >= MAX_UDP) return;
                f = new UdpFlow(key, uid, physical.network);
                udp.put(key, f);
            }
            UdpFlow flow = f;
            if (dispatch.write(generation, () -> write(flow.fd, p.bytes, offset, count)) && count != 0) {
                udpUp.addAndGet(count);
                if (observation != null) observation.datagram(uid, key.dst, key.remotePort, count, false);
            }
            f.lastSeen = SystemClock.elapsedRealtime();
        } catch (ErrnoException | IOException | RuntimeException e) {
            if (f != null) dropUdp(f);
        }
    }
    private void receiveUdp(UdpFlow flow, byte[] buffer) throws Exception {
        long generation = dispatch.generation();
        int count;
        try { count = read(flow.fd, buffer); }
        catch (ErrnoException | IOException e) { dropUdp(flow); return; }
        if (count < 0 || count > mtu - 28) return;
        Tuple key = flow.key;
        if (replyOwner(IpPacket.UDP, key) != flow.uid) { dropUdp(flow); return; }
        byte[] packet = IpPacket.udpReply(key.dst, local, key.remotePort, key.localPort, buffer, count);
        if (dispatch.write(generation, () -> write(realTun, packet, packet.length))) {
            udpDown.addAndGet(count);
            if (observation != null) observation.datagram(flow.uid, key.dst, key.remotePort, count, true);
        }
        flow.lastSeen = SystemClock.elapsedRealtime();
    }
    private final class UdpFlow implements Closeable {
        final Tuple key; final int uid; final ParcelFileDescriptor fd;
        long lastSeen = SystemClock.elapsedRealtime();
        UdpFlow(Tuple key, int uid, Network network) throws IOException, ErrnoException {
            this.key = key; this.uid = uid;
            FileDescriptor raw = Os.socket(OsConstants.AF_INET, OsConstants.SOCK_DGRAM | OsConstants.SOCK_NONBLOCK, 0);
            ParcelFileDescriptor copy = null;
            try {
                copy = ParcelFileDescriptor.dup(raw);
                if (!service.protect(copy.getFd())) throw new IOException();
                network.bindSocket(copy.getFileDescriptor());
                Os.connect(raw, IpPacket.inet(key.dst), key.remotePort);
                fd = copy;
            } catch (IOException | ErrnoException | RuntimeException e) {
                quietly(copy); throw e;
            } finally { closeRaw(raw); }
        }
        @Override public void close() { quietly(fd); }
    }
    private void dropUdp(UdpFlow f) { udp.remove(f.key, f); f.close(); }
    private void clearUdp() { for (UdpFlow f : udp.values()) f.close(); udp.clear(); }
    private void deliverDnsReply(DnsReply reply) throws IOException, ErrnoException {
        if (reply.path == physical && replyOwner(IpPacket.UDP, reply.key) == reply.uid)
            dispatch.write(reply.generation, () -> write(realTun, reply.frame, reply.frame.length));
    }
    private static final class DnsReply {
        final FilterPath path; final Tuple key; final int uid; final long generation; final byte[] frame;
        DnsReply(FilterPath path, Tuple key, int uid, long generation, byte[] frame) {
            this.path = path; this.key = key; this.uid = uid; this.generation = generation; this.frame = frame;
        }
    }

    String summary() {
        return "home_out_packets=" + homeUp + " home_in_packets=" + homeDown + " tcp_up=" + tcpUp + " tcp_down=" + tcpDown
                + " udp_up=" + udpUp + " udp_down=" + udpDown + " denied=" + policyDenied + " unknown_uid=" + unknownDenied
                + " dns_answers=" + dns.answers + " dns_errors=" + dns.errors + " dns_broker_checks=" + dnsBrokerChecks
                + " dns_local_denied_replies=" + dnsLocalDeniedReplies
                + " dns_blocked=" + dns.blocked + " home_privacy_denied=" + homePrivacyDenied
                + " worker_closed=" + peerGone + " failed=" + failed;
    }
    @Override public void close() throws IOException {
        closing = true;
        closeRequested.countDown();
        signal();
        try {
            if (!released.await(2, TimeUnit.SECONDS)) throw new IOException("filter_stopping");
        } catch (InterruptedException e) { Thread.currentThread().interrupt(); throw new IOException("filter_stopping"); }
    }
    private void stopRelays() {
        if (tcp != null) tcp.close();
        clearUdp();
        dnsWorkers.shutdownNow(); dns.close(); answers.clear();
    }
    private void cleanup() {
        stopRelays();
        if (watching) try { connectivity.unregisterNetworkCallback(callback); } catch (RuntimeException ignored) {}
        quietly(realTun); quietly(bridge); quietly(wakeRead);
        synchronized (state) {
            quietly(pendingWorker); pendingWorker = null;
            quietly(wakeWrite); wakeWrite = null;
        }
    }
    private static StructPollfd watch(ParcelFileDescriptor pfd) {
        StructPollfd result = new StructPollfd();
        result.fd = pfd.getFileDescriptor(); result.events = (short)OsConstants.POLLIN;
        return result;
    }
    private static boolean ready(StructPollfd fd) { return (fd.revents & OsConstants.POLLIN) != 0; }
    private static boolean bad(StructPollfd fd) {
        return (fd.revents & (OsConstants.POLLHUP | OsConstants.POLLERR | OsConstants.POLLNVAL)) != 0;
    }
    private static int read(ParcelFileDescriptor fd, byte[] buffer) throws IOException, ErrnoException {
        try { return Os.read(fd.getFileDescriptor(), buffer, 0, buffer.length); }
        catch (ErrnoException e) { if (wouldBlock(e)) return -1; throw e; }
    }
    private static boolean write(ParcelFileDescriptor fd, byte[] data, int n) throws IOException, ErrnoException {
        return write(fd, data, 0, n);
    }
    private static boolean write(ParcelFileDescriptor fd, byte[] data, int offset, int n) throws IOException, ErrnoException {
        try {
            if (Os.write(fd.getFileDescriptor(), data, offset, n) != n) throw new IOException("filter_short_write");
            return true;
        } catch (ErrnoException e) { if (wouldBlock(e)) return false; throw e; }
    }
    private static boolean wouldBlock(ErrnoException e) { return e.errno == OsConstants.EAGAIN || e.errno == OsConstants.EINTR; }
    private static void closeRaw(FileDescriptor fd) { if (fd.valid()) try { Os.close(fd); } catch (ErrnoException ignored) {} }
    private static void quietly(Closeable c) { if (c != null) try { c.close(); } catch (IOException ignored) {} }
}
