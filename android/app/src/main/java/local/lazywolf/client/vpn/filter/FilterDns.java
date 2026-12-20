package local.lazywolf.client.vpn.filter;

import android.net.DnsResolver;
import android.net.Network;
import android.os.CancellationSignal;
import java.io.Closeable;
import java.io.IOException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

/** Resolves only messages addressed to the VPN's dedicated DNS service on a physical Network. */
@android.annotation.TargetApi(29)
final class FilterDns implements Closeable {
    static final int MAX_QUERY = 4096;
    interface Upstream {
        Runnable start(Network network, byte[] question, CompletableFuture<byte[]> answer);
    }
    private final Upstream upstream;
    private final Set<Runnable> active = new HashSet<>();
    final java.util.concurrent.atomic.AtomicLong answers = new java.util.concurrent.atomic.AtomicLong();
    final java.util.concurrent.atomic.AtomicLong errors = new java.util.concurrent.atomic.AtomicLong();
    final java.util.concurrent.atomic.AtomicLong blocked = new java.util.concurrent.atomic.AtomicLong();
    private volatile DnsPrivacyRules privacy;
    private boolean closed;

    FilterDns() { this(java.util.Collections.emptySet()); }
    FilterDns(Set<String> domains) { this(domains, FilterDns::startQuery); }
    FilterDns(Set<String> domains, Upstream upstream) {
        privacy = new DnsPrivacyRules(domains);
        this.upstream = upstream;
    }

    private static Runnable startQuery(Network network, byte[] question, CompletableFuture<byte[]> answer) {
        CancellationSignal cancel = new CancellationSignal();
        try {
            DnsResolver.getInstance().rawQuery(network, question, DnsResolver.FLAG_EMPTY, Runnable::run, cancel,
                    new DnsResolver.Callback<byte[]>() {
                        @Override public void onAnswer(byte[] bytes, int rcode) { answer.complete(bytes); }
                        @Override public void onError(DnsResolver.DnsException error) { answer.complete(null); }
                    });
        } catch (RuntimeException error) {
            cancel.cancel();
            throw error;
        }
        return cancel::cancel;
    }

    synchronized void replaceDomains(Set<String> domains) {
        if (closed) return;
        privacy = new DnsPrivacyRules(domains);
    }

    // No Network argument and no resolver calls: this is safe even when
    // Android cannot identify the owner of a system resolver socket.
    byte[] blockedQuestionReply(byte[] question) throws IOException {
        int end = questionEnd(question);
        if (end < 0) throw new IOException();
        synchronized (this) { if (closed) throw new IOException(); }
        if (!privacy.blocksQuestion(question)) return null;
        blocked.incrementAndGet();
        return shortResponse(question, end, 0, 3);
    }

    byte[] resolve(Network network, byte[] question, int maxReply, BooleanSupplier mayDispatch) throws IOException {
        int end = questionEnd(question);
        if (end < 0) throw new IOException();
        CompletableFuture<byte[]> answer = new CompletableFuture<>();
        Runnable cancel;
        // A queued UDP query or an already-read TCP question can outlive a rule
        // change. Serialize the last permission check AND the asynchronous handoff
        // with replaceDomains; wait for the network outside this monitor.
        synchronized (this) {
            if (closed || !mayDispatch.getAsBoolean()) throw new IOException();
            if (privacy.blocksQuestion(question)) {
                blocked.incrementAndGet();
                return shortResponse(question, end, 0, 3);
            }
            if (active.size() >= 16) throw new IOException();
            try { cancel = upstream.start(network, question, answer); }
            catch (RuntimeException e) {
                errors.incrementAndGet();
                return shortResponse(question, end, 0, 2);
            }
            active.add(cancel);
        }
        try {
            byte[] response = answer.get(6, TimeUnit.SECONDS);
            if (response != null && response.length >= 12 && (response[2] & 0x80) != 0) {
                if (privacy.blocksResponse(response)) {
                    blocked.incrementAndGet(); return shortResponse(question, end, 0, 3);
                }
                answers.incrementAndGet();
                if (response.length <= maxReply) {
                    response[0] = question[0]; response[1] = question[1];
                    return response;
                }
                // Preserve the question and set TC so the resolver can retry over TCP.
                return shortResponse(question, end, 0x02, 0);
            }
            errors.incrementAndGet(); return shortResponse(question, end, 0, 2);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException();
        } catch (Exception e) {
            errors.incrementAndGet(); return shortResponse(question, end, 0, 2);
        } finally {
            cancel.run();
            synchronized (this) { active.remove(cancel); }
        }
    }

    static int questionEnd(byte[] q) {
        if (q.length < 17 || q.length > MAX_QUERY || (q[2] & 0xf8) != 0 ||
                IpPacket.half(q, 4) != 1 || IpPacket.half(q, 6) != 0 || IpPacket.half(q, 8) != 0) return -1;
        int offset = 12;
        for (;;) {
            if (offset >= q.length || offset - 12 >= 255) return -1;
            int label = q[offset++] & 255;
            if (label == 0) break;
            if (label > 63 || offset + label >= q.length) return -1;
            offset += label;
        }
        if (offset + 4 > q.length || IpPacket.half(q, offset + 2) != 1) return -1;
        return offset + 4;
    }
    private static byte[] shortResponse(byte[] query, int questionEnd, int flags, int rcode) {
        byte[] out = Arrays.copyOf(query, questionEnd);
        out[2] = (byte)(0x80 | flags | (query[2] & 1));
        out[3] = (byte)(0x80 | rcode);
        Arrays.fill(out, 6, 12, (byte)0);
        return out;
    }
    @Override public void close() {
        Runnable[] cancel;
        synchronized (this) {
            closed = true;
            cancel = active.toArray(new Runnable[0]);
        }
        for (Runnable signal : cancel) signal.run();
    }
}
