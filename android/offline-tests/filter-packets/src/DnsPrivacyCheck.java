package local.lazywolf.client.vpn.filter;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

/** Packet-level policy checks; a blocked lookup must work without Android's resolver. */
public final class DnsPrivacyCheck {
    private static int checks;
    private static void check(boolean pass, String why) { checks++; if (!pass) throw new AssertionError(why); }
    private static byte[] wireName(String name) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        for (String label : name.split("\\.")) {
            byte[] text = label.getBytes(StandardCharsets.US_ASCII);
            bytes.write(text.length); bytes.write(text);
        }
        bytes.write(0); return bytes.toByteArray();
    }
    private static byte[] question(String name) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bytes);
        out.writeShort(0x1234); out.writeShort(0x0100); out.writeShort(1);
        out.writeShort(0); out.writeShort(0); out.writeShort(0);
        out.write(wireName(name)); out.writeShort(1); out.writeShort(1);
        return bytes.toByteArray();
    }
    private static byte[] alias(String target, int type) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        byte[] query = question("allowed.example"); query[2]=(byte)0x81;query[3]=(byte)0x80;query[7]=1;
        bytes.write(query);
        DataOutputStream out = new DataOutputStream(bytes);
        out.writeShort(0xc00c); out.writeShort(type); out.writeShort(1); out.writeInt(30);
        byte[] name=wireName(target);
        boolean service=type==64||type==65;
        out.writeShort(name.length+(service?2:0));if(service)out.writeShort(1);out.write(name);
        return bytes.toByteArray();
    }

    private static void dispatchAfterSave() throws Exception {
        AtomicInteger submissions = new AtomicInteger();
        AtomicBoolean allowed = new AtomicBoolean(true);
        byte[] q = question("example.com");
        try (FilterDns filter = new FilterDns(Set.of(), (net, wire, answer) -> {
            submissions.incrementAndGet();
            answer.complete(null);
            return () -> {};
        })) {
            // Admission to the queue (or a TCP read) happened while allowed.
            BooleanSupplier queued = allowed::get;
            allowed.set(false);
            filter.replaceDomains(Set.of());
            boolean refused = false;
            try { filter.resolve(null, q, 4096, queued); }
            catch (IOException expected) { refused = true; }
            check(refused && submissions.get() == 0, "revoked queued query never submitted");
            allowed.set(true);
            filter.replaceDomains(Set.of("example.com"));
            byte[] local = filter.resolve(null, q, 4096, queued);
            check((local[3] & 15) == 3 && submissions.get() == 0, "new domain rule precedes handoff");
            filter.replaceDomains(Set.of());
            filter.resolve(null, q, 4096, queued);
            check(submissions.get() == 1, "restored caller can submit");
            BooleanSupplier broker = () -> DnsRoute.resolverMayBroker(DnsRoute.broker(DnsRoute.VIRTUAL, 53),
                    true, 1051, 1051, 10037);
            filter.resolve(null, q, 4096, broker);
            check(submissions.get() == 2, "system resolver can submit at the virtual DNS endpoint");
            check(!DnsRoute.resolverMayBroker(DnsRoute.broker(0xdf050505, 53), true, 1051, 1051, 10037)
                    && !DnsRoute.resolverMayBroker(true, true, 10050, 1051, 10037)
                    && !DnsRoute.resolverMayBroker(true, false, 1051, 1051, 10037),
                    "broker exception requires the target, resolver UID and enabled policy");
        }
    }

    private static void concurrentDispatchAndSave() throws Exception {
        CountDownLatch started = new CountDownLatch(1), allowHandoff = new CountDownLatch(1);
        AtomicReference<java.util.concurrent.CompletableFuture<byte[]>> pending = new AtomicReference<>();
        AtomicReference<Throwable> error = new AtomicReference<>();
        byte[] q = question("example.com");
        try (FilterDns filter = new FilterDns(Set.of(), (net, wire, answer) -> {
            pending.set(answer);
            started.countDown();
            try {
                if (!allowHandoff.await(5, TimeUnit.SECONDS)) throw new AssertionError("timed out in handoff");
            } catch (InterruptedException e) { throw new AssertionError(e); }
            return () -> {};
        })) {
            Thread dispatcher = new Thread(() -> {
                try { filter.resolve(null, q, 4096, () -> true); }
                catch (Throwable t) { error.set(t); }
            });
            Thread save = new Thread(() -> filter.replaceDomains(Set.of("example.com")));
            dispatcher.start();
            try {
                check(started.await(5, TimeUnit.SECONDS), "first dispatch reached handoff");
                save.start();
                long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                while (save.isAlive() && save.getState() != Thread.State.BLOCKED && System.nanoTime() < until)
                    Thread.yield();
                check(save.getState() == Thread.State.BLOCKED, "saving waits for physical submission");
                allowHandoff.countDown();
                save.join(2000);
                check(!save.isAlive() && dispatcher.isAlive(), "saving does not wait for the DNS answer");
                check((filter.resolve(null, q, 4096, () -> true)[3] & 15) == 3, "new question uses saved rule");
            } finally {
                allowHandoff.countDown();
                if (pending.get() != null) pending.get().complete(null);
                dispatcher.join(5000); save.join(5000);
            }
            check(error.get() == null && !dispatcher.isAlive(), "dispatcher completed");
        }
    }

    private static void datagramAdmission() throws Exception {
        FilterPolicyDispatch gate = new FilterPolicyDispatch();
        AtomicInteger sent = new AtomicInteger();
        FilterPolicyDispatch.Write send = () -> { sent.incrementAndGet(); return true; };
        long allowed = gate.generation();
        check(gate.write(allowed, send) && sent.get() == 1, "current datagram reaches the physical socket");
        gate.change(() -> {});
        check(!gate.write(allowed, send) && sent.get() == 1, "no old datagram is written after save");
        long restricted = gate.generation();
        gate.change(() -> {});
        check(!gate.write(restricted, send) && !gate.write(allowed, send), "restore cannot revive pending packets");
        check(gate.write(gate.generation(), send) && sent.get() == 2, "newly admitted datagram reaches socket");
    }
    public static void main(String[] args) throws Exception {
        DnsRoute routing = new DnsRoute(true), legacy = new DnsRoute(false);
        check(routing.resolves(0xdf050505,53,true),"custom public DNS must not bypass domain rules");
        check(!legacy.resolves(0xdf050505,53,true),"empty rules preserve selected public resolver");
        check(!routing.resolves(0x0a424302,53,false),"home DNS is not rerouted");
        check(!routing.resolves(0xdf050505,853,true),"encrypted DNS is not advertised as covered");
        check(legacy.resolves(DnsRoute.VIRTUAL,53,false),"dedicated DNS retained without rules");
        check(!DnsRoute.broker(0xdf050505,53),"public DNS never inherits broker permission");
        check(!DnsRoute.broker(DnsRoute.VIRTUAL,443),"other ports never inherit broker permission");
        check(DnsRoute.broker(DnsRoute.VIRTUAL,53),"exact virtual broker target");
        check(!DnsRoute.attributableRequest(false, false, 10123, 1051), "delivering a queued public DNS response is silent");
        check(!DnsRoute.attributableRequest(true, true, 10123, 1051), "an app contacting the virtual resolver is not a public request");
        check(!DnsRoute.attributableRequest(true, false, 1051, 1051), "resolver upstream is not app evidence");
        check(!DnsRoute.attributableRequest(true, false, -1, 1051), "unresolved owner is not evidence");
        check(DnsRoute.attributableRequest(true, false, 10123, 1051), "app-owned direct public socket can supply evidence");
        check(routing.canReplyLocallyToDenied(DnsRoute.VIRTUAL,53),"virtual DNS local denial");
        check(!routing.canReplyLocallyToDenied(0xdf050505,53),"unknown public DNS owner gets no reply");
        check(!routing.canReplyLocallyToDenied(DnsRoute.VIRTUAL,443),"no local replies on a different port");
        check(!legacy.canReplyLocallyToDenied(DnsRoute.VIRTUAL,53),"no local denial without domain rules");
        DnsPrivacyRules rules=new DnsPrivacyRules(Set.of("blocked.example","*.sub.example"));
        check(rules.blocksQuestion(question("blocked.example")),"exact block");
        check(rules.blocksQuestion(question("BLOCKED.Example")),"case insensitive");
        check(rules.blocksQuestion(question("a.sub.example")),"subdomain block");
        check(!rules.blocksQuestion(question("sub.example")),"wildcard excludes apex");
        check(!rules.blocksQuestion(question("notblocked.example")),"not a substring");
        check(!rules.blocksQuestion(question("blocked.example.evil")),"suffix boundary");
        for(int type:new int[]{5,39,64,65}) {
            check(rules.blocksResponse(alias("blocked.example",type)),"alias target blocked "+type);
            check(!rules.blocksResponse(alias("allowed-target.example",type)),"normal alias "+type);
        }
        byte[] malformed=alias("blocked.example",5); malformed[malformed.length-1]=(byte)0xc0;
        boolean rejected=false;try{rules.blocksResponse(malformed);}catch(IOException expected){rejected=true;}
        check(rejected,"bad target refused");
        byte[] cycle=alias("allowed-target.example",5);
        int target=question("allowed.example").length+12;
        cycle=Arrays.copyOf(cycle,target+2);cycle[target-1]=2;cycle[target-2]=0;
        cycle[target]=(byte)(0xc0 | (target>>8));cycle[target+1]=(byte)target;
        rejected=false;try{rules.blocksResponse(cycle);}catch(IOException expected){rejected=true;}
        check(rejected,"compression cycle refused");
        byte[] excessive=alias("allowed-target.example",5);excessive[6]=0x7f;excessive[7]=(byte)0xff;
        rejected=false;try{rules.blocksResponse(excessive);}catch(IOException expected){rejected=true;}
        check(rejected,"record bound");
        FilterDns filter=new FilterDns(Set.of("blocked.example"));
        byte[] query=question("blocked.example");
        // android.jar methods throw if invoked: success proves this path never
        // constructs CancellationSignal or asks DnsResolver to send a request.
        byte[] reply=filter.resolve(null,query,4096,() -> true);
        check((reply[2]&0x80)!=0 && (reply[3]&15)==3,"local NXDOMAIN");
        check(reply[0]==query[0]&&reply[1]==query[1],"transaction ID retained");
        check(FilterDns.questionEnd(Arrays.copyOfRange(reply,0,reply.length))<0,"response cannot become a query");
        check(reply.length==query.length && reply[5]==1 && reply[6]==0 && reply[7]==0,"question retained no answers");
        check(filter.blocked.get()==1 && filter.answers.get()==0,"separate block counter");
        check(filter.blockedQuestionReply(question("normal.example"))==null,"unattributed allowed domain never resolved");
        check(Arrays.equals(filter.blockedQuestionReply(query),reply),"unattributed listed domain gets local denial");
        rejected=false;try{filter.blockedQuestionReply(new byte[3]);}catch(IOException expected){rejected=true;}
        check(rejected,"unattributed malformed DNS dropped");
        filter.close();
        rejected=false;try{filter.resolve(null,query,4096,() -> true);}catch(IOException expected){rejected=true;}
        check(rejected,"closed resolver never answers");
        dispatchAfterSave();
        concurrentDispatchAndSave();
        datagramAdmission();
        System.out.println("DNS privacy packet checks passed: "+checks);
    }
}
