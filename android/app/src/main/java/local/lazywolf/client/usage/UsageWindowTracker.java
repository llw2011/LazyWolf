package local.lazywolf.client.usage;

import java.io.PrintWriter;
import java.util.List;

/** Production event coordinator: a transition can freeze one old segment, never charge its gap. */
public final class UsageWindowTracker<T> {
    public static final class Closed<T> {
        public final T value; public final long end,expires;
        Closed(T value,long end,long expires) { this.value=value; this.end=end; this.expires=expires; }
    }
    private static final class Pending<T> {
        final T value; final WindowPolicy.Proof from; final int to; final String pkg; final long end;
        Pending(T value,WindowPolicy.Proof from,int to,String pkg,long end) {
            this.value=value; this.from=from; this.to=to; this.pkg=pkg; this.end=end;
        }
    }
    public static final class Update<T> {
        public final WindowPolicy.Proof proof; public final Closed<T> closed;
        Update(WindowPolicy.Proof proof,Closed<T> closed) { this.proof=proof; this.closed=closed; }
    }
    private final WindowPolicy policy=new WindowPolicy();
    private Pending<T> pending;
    public long generation() { return policy.generation(); }
    public WindowPolicy.Proof current() { return policy.current(); }
    public boolean pending() { return pending!=null; }
    public long expires() { return pending==null?0:pending.end+WindowPolicy.MAX_EVENT_AGE; }
    public void clear() { pending=null; policy.clear(); }
    public boolean expire(long now) {
        if(pending!=null&&now>=expires()) { clear(); return true; }
        return false;
    }
    public WindowPolicy.Proof confirm(List<WindowPolicy.Window> windows,boolean awake,long now) {
        expire(now);
        if(pending!=null) {
            if(!awake || policy.singleId(windows,awake)==null) clear();
            return null;
        }
        return policy.confirm(windows,awake,now);
    }
    public WindowPolicy.Proof restart(WindowPolicy.Proof proof,long now) { return pending==null?policy.restart(proof,now):null; }
    public Update<T> event(boolean state,int id,String pkg,boolean added,boolean removed,boolean focus,
                           long eventTime,long now,List<WindowPolicy.Window> windows,boolean awake,
                           T active,WindowPolicy.Proof activeProof) {
        expire(now);
        Integer selected=policy.singleId(windows,awake);
        boolean fresh=eventTime>=0&&eventTime<=now&&now-eventTime<=WindowPolicy.MAX_EVENT_AGE;
        // An earlier removal contradicts the proposed old interval, but says nothing
        // against an independently verified new target window.
        if(pending!=null&&removed&&id==pending.from.id&&eventTime<pending.end) pending=null;
        if(pending!=null&&state&&id==pending.to&&!pending.pkg.equals(pkg)) { clear(); return new Update<>(null,null); }
        if(pending!=null&&(!fresh || !awake || selected==null || removed&&id==pending.to ||
                state&&id>=0&&id!=pending.to&&id!=pending.from.id)) clear();
        WindowPolicy.Proof from=policy.current();
        if(pending==null&&state&&fresh&&awake&&id>=0&&UsageRules.validPackage(pkg)&&active!=null&&
                WindowPolicy.same(from,activeProof)&&id!=from.id&&eventTime>=from.since&&
                selected!=null&&(selected==from.id||selected==id)) {
            pending=new Pending<>(active,from,id,pkg,eventTime);
            policy.breakFocus(); // Stop the old deadline while the next window is still being verified.
        }
        if(focus) policy.breakFocus();
        WindowPolicy.Proof next=policy.event(state,id,pkg,added,removed,eventTime,now,windows,awake);
        Closed<T> closed=null;
        if(pending!=null&&next!=null&&next.id==pending.to&&next.pkg.equals(pending.pkg)&&now<expires()) {
            // Keep the credit boundary behind the bounded event-reordering window.
            // Any later still-fresh removal cannot precede this already credited end.
            long credited=Math.max(pending.from.since,Math.min(pending.end,now-WindowPolicy.MAX_EVENT_AGE));
            closed=new Closed<>(pending.value,credited,expires()); pending=null;
        }
        return new Update<>(pending==null?next:null,closed);
    }
    public void dump(PrintWriter writer) {
        writer.println("transition_pending="+(pending!=null));
        policy.dump(writer);
    }
}
