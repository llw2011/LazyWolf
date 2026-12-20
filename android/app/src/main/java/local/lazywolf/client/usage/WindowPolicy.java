package local.lazywolf.client.usage;

import java.util.*;
import java.io.PrintWriter;
import static local.lazywolf.client.usage.UsageDiagnostics.Reason.*;

/** Content-free window identity and one continuous, in-memory foreground interval. */
public final class WindowPolicy {
    public static final int APPLICATION=1, SYSTEM=3;
    public static final long MAX_EVENT_AGE=2_000;
    public static final class Window {
        public final int id,type; public final boolean active,focused;
        public Window(int id,int type,boolean active,boolean focused) {
            this.id=id; this.type=type; this.active=active; this.focused=focused;
        }
    }
    public static final class Proof {
        public final String pkg; public final int id; public final long generation,since;
        private Proof(String pkg,int id,long generation,long since) {
            this.pkg=pkg; this.id=id; this.generation=generation; this.since=since;
        }
    }
    private static final class Binding {
        final String pkg; final long observed;
        boolean seen;
        Binding(String pkg,long observed) { this.pkg=pkg; this.observed=observed; }
    }
    private final Map<Integer,Binding> packages=new HashMap<>();
    private final Map<Integer,Long> removed=new HashMap<>();
    private final UsageDiagnostics diagnostics=new UsageDiagnostics();
    private Proof current;
    private long generation,lastEvent=-1,blockedUntil=-1;

    public void clear() {
        // App/service resets must not let a still-fresh pre-removal event revive a reused ID.
        // Barriers and overflow suspension expire only with monotonic time.
        diagnostics.note(POLICY_CLEAR); packages.clear(); current=null; generation++; lastEvent=-1;
    }
    public long generation() { return generation; }
    public Proof current() { return current; }
    public Integer singleId(List<Window> windows,boolean awake) { Window w=single(windows,awake); return w==null?null:w.id; }
    public void breakFocus() { diagnostics.note(POLICY_FOCUS_BREAK); current=null; generation++; }
    public void dump(PrintWriter writer) {
        writer.println("policy_current="+(current!=null));
        writer.println("policy_bindings="+packages.size());
        writer.println("policy_pending="+(current==null&&!packages.isEmpty()));
        diagnostics.dump(writer,"policy_");
    }
    public Proof restart(Proof proof,long now) {
        if(!same(proof,current)||now<current.since) return null;
        current=new Proof(current.pkg,current.id,++generation,now); return current;
    }

    /** Only an explicit, fresh change to a different single focused application closes a segment. */
    public Long endedAt(boolean focusEvent,int eventId,long eventTime,long now,List<Window> windows,boolean awake) {
        Window next=single(windows,awake);
        if(!focusEvent || current==null || next==null || next.id==current.id || eventId!=next.id&&eventId!=current.id ||
                eventTime<current.since || eventTime<lastEvent || eventTime>now || now-eventTime>MAX_EVENT_AGE) return null;
        return eventTime;
    }

    /** Compatibility for a caller that only knows an identity was removed. */
    public Proof event(boolean stateEvent,int id,String pkg,boolean resetId,long eventTime,long now,
                       List<Window> windows,boolean awake) {
        return event(stateEvent,id,pkg,false,resetId,eventTime,now,windows,awake);
    }
    public Proof event(boolean stateEvent,int id,String pkg,boolean added,boolean removal,long eventTime,long now,
                       List<Window> windows,boolean awake) {
        if(eventTime<0 || eventTime>now || now-eventTime>MAX_EVENT_AGE) {
            diagnostics.note(POLICY_BAD_TIME);
            if(eventTime<0 || now-eventTime>MAX_EVENT_AGE) diagnostics.note(POLICY_TIME_STALE);
            if(eventTime>now) diagnostics.note(POLICY_TIME_FUTURE);
            invalidate(); return null;
        }
        if(now<=blockedUntil) return null;
        if(eventTime<lastEvent) diagnostics.note(POLICY_TIME_REORDERED); // Fresh sources can arrive out of order.
        lastEvent=Math.max(lastEvent,eventTime);
        removed.entrySet().removeIf(e->now-e.getValue()>MAX_EVENT_AGE);
        retain(windows,now);
        if(packages.entrySet().removeIf(e->(current==null || e.getKey()!=current.id) && now-e.getValue().observed>MAX_EVENT_AGE)) diagnostics.note(POLICY_PENDING_EXPIRED);
        if(removal) {
            diagnostics.note(current!=null&&current.id==id?POLICY_RESET_CURRENT_ID:packages.containsKey(id)?POLICY_RESET_PENDING_ID:POLICY_RESET_UNBOUND_ID);
            diagnostics.note(current!=null&&current.id==id?POLICY_REMOVED_CURRENT:packages.containsKey(id)?POLICY_REMOVED_PENDING:POLICY_REMOVED_UNBOUND);
            packages.remove(id);
            if(current!=null && current.id==id) { current=null; generation++; }
            if(id>=0) {
                barrier(id,eventTime,now);
            }
        } else if(added) {
            Binding known=packages.get(id);
            if(known!=null&&now-known.observed<=MAX_EVENT_AGE&&known.observed>removed.getOrDefault(id,-1L)) {
                diagnostics.note(POLICY_ADDED_VERIFIED);
            } else {
                diagnostics.note(current!=null&&current.id==id?POLICY_ADDED_DROP_CURRENT:known!=null?POLICY_ADDED_DROP_PENDING:POLICY_ADDED_UNBOUND);
                packages.remove(id);
                if(current!=null&&current.id==id) { current=null; generation++; }
                if(known!=null&&id>=0) barrier(id,eventTime,now);
            }
        }
        if(now<=blockedUntil) return null;
        Window selected=single(windows,awake);
        boolean present=windows!=null&&windows.stream().anyMatch(w->w.id==id&&w.type==APPLICATION);
        if(stateEvent&&id<0) diagnostics.note(POLICY_STATE_ID_UNDEFINED);
        if(stateEvent&&!present) diagnostics.note(POLICY_STATE_WINDOW_ABSENT);
        if(stateEvent&&!UsageRules.validPackage(pkg)) diagnostics.note(POLICY_STATE_PACKAGE_INVALID);
        if(stateEvent&&id>=0&&eventTime<=removed.getOrDefault(id,-1L)) diagnostics.note(POLICY_REMOVAL_BARRIER);
        if(stateEvent && id>=0 && awake && UsageRules.validPackage(pkg) && eventTime>removed.getOrDefault(id,-1L)) {
            Binding old=packages.get(id);
            if(old!=null&&!old.pkg.equals(pkg)) { diagnostics.note(POLICY_BIND_CONFLICT); packages.remove(id); current=null; generation++; return null; }
            if(old==null||eventTime>=old.observed) {
                diagnostics.note(POLICY_BIND);
                Binding bound=new Binding(pkg,eventTime); bound.seen=present||(old!=null&&old.seen);
                if(packages.size()<64||packages.containsKey(id)) packages.put(id,bound);
            }
        }
        Binding binding=selected==null?null:packages.get(selected.id);
        String selectedPackage=binding==null?null:binding.pkg;
        if(selectedPackage==null) {
            diagnostics.note(POLICY_PENDING_WAIT);
            // A fresh state event may precede the single-window focus snapshot.
            // Keep only its short-lived identifier binding; no transition time is charged.
            if(!awake) packages.clear();
            else packages.entrySet().removeIf(e->now-e.getValue().observed>MAX_EVENT_AGE);
            breakFocus(); return null;
        }
        binding.seen=true;
        packages.entrySet().removeIf(e->e.getKey()!=selected.id&&e.getValue().seen);
        if(current==null || current.id!=selected.id || !current.pkg.equals(selectedPackage)) {
            // Never backdate to a delayed callback's event time. Lost intervals are not charged.
            current=new Proof(selectedPackage,selected.id,++generation,now);
            diagnostics.note(POLICY_BEGIN);
        } else diagnostics.note(POLICY_KEEP);
        return current;
    }

    /** A deadline may validate an existing interval, but cannot create a package binding or interval. */
    public Proof confirm(List<Window> windows,boolean awake,long now) {
        retain(windows,now);
        if(current==null) {
            diagnostics.note(POLICY_CONFIRM_WITHOUT_CURRENT);
            if(!awake) packages.clear();
            else packages.entrySet().removeIf(e->now-e.getValue().observed>MAX_EVENT_AGE);
            return null; // Reconcile may inspect a transition without destroying its fresh pending binding.
        }
        Window selected=single(windows,awake);
        if(selected==null || selected.id!=current.id ||
                packages.get(selected.id)==null || !current.pkg.equals(packages.get(selected.id).pkg) || now<current.since) {
            diagnostics.note(POLICY_CONFIRM_REJECT);
            if(awake) loseCurrent(now); else invalidate();
            return null;
        }
        diagnostics.note(POLICY_CONFIRM_OK);
        return current;
    }
    public long continuous(Proof proof,long now) {
        return same(proof,current)&&now>=current.since ? now-current.since : 0;
    }
    public static boolean same(Proof a,Proof b) {
        return a!=null && b!=null && a.generation==b.generation && a.id==b.id && a.pkg.equals(b.pkg);
    }
    public static long lowerBound(long systemKnown,long continuous) {
        return Math.max(Math.max(0,systemKnown),Math.max(0,continuous)); // Never double count overlapping sources.
    }
    private void invalidate() {
        diagnostics.note(POLICY_INVALIDATE);
        // Focus changes must require another real state event, not a surviving stale ID mapping.
        packages.clear(); if(current!=null) { current=null; generation++; }
    }
    private void loseCurrent(long now) {
        diagnostics.note(POLICY_INVALIDATE);
        packages.entrySet().removeIf(e->e.getValue().seen||now-e.getValue().observed>MAX_EVENT_AGE);
        if(current!=null) { current=null; generation++; }
    }
    private void retain(List<Window> windows,long now) {
        if(windows==null) { invalidate(); return; }
        Set<Integer> ids=new HashSet<>(); for(Window w:windows) ids.add(w.id);
        Iterator<Map.Entry<Integer,Binding>> iterator=packages.entrySet().iterator();
        List<Integer> lost=new ArrayList<>();
        while(iterator.hasNext()) {
            Map.Entry<Integer,Binding> entry=iterator.next();
            if(entry.getValue().seen&&!ids.contains(entry.getKey())) {
                iterator.remove(); diagnostics.note(POLICY_BINDING_NOT_PRESENT);
                lost.add(entry.getKey());
            }
        }
        for(int id:lost) barrier(id,now,now);
    }
    private void barrier(int id,long at,long now) {
        if(removed.size()>=64&&!removed.containsKey(id)) {
            packages.clear(); removed.clear(); breakFocus(); blockedUntil=now+MAX_EVENT_AGE;
        } else removed.put(id,Math.max(removed.getOrDefault(id,-1L),at));
    }
    private Window single(List<Window> windows,boolean awake) {
        if(!awake) { diagnostics.note(WINDOW_ASLEEP); return null; }
        if(windows==null || windows.isEmpty()) { diagnostics.note(WINDOW_EMPTY); return null; }
        if(windows.size()>64) { diagnostics.note(WINDOW_TOO_MANY); return null; }
        Set<Integer> ids=new HashSet<>(); Window application=null;
        for(Window w:windows) {
            if(w.id<0 || !ids.add(w.id)) { diagnostics.note(WINDOW_BAD_ID); return null; }
            if(w.type==APPLICATION) {
                if(application!=null) { diagnostics.note(WINDOW_MULTIPLE_APPS); return null; }
                application=w;
            } else if(w.type!=SYSTEM) { diagnostics.note(WINDOW_OTHER_TYPE); return null; }
            else if(w.active || w.focused) { diagnostics.note(WINDOW_SYSTEM_FOCUSED); return null; }
        }
        boolean valid=application!=null&&application.active&&application.focused;
        diagnostics.note(valid?WINDOW_UNIQUE:WINDOW_APP_NOT_FOCUSED);
        return valid?application:null;
    }
}
