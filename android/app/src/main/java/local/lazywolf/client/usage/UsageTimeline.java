package local.lazywolf.client.usage;

import java.util.*;

/** Foreground activity intervals, clipped to the local calendar day; never interval aggregates. */
public final class UsageTimeline {
    public static final int RESUME=1, PAUSE=2, SCREEN_ON=15, SCREEN_OFF=16,
            UNLOCK=18, LOCK=17, SHUTDOWN=26, STARTUP=27, STOP=23;
    public static final class Event {
        public final long time; public final int type, instance; public final String pkg;
        public Event(long time,int type,String pkg,int instance) {
            this.time=time; this.type=type; this.pkg=pkg; this.instance=instance;
        }
    }
    public static final class Result {
        public final Map<String,Long> millis=new HashMap<>();
        public final Map<String,Long> confirmed=new HashMap<>();
        /** Incomplete history is separate from uncertainty about what is still foreground. */
        public final Set<String> uncertain=new HashSet<>(), foreground=new HashSet<>();
        public boolean available, foregroundUncertain;
        public Long knownMillis(String pkg) {
            if(!available) return null;
            long value=millis.getOrDefault(pkg,0L);
            return uncertain.contains(pkg)&&value==0&&!foreground.contains(pkg) ? null : value;
        }
    }
    private static final class Session {
        final Set<Integer> instances=new HashSet<>(); long since, pending;
    }
    private static final class Frontier {
        final Set<Integer> components=new HashSet<>();
        // Repeated/unknown component identity cannot prove how many instances remain.
        boolean repeated;
    }
    public static Result calculate(List<Event> events,long dayStart,long now) {
        if(dayStart<0 || now<dayStart) throw new IllegalArgumentException("time");
        Result out=new Result(); Map<String,Session> sessions=new HashMap<>();
        Map<String,Set<Integer>> closed=new HashMap<>();
        Map<String,Frontier> frontier=new HashMap<>();
        boolean screen=true, unlocked=true, shutdown=false;
        long previous=Long.MIN_VALUE;
        for(Event e:events) {
            if(e.time<previous || e.time>now) { out.available=false; return out; }
            previous=e.time;
            if(e.type==RESUME || e.type==PAUSE || e.type==STOP) {
                if(e.pkg==null || e.pkg.isEmpty()) continue;
                if(shutdown) continue;
                out.available=true;
                Session s=sessions.get(e.pkg);
                Frontier f=frontier.get(e.pkg);
                if(f!=null) {
                    if(e.time>=dayStart) out.uncertain.add(e.pkg);
                    if(e.type==RESUME) {
                        if(e.instance==0 || !f.components.add(e.instance)) f.repeated=true;
                    } else if(e.type==PAUSE && !f.repeated) {
                        // A later matching PAUSE can close the current missing-pause episode.
                        // STOP alone cannot: it may be a delayed stop of an older instance.
                        f.components.remove(e.instance);
                        if(f.components.isEmpty()) frontier.remove(e.pkg);
                    }
                    continue;
                }
                if(e.type==RESUME) {
                    if(s==null) { s=new Session(); s.since=e.time; sessions.put(e.pkg,s); }
                    // Public UsageEvents cannot disambiguate two instances of one component.
                    if(s.instances.contains(e.instance) || !s.instances.isEmpty()&&(e.instance==0 || s.instances.contains(0))) {
                        invalidate(out,sessions,frontier,e.pkg,s,e.time,dayStart,true);
                        frontier.get(e.pkg).components.add(e.instance);
                        continue;
                    }
                    if(s.instances.isEmpty()) s.since=e.time;
                    s.instances.add(e.instance);
                    closed.computeIfAbsent(e.pkg,k->new HashSet<>()).remove(e.instance);
                } else if(s!=null && s.instances.contains(e.instance)) {
                    if(e.type==STOP) {
                        // A STOP matching a currently resumed component may instead be an
                        // older same-class instance. Neither its duration nor foreground is proven.
                        invalidate(out,sessions,frontier,e.pkg,s,e.time,dayStart,false);
                        continue;
                    }
                    s.instances.remove(e.instance);
                    closed.computeIfAbsent(e.pkg,k->new HashSet<>()).add(e.instance);
                    if(s.instances.isEmpty()) {
                        if(screen && unlocked) stage(s,e.time,dayStart);
                        commit(out,e.pkg,s.pending);
                        sessions.remove(e.pkg);
                    }
                } else if((e.type==PAUSE || e.type==STOP) &&
                        !closed.getOrDefault(e.pkg,Collections.emptySet()).contains(e.instance)) {
                    if(e.time>=dayStart) out.uncertain.add(e.pkg);
                    if(e.type==PAUSE && s!=null) invalidate(out,sessions,frontier,e.pkg,s,e.time,dayStart,true);
                }
            } else if(e.type==STARTUP) {
                // Without a shutdown timestamp, an open interval has no known end.
                if(e.time>=dayStart) for(String pkg:sessions.keySet()) out.uncertain.add(pkg);
                if(e.time>=dayStart) out.uncertain.addAll(frontier.keySet());
                sessions.clear(); closed.clear(); frontier.clear(); shutdown=false; screen=true; unlocked=false;
            } else if(e.type==SHUTDOWN || e.type==SCREEN_OFF || e.type==LOCK) {
                if(screen && unlocked) for(Session s:sessions.values()) stage(s,e.time,dayStart);
                if(e.type==SCREEN_OFF) screen=false;
                if(e.type==LOCK) unlocked=false;
                if(e.type==SHUTDOWN) {
                    for(Map.Entry<String,Session> s:sessions.entrySet()) commit(out,s.getKey(),s.getValue().pending);
                    if(e.time>=dayStart) out.uncertain.addAll(frontier.keySet());
                    sessions.clear(); closed.clear(); frontier.clear(); shutdown=true; screen=false; unlocked=false;
                }
            } else if(e.type==SCREEN_ON || e.type==UNLOCK) {
                boolean counting=screen&&unlocked;
                if(e.type==SCREEN_ON) screen=true; else unlocked=true;
                if(!counting && screen&&unlocked)
                    for(Session s:sessions.values()) s.since=e.time;
            }
        }
        out.confirmed.putAll(out.millis); // Completed lifecycle intervals only, before any open tail.
        if(screen&&unlocked&&!shutdown) {
            for(Map.Entry<String,Session> s:sessions.entrySet()) {
                stage(s.getValue(),now,dayStart); commit(out,s.getKey(),s.getValue().pending);
                out.foreground.add(s.getKey());
            }
            out.foregroundUncertain=!frontier.isEmpty();
        } else {
            // Screen-off fragments remain provisional until the lifecycle closes cleanly.
            for(Map.Entry<String,Session> s:sessions.entrySet())
                if(s.getValue().pending>0) out.uncertain.add(s.getKey());
        }
        out.uncertain.addAll(frontier.keySet());
        return out;
    }
    private static void stage(Session s,long end,long day) {
        s.pending+=Math.max(0,end-Math.max(s.since,day)); s.since=end;
    }
    private static void commit(Result out,String pkg,long delta) {
        out.millis.put(pkg,out.millis.getOrDefault(pkg,0L)+delta);
    }
    private static void invalidate(Result out,Map<String,Session> sessions,Map<String,Frontier> frontier,
                                   String pkg,Session s,long at,long day,boolean repeated) {
        if(at>=day) out.uncertain.add(pkg);
        Frontier f=new Frontier(); f.components.addAll(s.instances); f.repeated=repeated;
        frontier.put(pkg,f); sessions.remove(pkg); // Drop every unconfirmed fragment, including screen-off pieces.
    }
    private UsageTimeline() {}
}
