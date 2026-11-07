package local.lazywolf.client.usage;

/** A single monotonic deadline, never a polling interval. */
public final class UsageBudget {
    public final long used, anchor, limit, nextDay;
    public UsageBudget(long used,long elapsed,long limit,long nextDay) {
        if(used<0||elapsed<0||limit<=0) throw new IllegalArgumentException("budget");
        this.used=used; anchor=elapsed; this.limit=limit; this.nextDay=nextDay;
    }
    public long usedAt(long elapsed) { return used+Math.max(0,elapsed-anchor); }
    public long delay(long elapsed,long wall) {
        return Math.max(0,Math.min(limit-usedAt(elapsed),nextDay-wall));
    }
    public boolean reached(long elapsed,long wall) { return wall<nextDay && usedAt(elapsed)>=limit; }
    /** Scheduling estimates are not evidence that a user consumed the limit. */
    public boolean confirmed(long systemUsed,long wall) { return systemUsed>=limit && wall<nextDay; }
}
