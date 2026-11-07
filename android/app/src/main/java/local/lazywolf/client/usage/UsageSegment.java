package local.lazywolf.client.usage;

/** Fixed cutoff avoids adding a system total that already includes this window interval. */
public final class UsageSegment {
    public final long day,nextDay,start,startWall,base;
    public UsageSegment(long day,long nextDay,long start,long startWall,long systemBeforeStart,long localBeforeStart) {
        if(day<0||nextDay<=day||start<0||startWall<day||startWall>=nextDay) throw new IllegalArgumentException("segment");
        this.day=day; this.nextDay=nextDay; this.start=start; this.startWall=startWall;
        base=Math.max(Math.max(0,systemBeforeStart),Math.max(0,localBeforeStart));
    }
    public long total(long end,long wallNow) {
        if(end<start || wallNow<day || wallNow>=nextDay) throw new IllegalArgumentException("expired");
        return Math.min(nextDay-day,base+end-start);
    }
    public boolean clockMatches(long uptime,long wall) {
        return uptime>=start && Math.abs((wall-startWall)-(uptime-start))<=2_000;
    }
}
