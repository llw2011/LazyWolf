package local.lazywolf.client.usage;

/** Store callers hold the shared lock. An uninstall invalidates even a segment with no prior saved total. */
public final class UsageWriteEpoch {
    private long value;
    private boolean blocked;
    public long stamp() { return value; }
    public boolean accepts(long expected) { return !blocked && expected==value; }
    public boolean blocked() { return blocked; }
    public void beginCleanup() { value++; blocked=true; }
    public void finishCleanup() { blocked=false; }
}
