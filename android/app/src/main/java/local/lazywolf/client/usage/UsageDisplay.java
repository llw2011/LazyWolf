package local.lazywolf.client.usage;

/** Display and sorting must use the same confirmed/system total. */
public final class UsageDisplay {
    public static Long millis(Long system,long local) {
        return system==null&&local==0 ? null : Math.max(system==null?0:system,local);
    }
    private UsageDisplay() {}
}
