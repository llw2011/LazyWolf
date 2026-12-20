package local.lazywolf.client.vpn;

/** Synthetic plan used only to exercise controller cleanup ordering. */
public final class TunPlan {
    public static final Companion Companion = new Companion();
    public boolean getRoutesLimited() { return false; }
    public static final class Companion {
        public TunPlan fromProfile(String ignored) { return new TunPlan(); }
    }
}
