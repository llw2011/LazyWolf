package android.net;

/** JVM substitute only; it does not call Android or manipulate a VPN. */
public class VpnService extends android.content.Context {
    public static int prepareCalls;
    public static boolean otherVpnActive = true;

    public static android.content.Intent prepare(android.content.Context ignored) {
        prepareCalls++;
        // Conditional AOSP Android 10 pre-consent model, not an actual device.
        otherVpnActive = false;
        return null;
    }
}
