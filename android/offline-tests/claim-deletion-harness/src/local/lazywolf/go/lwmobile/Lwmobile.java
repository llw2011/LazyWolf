package local.lazywolf.go.lwmobile;

/** Synthetic JNI boundary: no network or key handling. */
public final class Lwmobile {
    public static String failure;
    public static Runnable onClaim;
    public static int calls;
    public static String resolveClaimInput(String input, String pin) { return "{}"; }
    public static String claim(String input, String pin, String name, byte[] key, byte[] psk) throws Exception {
        calls++;
        if (onClaim != null) onClaim.run();
        if (failure != null) throw new Exception("lwmobile[" + failure + "]: synthetic");
        return "{}";
    }
    public static String errorCode(String message) {
        if (!message.startsWith("lwmobile[")) return "";
        int end = message.indexOf(']');
        return end < 0 ? "" : message.substring(9, end);
    }
}
