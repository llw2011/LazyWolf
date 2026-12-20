/** Calls a real compiled LwVpnService method against fake Android classes. */
public final class PrepareProbe {
    public static void main(String[] args) throws Exception {
        Class<?> serviceClass = Class.forName("local.lazywolf.client.vpn.LwVpnService");
        Object service = serviceClass.getConstructor().newInstance();
        Object result = serviceClass.getMethod("isRecoveryAllowed").invoke(service);
        if (!Boolean.TRUE.equals(result)) throw new AssertionError("unexpected local service state");
        if (android.net.VpnService.prepareCalls != 0 || !android.net.VpnService.otherVpnActive) {
            throw new AssertionError("service recovery check called fake side-effecting prepare");
        }
        System.out.println("Compiled Service recovery check preserved the modeled other VPN.");
    }
}
