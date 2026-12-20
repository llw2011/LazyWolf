package local.lazywolf.client;

/** JVM regressions against the same classes used for remote gestures on the phone. */
public final class BrowserScrollCheck {
    private static void check(boolean ok) {
        if (!ok) throw new AssertionError("Unexpected remote gesture");
    }

    public static void main(String[] args) {
        checkDashboard();
        BrowserRecovery recovery = BrowserRecovery.INSTANCE;
        byte[] key = {1, 2, 3};
        boolean[] current = {true};
        try {
            recovery.openIfCurrent(() -> current[0], () -> {
                current[0] = false;
                return key;
            }, ignored -> { throw new AssertionError("Opened after dismissal"); });
            throw new AssertionError("Ignored dismissal while loading key");
        } catch (IllegalStateException expected) {
            check(java.util.Arrays.equals(key, new byte[3]));
        }
        check(recovery.offerReopen(false, "disconnected"));
        for (String reason : new String[]{"first_frame", "busy", "unavailable"}) {
            check(!recovery.offerReopen(false, reason));
            check(recovery.offerReopen(true, reason));
        }
        for (String reason : new String[]{null, "pin_mismatch", "denied", "throttled", "unknown"}) {
            check(!recovery.offerReopen(true, reason));
        }
        check(recovery.canRefresh(ServiceCatalogCoordinator.Phase.LOADING, null));
        check(recovery.canRefresh(ServiceCatalogCoordinator.Phase.READY, "offline"));
        check(recovery.canRefresh(ServiceCatalogCoordinator.Phase.READY, null));
        check(recovery.canRefresh(ServiceCatalogCoordinator.Phase.ERROR, "catalog_unavailable"));
        check(!recovery.canRefresh(ServiceCatalogCoordinator.Phase.IDLE, null));
        for (String code : new String[]{"catalog_auth", "pin_mismatch", "catalog_throttled", "catalog_reply"}) {
            check(!recovery.canRefresh(ServiceCatalogCoordinator.Phase.ERROR, code));
        }
        System.out.println("Browser recovery checks passed");
        BrowserScroll scroll = new BrowserScroll();
        BrowserViewport view = new BrowserViewport(360, 654);
        BrowserViewport.Point center = view.point(540, 981, 1080, 1962);
        check(center.getX() == 180 && center.getY() == 327);
        check(view.point(1200, 450, 2400, 900).equals(center));
        check(view.point(100, 450, 2400, 900) == null);
        scroll.begin();
        scroll.move(center, 12);
        check(scroll.take().getDelta() == 12);
        for (int total = 13; total <= 200; ++total) {
            scroll.move(center, total);
            check(scroll.take() == null && scroll.getOffset() == total);
        }
        scroll.move(center, 100);
        scroll.acknowledge();
        check(scroll.take().getDelta() == 88 && scroll.getOffset() == 88);
        scroll.move(center, 104);
        scroll.move(center, 100);
        scroll.acknowledge();
        check(scroll.take() == null && scroll.getOffset() == 0);
        scroll.begin();
        scroll.move(center, -1920);
        scroll.begin();
        scroll.move(center, -40);
        check(scroll.take().getDelta() == -1920);
        scroll.move(center, -55);
        scroll.clear();
        check(scroll.getOffset() == 0 && scroll.take() == null);
        scroll.begin();
        scroll.move(center, 20);
        scroll.begin();
        scroll.move(new BrowserViewport.Point(100, 10), -9);
        check(scroll.take().getDelta() == -9);
        System.out.println("Browser rotation and scroll checks passed");
    }

    private static void checkDashboard() {
        var dashboard = new ServiceCatalogCoordinator.Service(
            "svc_0123456789abcdef", "Status", "10.66.67.3", 80, "tcp", true, true, "");
        var legacy = new ServiceCatalogCoordinator.Service(
            "svc_0123456789abcdef", "Shelf", "10.66.67.3", 80, "tcp", true, false, "");
        var web = new ServiceCatalogCoordinator.Service(
            "svc_0123456789abcdef", "Home", "10.66.67.3", 80, "tcp", false, false, "家庭相册");
        check(dashboard.getDestination().isEmpty() && legacy.getDestination().isEmpty());
        check(web.getDestination().equals("10.66.67.3:80") && web.getDescription().equals("家庭相册"));
        for (String kind : new String[]{"tap", "text", "backspace", "scroll", "command", ""}) {
            check(dashboard.allowsInput(kind) == kind.equals("scroll"));
            check(!web.allowsInput(kind));
            check(legacy.allowsInput(kind) == (!kind.isEmpty() && !kind.equals("command")));
        }
        try {
            new ServiceCatalogCoordinator.Service(
                "svc_0123456789abcdef", "Status", "10.66.67.3", 80, "tcp", false, true, "");
            throw new AssertionError("Dashboard without a window was accepted");
        } catch (IllegalArgumentException expected) {
            // A malformed dashboard grant must not downgrade to a generic browser URL.
        }
        System.out.println("Read-only dashboard checks passed");
    }

}
