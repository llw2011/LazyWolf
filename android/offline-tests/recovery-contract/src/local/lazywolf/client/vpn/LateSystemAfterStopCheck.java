package local.lazywolf.client.vpn;

import android.content.Intent;

/** Controller integration model; does not run Android Service or a real VPN. */
public final class LateSystemAfterStopCheck {
    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    private static void run(String delivery, boolean requireStopped) {
        var rig = new RevocationOrderCheck.Rig();
        var original = new RevocationOrderCheck.Host();
        var late = new RevocationOrderCheck.Host();
        rig.enableSession(original);
        late.enabled = true;
        rig.controller.connect();
        rig.settle(); // the app command is issued after the ACTIVE journal write
        Intent intent = rig.context.serviceIntents.get(0);
        var command = new AppStartCommand(intent.getStringExtra("local.lazywolf.client.START_PROCESS"),
                intent.getLongExtra("local.lazywolf.client.START_SEQUENCE", -1));
        check(rig.controller.acceptsStartCommand(command, true), "explicit connect rejected");
        rig.controller.start(original, null, false);
        rig.settle();
        check(rig.backend.starts == 1, "initial synthetic backend did not start once");
        int[] stopped = {0};
        rig.controller.disconnect(() -> { stopped[0]++; return kotlin.Unit.INSTANCE; });
        rig.settle();
        check(stopped[0] == 1 && rig.state.getPhase() == VpnState.Phase.STOPPED &&
                rig.backend.stops == 1 && original.finishes == 1,
                "stop must complete and clean the original host before late delivery");
        // A null intent (sticky restart) keeps journal gating. SERVICE_INTERFACE
        // is the platform's always-on/boot start: it records ACTIVE and connects.
        boolean system = delivery.equals("SERVICE_INTERFACE");
        boolean accepted = rig.controller.acceptsStartCommand(null, false, system);
        if (accepted && system) rig.controller.startSystemAlwaysOn(late, null);
        else if (accepted) rig.controller.start(late, null, true);
        rig.settle();
        System.out.println(delivery + ": accepted=" + accepted + ", backend_starts=" +
                rig.backend.starts + ", phase=" + rig.state.getPhase());
        if (requireStopped && !system) check(!accepted && rig.backend.starts == 1,
                delivery + " restarted a backend after completed user stop");
        if (requireStopped && system) check(accepted && rig.backend.starts == 2 &&
                rig.intentStore.value.getDesired() == DesiredConnectionJournal.Desired.ACTIVE,
                delivery + " did not record ACTIVE and reconnect after user stop");
        rig.controller.disconnect(null);
        rig.settle();
    }

    public static void main(String[] args) {
        boolean contract = args.length == 1 && args[0].equals("contract");
        if (args.length > 1 || (args.length == 1 && !contract)) throw new IllegalArgumentException();
        run("null intent", contract);
        run("SERVICE_INTERFACE", contract);
    }
}
