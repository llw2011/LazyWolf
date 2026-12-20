package local.lazywolf.client.vpn;

import android.content.Intent;
import kotlin.Unit;

/**
 * Model service delivery using the real compiled controller and captured
 * Intent extras. This does not execute Service.onStartCommand, Android's
 * Binder/ActivityManager, foreground deadline, or stopSelfResult.
 */
public final class StartCommandIdentityCheck {
    private static final String PROCESS = "local.lazywolf.client.START_PROCESS";
    private static final String SEQUENCE = "local.lazywolf.client.START_SEQUENCE";

    private static AppStartCommand issued(RevocationOrderCheck.Rig r, int index) {
        Intent intent = r.context.serviceIntents.get(index);
        String process = intent.getStringExtra(PROCESS);
        long sequence = intent.getLongExtra(SEQUENCE, -1);
        if (process == null || process.isEmpty() || sequence < 0)
            throw new AssertionError("app launch lacks a usable identity");
        return new AppStartCommand(process, sequence);
    }

    private static void reject(RevocationOrderCheck.Rig r, AppStartCommand id, boolean app, String why) {
        if (r.controller.acceptsStartCommand(id, app)) throw new AssertionError(why);
    }

    private static void accept(RevocationOrderCheck.Rig r, AppStartCommand id, boolean app, String why) {
        if (!r.controller.acceptsStartCommand(id, app)) throw new AssertionError(why);
    }

    private static void staleFailureCannotConsumeCancellation(String code) {
        var r = new RevocationOrderCheck.Rig();
        var pending = new RevocationOrderCheck.Host();
        int[] callbacks = {0};
        r.controller.connect();
        AppStartCommand current = issued(r, 0);
        r.controller.disconnect(() -> { callbacks[0]++; return Unit.INSTANCE; });
        AppStartCommand unrelated = new AppStartCommand(current.getProcess(), current.getSequence() + 100);
        reject(r, unrelated, true, "unrelated app failure must not consume cancellation: " + code);
        reject(r, new AppStartCommand("previous-process", current.getSequence()), true,
                "previous-process delivery must not consume pending cancellation");
        reject(r, null, false, "unattributed system command must not consume pending cancellation");
        if (callbacks[0] != 0) throw new AssertionError("early stop callback");
        accept(r, current, true, "matching cancelled command must be delivered to stop");
        r.controller.fail(pending, code);
        r.settle();
        if (callbacks[0] != 1 || r.state.getPhase() != VpnState.Phase.STOPPED || r.backend.starts != 0)
            throw new AssertionError("matching failed command did not complete cancellation: " + r.state);
        reject(r, current, true, "consumed command may not launch twice in this process");
    }

    private static void oldTokenCannotOperateOnReusedHost() {
        var r = new RevocationOrderCheck.Rig();
        var host = new RevocationOrderCheck.Host();
        r.enableSession(host);
        r.controller.connect();
        AppStartCommand old = issued(r, 0);
        accept(r, old, true, "first request should start");
        r.controller.start(host);
        r.settle();
        r.controller.disconnect(null);
        r.settle();
        r.controller.connect();
        AppStartCommand current = issued(r, 1);
        reject(r, old, true, "old delivery for reused host must not stop or start new attempt");
        accept(r, current, true, "new delivery for reused host must remain accepted");
        r.controller.start(host);
        r.settle();
        if (r.backend.starts != 2) throw new AssertionError("fresh reused-host request did not start exactly once");
        r.controller.disconnect(null);
        r.settle();
    }

    private static void deletedThenNewProfileDoesNotReviveOldCommand() {
        var r = new RevocationOrderCheck.Rig();
        var newHost = new RevocationOrderCheck.Host();
        r.enableSession(newHost);
        int[] deleted = {0};
        r.controller.connect();
        AppStartCommand old = issued(r, 0);
        r.controller.disconnectForDeletion(ok -> {
            if (ok) { deleted[0]++; r.controller.endProfileEdit(); }
            return Unit.INSTANCE;
        });
        AppStartCommand unrelated = new AppStartCommand(old.getProcess(), old.getSequence() + 100);
        reject(r, unrelated, true, "old failure must not complete delete");
        if (deleted[0] != 0) throw new AssertionError("delete completed before its launch was consumed");
        var canceledHost = new RevocationOrderCheck.Host();
        accept(r, old, true, "cancelled pending command must be drained");
        r.controller.start(canceledHost);
        r.settle();
        if (deleted[0] != 1 || r.backend.starts != 0) throw new AssertionError("deletion did not complete safely");
        // Model the user storing a fresh profile and asking for a new connection.
        r.controller.connect();
        AppStartCommand fresh = issued(r, 1);
        reject(r, old, true, "cancelled launch cannot target newly stored profile");
        accept(r, fresh, true, "new request was rejected");
        r.controller.start(newHost);
        r.settle();
        if (r.backend.starts != 1) throw new AssertionError("fresh connection did not start exactly once");
        reject(r, fresh, true, "already-consumed app command must not start again");
        r.controller.disconnect(null);
        r.settle();
    }

    private static void systemAndPreviousProcessRecoveryRemainDistinct() {
        var first = new RevocationOrderCheck.Rig();
        first.controller.connect();
        AppStartCommand saved = issued(first, 0);
        var firstHost = new RevocationOrderCheck.Host();
        first.controller.disconnect(null);
        accept(first, saved, true, "matching pending cancel must remain admissible");
        first.controller.start(firstHost);
        first.settle();
        reject(first, saved, true, "same-process old request must be rejected");

        var restarted = new RevocationOrderCheck.Rig();
        accept(restarted, null, false, "fresh process must accept system sticky/null command");
        accept(restarted, null, true, "fresh process must allow legacy unmarked app command");
        accept(restarted, saved, true, "fresh process must allow prior-epoch redelivery");
        var host = new RevocationOrderCheck.Host();
        restarted.enableSession(host);
        restarted.controller.start(host);
        restarted.settle();
        if (restarted.backend.starts != 1) throw new AssertionError("modeled system start did not reach backend");
        restarted.controller.disconnect(null);
        restarted.settle();
        // After an explicit user action, old-epoch/legacy replay must not be
        // mistaken for the user's later action in this process.
        reject(restarted, saved, true, "prior process replay after local action");
        reject(restarted, null, true, "legacy replay after local action");
        accept(restarted, null, false, "unmarked system start remains independently accepted");
    }

    private static void editingAndDeletingPreserveDifferentReplaySemantics() {
        // A retained command from an earlier process can still be delivered
        // after a read/write settings reservation; settings editing itself is
        // not an explicit request to stop the VPN permanently.
        var r = new RevocationOrderCheck.Rig();
        var previous = new AppStartCommand("earlier-process", 41);
        if (!r.controller.beginProfileEdit()) throw new AssertionError("settings reservation refused");
        accept(r, previous, true, "prior-process delivery may wait for settings reservation");
        var systemHost = new RevocationOrderCheck.Host();
        r.enableSession(systemHost);
        accept(r, null, false, "system command may reach controller while profile is reserved");
        r.controller.start(systemHost, null, true);
        r.settle();
        if (r.backend.starts != 0 || systemHost.finishes != 0)
            throw new AssertionError("system delivery did not wait for settings reservation");
        r.controller.endProfileEdit();
        r.settle();
        if (r.backend.starts != 1) throw new AssertionError("waiting system delivery did not start after edit");
        r.controller.disconnect(null);
        r.settle();

        int[] deletion = {0};
        r.controller.disconnectForDeletion(ok -> {
            if (ok) { deletion[0]++; r.controller.endProfileEdit(); }
            return Unit.INSTANCE;
        });
        r.settle();
        if (deletion[0] != 1) throw new AssertionError("synthetic deletion did not reserve/release profile");
        reject(r, previous, true, "completed deletion must suppress previous-process app replay");
        reject(r, null, true, "completed deletion must suppress legacy app replay");
    }

    public static void main(String[] args) {
        staleFailureCannotConsumeCancellation("vpn_permission");
        staleFailureCannotConsumeCancellation("vpn_foreground");
        deletedThenNewProfileDoesNotReviveOldCommand();
        oldTokenCannotOperateOnReusedHost();
        systemAndPreviousProcessRecoveryRemainDistinct();
        editingAndDeletingPreserveDifferentReplaySemantics();
        System.out.println("Start command identity checks passed on synthetic JVM fixtures");
    }
}
