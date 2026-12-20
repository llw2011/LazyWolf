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
        // connect() records ACTIVE before it posts the launch (25219cd).
        r.settle();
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

        // A restarted process honours replays only while ACTIVE is recorded.
        var restarted = EditStartRecoveryCheck.activeRig();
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
        // The user's Disconnect recorded STOPPED: a sticky restart must not
        // reconnect, while always-on (SERVICE_INTERFACE) still overrides it.
        reject(restarted, null, false, "sticky restart after a user stop");
        if (!restarted.controller.acceptsStartCommand(null, false, true))
            throw new AssertionError("always-on start must remain independently accepted");
    }

    private static void editingAndDeletingPreserveDifferentReplaySemantics() {
        // A retained command from an earlier process can still be delivered
        // after a read/write settings reservation; settings editing itself is
        // not an explicit request to stop the VPN permanently.
        var r = EditStartRecoveryCheck.activeRig();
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

    /**
     * Android redelivers a pending ACTION_CONNECT to a new process when the
     * issuing process died before onStartCommand. That replay restores the
     * recorded ACTIVE connection, and nothing else.
     */
    private static void otherProcessRedeliveryFollowsJournal() {
        var dead = new AppStartCommand("dead-process", 7);

        var active = EditStartRecoveryCheck.activeRig();
        accept(active, dead, true, "other-process redelivery must restore a recorded ACTIVE connection");
        accept(active, null, true, "legacy unmarked app command must restore a recorded ACTIVE connection");
        var host = new RevocationOrderCheck.Host();
        active.enableSession(host);
        active.controller.start(host, null, true);
        active.settle();
        if (active.backend.starts != 1 || active.state.getPhase() != VpnState.Phase.WAITING_NETWORK)
            throw new AssertionError("accepted redelivery did not start the session: " + active.state);
        // A platform revoke (no user action here) records REVOKED on the
        // journal executor; the replay is fenced while that write is pending
        // and after it lands.
        active.controller.platformRevoked(host, null);
        reject(active, dead, true, "redelivery must wait for a pending stop record");
        active.settle();
        reject(active, dead, true, "redelivery must not revive a revoked session");

        var stopped = new JournalControllerCheck.Storage();
        stopped.value = new DesiredConnectionJournal.Record(DesiredConnectionJournal.Desired.STOPPED, java.util.UUID.randomUUID());
        var afterStop = new RevocationOrderCheck.Rig(stopped);
        reject(afterStop, dead, true, "redelivery must not override STOPPED");
        reject(afterStop, null, true, "legacy replay must not override STOPPED");
        reject(new RevocationOrderCheck.Rig(), dead, true, "redelivery must not start a fresh install");

        var unreadable = new JournalControllerCheck.Storage();
        unreadable.failRead = true;
        reject(new RevocationOrderCheck.Rig(unreadable), dead, true, "redelivery must not act on an unreadable journal");

        var deleted = EditStartRecoveryCheck.activeRig();
        int[] ok = {0};
        deleted.controller.disconnectForDeletion(done -> {
            if (done) { ok[0]++; deleted.controller.endProfileEdit(); }
            return Unit.INSTANCE;
        });
        reject(deleted, dead, true, "redelivery must not race a deletion's stop record");
        deleted.settle();
        if (ok[0] != 1) throw new AssertionError("deletion did not complete");
        reject(deleted, dead, true, "redelivery must not revive a deleted profile");

        var acted = EditStartRecoveryCheck.activeRig();
        var current = new RevocationOrderCheck.Host();
        acted.enableSession(current);
        acted.controller.connect();
        AppStartCommand mine = issued(acted, 0);
        reject(acted, dead, true, "redelivery must not race this process's own launch");
        accept(acted, mine, true, "this process's launch must be accepted");
        acted.controller.start(current);
        acted.settle();
        if (acted.backend.starts != 1 || acted.state.getPhase() != VpnState.Phase.WAITING_NETWORK)
            throw new AssertionError("own connect did not start the session: " + acted.state);
        reject(acted, dead, true, "redelivery must not replay over a user action in this process");
        reject(acted, null, true, "legacy replay must not replay over a user action in this process");
        accept(acted, null, false, "system sticky restart stays independent of app replays");
        acted.controller.disconnect(null);
        acted.settle();
    }

    public static void main(String[] args) {        staleFailureCannotConsumeCancellation("vpn_permission");
        staleFailureCannotConsumeCancellation("vpn_foreground");
        deletedThenNewProfileDoesNotReviveOldCommand();
        oldTokenCannotOperateOnReusedHost();
        systemAndPreviousProcessRecoveryRemainDistinct();
        editingAndDeletingPreserveDifferentReplaySemantics();
        otherProcessRedeliveryFollowsJournal();
        System.out.println("Start command identity checks passed on synthetic JVM fixtures");
    }
}
