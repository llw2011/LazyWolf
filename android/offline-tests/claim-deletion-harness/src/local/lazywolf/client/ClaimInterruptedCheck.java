package local.lazywolf.client;

import android.os.Handler;
import kotlin.Unit;
import local.lazywolf.client.storage.ProfileStore;
import local.lazywolf.go.lwmobile.Lwmobile;

/** Tests compiled coordinator against deterministic in-memory boundaries, not Android storage. */
public final class ClaimInterruptedCheck {
    static void check(boolean value, String message) { if (!value) throw new AssertionError(message); }
    static final class Rig {
        final DeleteCheck.Worker worker = new DeleteCheck.Worker();
        final ProfileStore store;
        final ClaimCoordinator coordinator;
        ClaimCoordinator.State state;
        Rig(ProfileStore store) {
            this.store = store;
            coordinator = new ClaimCoordinator(store, worker);
            coordinator.observe(s -> { state = s; return Unit.INSTANCE; });
            flush();
        }
        void flush() { Handler.drain(); worker.drain(); Handler.drain(); }
        void start() { coordinator.preview("synthetic-code"); coordinator.claim(); }
        void interrupted() {
            check(state.getPhase() == ClaimCoordinator.Phase.ERROR &&
                state.getRecovery() == ClaimCoordinator.Recovery.CONFIRM_INTERRUPTED, "expected uncertain state: " + state);
        }
    }
    static ProfileStore empty() { ProfileStore s = new ProfileStore(); s.present = false; return s; }
    static void reset() { Lwmobile.failure = null; Lwmobile.onClaim = null; Lwmobile.calls = 0; }
    public static void main(String[] args) {
        reset();
        {
            ProfileStore s = empty(); Rig r = new Rig(s); s.failBegin = true;
            r.start(); r.flush();
            check(Lwmobile.calls == 0 && s.marker, "failed marker must prevent network");
            s.failBegin = false; new Rig(s).interrupted();
        }
        reset();
        {
            ProfileStore s = empty(); Rig r = new Rig(s);
            Lwmobile.onClaim = () -> { check(s.marker, "claim must follow marker"); throw new AssertionError("simulate process death"); };
            r.start();
            try { r.worker.drain(); throw new AssertionError("death not injected"); } catch (AssertionError expected) {
                check(expected.getMessage().equals("simulate process death"), "unexpected failure");
            }
            Lwmobile.onClaim = null;
            Rig after = new Rig(s); after.interrupted();
            after.coordinator.preview("another-code"); after.coordinator.clearPreview(); after.coordinator.claim();
            after.interrupted(); check(Lwmobile.calls == 1 && s.marker, "silent retry bypassed warning");
            s.failClear = true; after.coordinator.retry(); after.flush(); after.interrupted(); check(s.marker, "failed acknowledge lost evidence");
            s.failClear = false; after.coordinator.retry(); after.flush();
            check(after.state.getPhase() == ClaimCoordinator.Phase.EMPTY && !s.marker, "explicit acknowledgement");
        }
        reset();
        {
            ProfileStore s = empty(); s.marker = true; Rig r = new Rig(s); r.interrupted();
            // Another owner publishes a profile before the acknowledgement
            // worker runs. The atomic store check must not erase the marker.
            r.coordinator.retry(); s.present = true; s.failClear = true; r.flush(); r.flush();
            check(r.state.getPhase() == ClaimCoordinator.Phase.SAVED && s.marker,
                "acknowledgement must reload a newly published profile before cleanup");
        }
        reset();
        {
            ProfileStore s = empty(); s.marker = true; Rig r = new Rig(s); r.interrupted();
            r.coordinator.retry(); s.present = true; s.failLoad = true; r.flush(); r.flush();
            check(r.state.getRecovery() == ClaimCoordinator.Recovery.RETRY_LOAD && s.marker,
                "unreadable record must retain uncertainty evidence");
        }
        for (String code : new String[]{"claim_unavailable", "claim_old_server", "pin_mismatch", "claim_input", "pin_conflict", "claim_gone", "claim_throttled", "name", "priv", "psk"}) {
            reset(); ProfileStore s = empty(); Rig r = new Rig(s); Lwmobile.failure = code;
            r.start(); r.flush();
            check(!s.marker && r.state.getRecovery() == ClaimCoordinator.Recovery.REENTER, "unused " + code);
        }
        for (String code : new String[]{"claim", "claim_uncertain", "claim_reply", "unexpected"}) {
            reset(); ProfileStore s = empty(); Rig r = new Rig(s); Lwmobile.failure = code;
            r.start(); r.flush(); r.interrupted(); check(s.marker, "uncertain " + code);
            new Rig(s).interrupted();
        }
        reset();
        {
            ProfileStore s = empty(); Rig r = new Rig(s); s.failClear = true; Lwmobile.failure = "claim_unavailable";
            r.start(); r.flush(); r.interrupted(); check(s.marker, "failed unused cleanup must preserve marker");
        }
        reset();
        {
            ProfileStore s = empty(); Rig r = new Rig(s);
            Lwmobile.onClaim = () -> { throw new LinkageError("synthetic JNI failure"); };
            r.start(); r.flush(); r.interrupted(); check(s.marker, "unknown JNI result must retain marker");
        }
        reset();
        {
            ProfileStore s = empty(); Rig r = new Rig(s); s.failSave = true;
            r.start(); r.flush();
            check(s.marker && r.state.getRecovery() == ClaimCoordinator.Recovery.RETRY_SAVE, "save retry must keep marker");
            new Rig(s).interrupted();
            s.failSave = false; r.coordinator.retry(); r.flush();
            check(r.state.getPhase() == ClaimCoordinator.Phase.SAVED && !s.marker && Lwmobile.calls == 1, "retry only saves");
        }
        reset();
        {
            ProfileStore s = empty(); Rig r = new Rig(s); s.failSave = true;
            r.start(); r.flush();
            DeleteCheck.Gate gate = new DeleteCheck.Gate(); r.coordinator.deleteSavedAfterDisconnect(gate); gate.deliver(true); r.flush();
            r.interrupted(); check(s.marker && !s.present, "deleting absent profile must preserve uncertainty");
        }
        reset();
        {
            ProfileStore s = empty(); Rig r = new Rig(s); s.failClear = true;
            r.start(); r.flush();
            check(r.state.getPhase() == ClaimCoordinator.Phase.SAVED && s.present && s.marker, "save must remain usable");
            Rig after = new Rig(s); check(after.state.getPhase() == ClaimCoordinator.Phase.SAVED, "verified profile must win");
            DeleteCheck.Gate gate = new DeleteCheck.Gate(); after.coordinator.deleteSavedAfterDisconnect(gate); gate.deliver(true); after.flush();
            check(s.present && s.marker && after.state.getPhase() == ClaimCoordinator.Phase.ERROR, "failed marker cleanup must preserve profile");
        }
        System.out.println("Interrupted claim checks passed using synthetic store and JNI boundary");
    }
}
