package local.lazywolf.client.vpn;

import android.net.Network;
import android.os.ParcelFileDescriptor;
import kotlin.Unit;
import kotlin.jvm.functions.Function1;

/** Synthetic timing targets only: no Android Service or system VPN is run. */
public final class EditStartRecoveryCheck {
    private static final class Host implements VpnHost {
        final RevocationOrderCheck.Host delegate = new RevocationOrderCheck.Host();
        final RevocationFence fence = new RevocationFence();
        boolean allowed = true;
        boolean captureAfterRead;
        public boolean isRecoveryAllowed() { return allowed && fence.recorded() == null; }
        public boolean hasRecordedRevocation(long lease) {
            boolean result = Long.valueOf(lease).equals(fence.recorded());
            // Controlled approximation of Binder capture immediately after
            // the synchronized observation, before the caller clears editStart.
            if (captureAfterRead) { captureAfterRead = false; fence.capture(); }
            return result;
        }
        public ParcelFileDescriptor openTun(TunPlan p) { return delegate.openTun(p); }
        public StartableNetworkWatcher createNetworkWatcher(Function1<? super NetworkSnapshot, Unit> f) {
            return delegate.createNetworkWatcher(f);
        }
        public void setUnderlying(Network[] n) { delegate.setUnderlying(n); }
        public void notifyState(VpnState s) { delegate.notifyState(s); }
        public void finish() { delegate.finish(); }
        public void systemStartAbandoned() { delegate.systemStartAbandoned(); }
    }

    /**
     * Compatible starts (sticky restarts, old-process redeliveries) are only
     * delivered for a session the journal records as ACTIVE; since 25219cd a
     * delivery on a STOPPED or fresh-install journal is rejected. Every
     * target here models such a delivery, so the journal starts ACTIVE.
     */
    static RevocationOrderCheck.Rig activeRig() {
        var storage = new JournalControllerCheck.Storage();
        storage.value = new DesiredConnectionJournal.Record(DesiredConnectionJournal.Desired.ACTIVE, java.util.UUID.randomUUID());
        return new RevocationOrderCheck.Rig(storage);
    }

    private static void unmarkedStartSurvivesEdit() {
        var r = activeRig();
        var host = new Host();
        r.enableSession(host.delegate);
        if (!r.controller.beginProfileEdit()) throw new AssertionError("edit reservation refused");
        if (!r.controller.acceptsStartCommand(null, false)) throw new AssertionError("unmarked delivery rejected");
        r.controller.start(host, null, true);
        r.settle();
        if (r.backend.starts != 0) throw new AssertionError("VPN started while edit was reserved");
        if (!r.controller.hasServiceHost() || !r.controller.keepStickyAfterRejectedStart())
            throw new AssertionError("unrelated delivery could retire the retained service host");
        r.controller.endProfileEdit();
        r.settle();
        if (r.backend.starts != 1 || host.delegate.finishes != 0)
            throw new AssertionError("compatible delivery lost through edit: starts=" + r.backend.starts +
                    ", finishes=" + host.delegate.finishes);
        r.controller.disconnect(null);
        r.settle();
    }

    private static void oldProcessStartSurvivesEdit() {
        var r = activeRig();
        var host = new Host();
        r.enableSession(host.delegate);
        if (!r.controller.beginProfileEdit()) throw new AssertionError("edit reservation refused");
        var previous = new AppStartCommand("previous-process", 41);
        if (!r.controller.acceptsStartCommand(previous, true))
            throw new AssertionError("old-process redelivery was rejected during edit");
        r.controller.start(host, null, true);
        r.settle();
        if (r.backend.starts != 0) throw new AssertionError("VPN started while edit was reserved");
        r.controller.endProfileEdit();
        r.settle();
        if (r.backend.starts != 1 || host.delegate.finishes != 0)
            throw new AssertionError("redelivery lost through edit: starts=" + r.backend.starts +
                    ", finishes=" + host.delegate.finishes);
        r.controller.disconnect(null);
        r.settle();
    }

    private static void stopOrRevokeWhileEditing(boolean revoke) {
        var r = activeRig();
        var host = new Host();
        r.enableSession(host.delegate);
        if (!r.controller.beginProfileEdit()) throw new AssertionError("edit reservation refused");
        if (!r.controller.acceptsStartCommand(null, false)) throw new AssertionError("unmarked delivery rejected");
        r.controller.start(host, null, true);
        r.settle();
        if (host.delegate.finishes != 0 || r.backend.starts != 0)
            throw new AssertionError("precondition: compatible start must remain pending during edit");
        if (revoke) host.allowed = false;
        else r.controller.disconnect(null);
        r.controller.endProfileEdit();
        r.settle();
        if (r.backend.starts != 0 || host.delegate.finishes != 1)
            throw new AssertionError("stop/revoke must cancel and finish the queued host exactly once");
    }

    private static void duplicateStartsWaitOnce() {
        var r = activeRig();
        var host = new Host();
        r.enableSession(host.delegate);
        if (!r.controller.beginProfileEdit()) throw new AssertionError("edit reservation refused");
        r.controller.start(host, null, true);
        r.controller.start(host, null, true);
        r.settle();
        if (host.delegate.finishes != 0 || r.backend.starts != 0)
            throw new AssertionError("duplicate delivery started or finished during edit");
        r.controller.endProfileEdit();
        r.settle();
        if (r.backend.starts != 1 || host.delegate.finishes != 0)
            throw new AssertionError("duplicate deliveries must start once after edit");
        r.controller.disconnect(null);
        r.settle();
    }

    private static void deletionDoesNotRetainSystemStart() {
        var r = activeRig();
        var host = new Host();
        r.enableSession(host.delegate);
        int[] reserved = {0};
        r.controller.disconnectForDeletion(ok -> { if (ok) reserved[0]++; return Unit.INSTANCE; });
        // The reservation is granted once STOPPED is recorded (25219cd).
        r.settle();
        if (reserved[0] != 1) throw new AssertionError("delete reservation not acquired");
        r.controller.start(host, null, true);
        r.settle();
        if (r.backend.starts != 0 || host.delegate.finishes != 1)
            throw new AssertionError("system delivery must not wait through deletion");
        r.controller.endProfileEdit();
        r.settle();
        if (r.backend.starts != 0) throw new AssertionError("system delivery revived after deletion");
    }

    private static void explicitOwnedRevokeCancelsRetainedStart() {
        var r = activeRig();
        var host = new Host();
        r.enableSession(host.delegate);
        long[] lease = {-1};
        if (!r.controller.beginProfileEdit()) throw new AssertionError("edit reservation refused");
        r.controller.start(host, value -> { lease[0] = value; return Unit.INSTANCE; }, true);
        if (lease[0] < 0 || host.delegate.finishes != 0) throw new AssertionError("lease not retained");
        if (!r.controller.revokeIfOwned(host, lease[0])) throw new AssertionError("owned revoke rejected");
        r.controller.endProfileEdit();
        r.settle();
        if (r.backend.starts != 0 || host.delegate.finishes != 1)
            throw new AssertionError("revoked retained start was not finished exactly once");
    }

    private static void destroyedHostDoesNotRestart() {
        var r = activeRig();
        var host = new Host();
        r.enableSession(host.delegate);
        if (!r.controller.beginProfileEdit()) throw new AssertionError("edit reservation refused");
        r.controller.start(host, null, true);
        if (host.delegate.finishes != 0) throw new AssertionError("start was not retained");
        host.allowed = false;
        r.controller.discardDeferredStart(host); // model an already-destroyed host
        r.controller.endProfileEdit();
        r.settle();
        if (r.backend.starts != 0) throw new AssertionError("destroyed host was restarted");
    }

    private static void staleRevokeDoesNotDiscardRetainedStart() {
        var r = activeRig();
        var host = new Host();
        r.enableSession(host.delegate);
        long[] lease = {-1};
        if (!r.controller.beginProfileEdit()) throw new AssertionError("edit reservation refused");
        r.controller.start(host, value -> { lease[0] = value; return Unit.INSTANCE; }, true);
        if (lease[0] < 0 || r.controller.revokeIfOwned(host, lease[0] + 1))
            throw new AssertionError("stale revoke must not own retained start");
        r.controller.endProfileEdit();
        r.settle();
        if (r.backend.starts != 1) throw new AssertionError("stale revoke discarded retained start");
        r.controller.disconnect(null);
        r.settle();
    }

    // Models only the Service-to-controller bridge; the real Service wiring is
    // exercised separately. Reflection lets the baseline fail behaviorally.
    private static void bindCapturedRevoke(RevocationOrderCheck.Rig r, Host host, long lease) {
        host.fence.bind(lease);
        if (!Long.valueOf(lease).equals(host.fence.recorded())) return;
        try {
            var m = VpnController.class.getMethod("revokeRetainedIfOwned", VpnHost.class, long.class);
            m.invoke(r.controller, host, lease);
        } catch (NoSuchMethodException missingOnBaseline) {
            // Current Service does not deliver a pre-bind revoke to controller.
        } catch (ReflectiveOperationException failure) {
            throw new AssertionError("retained revoke bridge failed", failure);
        }
    }

    private static void revokeBeforeFirstBind() {
        var r = activeRig();
        var host = new Host();
        r.enableSession(host.delegate);
        if (!r.controller.beginProfileEdit()) throw new AssertionError("edit reservation refused");
        if (host.fence.capture() != null) throw new AssertionError("unexpected pre-bind lease");
        r.controller.start(host, lease -> { bindCapturedRevoke(r, host, lease); return Unit.INSTANCE; }, true);
        r.controller.endProfileEdit();
        r.settle();
        r.revokedError();
        if (r.backend.starts != 0 || host.delegate.finishes != 1)
            throw new AssertionError("pre-bind revoke must finish without starting");
    }

    private static void explicitStopBeforeFirstBind() {
        var r = activeRig();
        var host = new Host();
        r.enableSession(host.delegate);
        if (!r.controller.beginProfileEdit()) throw new AssertionError("edit reservation refused");
        host.fence.capture();
        r.controller.disconnect(null);
        r.controller.start(host, lease -> { bindCapturedRevoke(r, host, lease); return Unit.INSTANCE; }, true);
        r.controller.endProfileEdit();
        r.settle();
        r.phase(VpnState.Phase.STOPPED);
        if (r.backend.starts != 0 || host.delegate.finishes != 1)
            throw new AssertionError("explicit stop must win over pre-bind revoke");
    }

    private static void deleteBeforeFirstBind() {
        var r = activeRig();
        var host = new Host();
        r.enableSession(host.delegate);
        host.fence.capture();
        int[] reserved = {0};
        r.controller.disconnectForDeletion(ok -> { if (ok) reserved[0]++; return Unit.INSTANCE; });
        r.controller.start(host, lease -> { bindCapturedRevoke(r, host, lease); return Unit.INSTANCE; }, true);
        r.controller.endProfileEdit();
        r.settle();
        r.phase(VpnState.Phase.STOPPED);
        if (reserved[0] != 1 || r.backend.starts != 0 || host.delegate.finishes != 1)
            throw new AssertionError("deletion must win over pre-bind revoke");
    }

    // Binder has synchronously recorded the lease, but its main-thread
    // runnable has not yet executed when the profile edit ends.
    private static void revokeCapturedBeforeEditEnd(String userAction) {
        var r = activeRig();
        var host = new Host();
        r.enableSession(host.delegate);
        if (!r.controller.beginProfileEdit()) throw new AssertionError("edit reservation refused");
        long[] lease = {-1};
        r.controller.start(host, value -> {
            lease[0] = value;
            host.fence.bind(value);
            return Unit.INSTANCE;
        }, true);
        if (lease[0] < 0 || !Long.valueOf(lease[0]).equals(host.fence.capture()))
            throw new AssertionError("revoke did not capture retained lease");
        if (userAction.equals("stop")) r.controller.disconnect(null);
        r.controller.endProfileEdit();
        int[] reserved = {0};
        if (userAction.equals("delete")) {
            r.controller.disconnectForDeletion(ok -> { if (ok) reserved[0]++; return Unit.INSTANCE; });
        }
        r.controller.revokeIfOwned(host, lease[0]); // delayed posted callback
        if (userAction.equals("delete")) r.controller.endProfileEdit();
        r.settle();
        if (userAction.equals("none")) r.revokedError();
        else r.phase(VpnState.Phase.STOPPED);
        if (userAction.equals("delete") && reserved[0] != 1)
            throw new AssertionError("deletion reservation was not acquired");
        if (r.backend.starts != 0 || host.delegate.finishes != 1)
            throw new AssertionError("captured revoke/explicit stop did not finish once without starting");
    }

    private static void unrelatedRecordedLeaseDoesNotProduceRevokeError() {
        var r = activeRig();
        var host = new Host();
        r.enableSession(host.delegate);
        host.fence.bind(987654321L);
        host.fence.capture();
        if (!r.controller.beginProfileEdit()) throw new AssertionError("edit reservation refused");
        long[] lease = {-1};
        r.controller.start(host, value -> { lease[0] = value; return Unit.INSTANCE; }, true);
        if (lease[0] < 0 || lease[0] == 987654321L) throw new AssertionError("unexpected retained lease");
        r.controller.endProfileEdit();
        if (r.controller.revokeIfOwned(host, 987654321L))
            throw new AssertionError("stale revoke claimed a different lease");
        r.settle();
        // The journal still records ACTIVE and nothing runs: since 25219cd that
        // is reported as vpn_foreground, not as a stop the user asked for.
        r.unrequestedStopError();
        if (r.backend.starts != 0 || host.delegate.finishes != 1)
            throw new AssertionError("disallowed host must finish without misattributing a stale revoke");
    }

    // Model an accepted compatible Service delivery whose foreground promotion
    // throws before controller.start(). The real Service calls fail(host,
    // vpn_foreground) on the main thread in this branch. The duplicate case
    // first retains the same Service while its earlier promotion succeeded.
    private static void foregroundFailureDuringEdit(String ordering) {
        var r = activeRig();
        var host = new Host();
        r.enableSession(host.delegate);
        if (ordering.equals("delete")) {
            int[] reserved = {0};
            r.controller.disconnectForDeletion(ok -> { if (ok) reserved[0]++; return Unit.INSTANCE; });
            r.settle(); // granted once STOPPED is recorded (25219cd)
            if (reserved[0] != 1) throw new AssertionError("delete reservation not acquired");
        } else {
            if (!r.controller.beginProfileEdit()) throw new AssertionError("edit reservation refused");
        }
        if (ordering.equals("duplicate") || ordering.equals("stop")) {
            r.controller.start(host, null, true);
            if (!r.controller.hasServiceHost()) throw new AssertionError("compatible start not retained");
        }
        if (ordering.equals("stop")) r.controller.disconnect(null);
        // Model the Service's accepted-compatible identity and its fallback.
        boolean acceptedForEdit = r.controller.canRetainEditStart();
        if (!acceptedForEdit || !r.controller.failRetainedEditForeground(host)) {
            r.controller.fail(host, "vpn_foreground");
        }
        host.allowed = false; // Service.finish() completed in the model
        r.controller.endProfileEdit();
        r.settle();
        if (r.backend.starts != 0) throw new AssertionError("failed foreground promotion revived a start");
        if (ordering.equals("stop") || ordering.equals("delete")) {
            r.phase(VpnState.Phase.STOPPED);
        } else {
            r.phase(VpnState.Phase.ERROR);
            if (!"vpn_foreground".equals(r.state.getErrorCode()))
                throw new AssertionError("expected foreground error after compatible delivery: " + r.state);
        }
    }

    private static void foregroundFailureFromOtherHostDoesNotConsumeRetained() {
        var r = activeRig();
        var retained = new Host();
        var other = new Host();
        r.enableSession(retained.delegate);
        if (!r.controller.beginProfileEdit()) throw new AssertionError("edit reservation refused");
        r.controller.start(retained, null, true);
        if (r.controller.failRetainedEditForeground(other))
            throw new AssertionError("another host claimed retained edit");
        // This mirrors the Service fallback and subsequent stopSelfResult.
        r.controller.fail(other, "vpn_foreground");
        r.controller.endProfileEdit();
        r.settle();
        if (r.backend.starts != 1 || retained.delegate.finishes != 0)
            throw new AssertionError("other host consumed retained delivery");
        r.controller.disconnect(null);
        r.settle();
    }

    private static void foregroundFailureAfterRecordedRevoke() {
        var r = activeRig();
        var host = new Host();
        r.enableSession(host.delegate);
        if (!r.controller.beginProfileEdit()) throw new AssertionError("edit reservation refused");
        r.controller.start(host, value -> { host.fence.bind(value); return Unit.INSTANCE; }, true);
        if (host.fence.capture() == null) throw new AssertionError("revoke was not captured");
        if (!r.controller.failRetainedEditForeground(host)) throw new AssertionError("failure not handled");
        r.controller.endProfileEdit();
        r.settle();
        if (r.backend.starts != 0) throw new AssertionError("revoked retained delivery started");
        r.revokedError();
    }

    private static void foregroundFailureBeforeOverlappingRevoke() {
        var r = activeRig();
        var host = new Host();
        r.enableSession(host.delegate);
        if (!r.controller.beginProfileEdit()) throw new AssertionError("edit reservation refused");
        long[] lease = {-1};
        r.controller.start(host, value -> { lease[0] = value; host.fence.bind(value); return Unit.INSTANCE; }, true);
        host.captureAfterRead = true;
        if (!r.controller.failRetainedEditForeground(host)) throw new AssertionError("failure not handled");
        if (!Long.valueOf(lease[0]).equals(host.fence.recorded())) throw new AssertionError("revoke not captured");
        if (r.controller.revokeIfOwned(host, lease[0])) throw new AssertionError("late callback consumed failed delivery");
        host.allowed = false; // Service finishes this failed delivery.
        r.controller.endProfileEdit();
        r.settle();
        if (r.backend.starts != 0) throw new AssertionError("failed delivery started");
        r.phase(VpnState.Phase.ERROR);
        if (!"vpn_foreground".equals(r.state.getErrorCode())) throw new AssertionError("foreground failure was replaced");
    }

    /**
     * Some cases construct a controller with its real journal executor, a
     * non-daemon thread, so the JVM must be ended explicitly or a passing
     * case never exits.
     */
    public static void main(String[] args) {
        try {
            run(args);
        } catch (Throwable failure) {
            failure.printStackTrace();
            System.exit(1);
        }
        System.exit(0);
    }

    private static void run(String[] args) {
        switch (args[0]) {
            case "unmarked": unmarkedStartSurvivesEdit(); break;
            case "old_process": oldProcessStartSurvivesEdit(); break;
            case "stop": stopOrRevokeWhileEditing(false); break;
            case "revoke": stopOrRevokeWhileEditing(true); break;
            case "duplicate": duplicateStartsWaitOnce(); break;
            case "delete": deletionDoesNotRetainSystemStart(); break;
            case "owned_revoke": explicitOwnedRevokeCancelsRetainedStart(); break;
            case "destroy": destroyedHostDoesNotRestart(); break;
            case "stale_revoke": staleRevokeDoesNotDiscardRetainedStart(); break;
            case "prebind_revoke": revokeBeforeFirstBind(); break;
            case "prebind_stop": explicitStopBeforeFirstBind(); break;
            case "prebind_delete": deleteBeforeFirstBind(); break;
            case "late_edit_revoke": revokeCapturedBeforeEditEnd("none"); break;
            case "late_edit_stop": revokeCapturedBeforeEditEnd("stop"); break;
            case "late_edit_delete": revokeCapturedBeforeEditEnd("delete"); break;
            case "late_edit_stale": unrelatedRecordedLeaseDoesNotProduceRevokeError(); break;
            case "edit_foreground_first": foregroundFailureDuringEdit("first"); break;
            case "edit_foreground_duplicate": foregroundFailureDuringEdit("duplicate"); break;
            case "edit_foreground_stop": foregroundFailureDuringEdit("stop"); break;
            case "edit_foreground_delete": foregroundFailureDuringEdit("delete"); break;
            case "edit_foreground_other": foregroundFailureFromOtherHostDoesNotConsumeRetained(); break;
            case "edit_foreground_revoke": foregroundFailureAfterRecordedRevoke(); break;
            case "edit_foreground_revoke_overlap": foregroundFailureBeforeOverlappingRevoke(); break;
            default: throw new IllegalArgumentException("unknown edit recovery case");
        }
    }
}
