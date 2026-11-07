package local.lazywolf.client.vpn;

/** Target checks for uncertain native Stop; synthetic faults, not Android evidence. */
public final class CleanupRetryCheck {
    private static RevocationOrderCheck.Rig failedStop() {
        var r = new RevocationOrderCheck.Rig();
        var host = new RevocationOrderCheck.Host();
        r.enableSession(host);
        r.controller.start(host);
        r.settle();
        r.phase(VpnState.Phase.WAITING_NETWORK);
        r.backend.failStop = true;
        r.controller.disconnect(null);
        r.settle();
        r.phase(VpnState.Phase.ERROR);
        if (r.backend.stops != 1) throw new AssertionError("expected one attempted native stop");
        return r;
    }

    private static void repeatedFailureMustNotLookStopped() {
        var r = failedStop();
        r.controller.disconnect(null);
        r.settle();
        if (r.backend.stops != 2 || r.state.getPhase() != VpnState.Phase.ERROR) {
            throw new AssertionError("second disconnect must retry Stop and retain an error on failure; stops="
                    + r.backend.stops + ", state=" + r.state);
        }
    }

    private static void retrySuccessMustActuallyCallStop() {
        var r = failedStop();
        r.backend.failStop = false;
        r.controller.disconnect(null);
        r.settle();
        if (r.backend.stops != 2 || r.state.getPhase() != VpnState.Phase.STOPPED) {
            throw new AssertionError("STOPPED requires a successful retry; stops=" + r.backend.stops
                    + ", state=" + r.state);
        }
    }

    private static void uncertainStopMustNotStartReplacement() {
        var r = failedStop();
        var replacement = new RevocationOrderCheck.Host();
        replacement.enabled = true;
        r.controller.start(replacement);
        r.settle();
        if (r.backend.starts != 1 || r.state.getPhase() != VpnState.Phase.ERROR) {
            throw new AssertionError("system/replacement start cannot overlap uncertain cleanup; starts="
                    + r.backend.starts + ", state=" + r.state);
        }
    }

    private static void watcherRegistrationCleanupMustRemainRetryable() {
        var r = new RevocationOrderCheck.Rig();
        var host = new RevocationOrderCheck.Host();
        r.enableSession(host);
        host.failWatcherStart = true;
        host.failWatcherClose = true;
        r.controller.start(host);
        r.settle();
        r.phase(VpnState.Phase.ERROR);
        if (!"vpn_cleanup".equals(r.state.getErrorCode()) || host.watcherCloses != 1 || r.backend.starts != 0)
            throw new AssertionError("failed watcher must stay as cleanup debt");
        host.failWatcherClose = false;
        r.controller.disconnect(null);
        r.settle();
        r.phase(VpnState.Phase.STOPPED);
        if (host.watcherCloses != 2) throw new AssertionError("watcher close was not retried");
    }

    private static void sinkFailureMustRemainRetryable() {
        var r = new RevocationOrderCheck.Rig();
        var host = new RevocationOrderCheck.Host();
        r.enableSession(host);
        r.controller.start(host);
        r.settle();
        r.backend.failSinkRemoval = true;
        r.controller.disconnect(null);
        r.settle();
        if (!"vpn_cleanup".equals(r.state.getErrorCode()) || r.backend.sinkRemovals != 1 || r.backend.stops != 1)
            throw new AssertionError("sink failure not retained while other cleanup was attempted");
        r.backend.failSinkRemoval = false;
        r.controller.disconnect(null);
        r.settle();
        r.phase(VpnState.Phase.STOPPED);
        if (r.backend.sinkRemovals != 2 || r.backend.stops != 1)
            throw new AssertionError("retry must clean only outstanding sink debt");
    }

    private static void deletionReservationRejectsInterleavedFailure() {
        var r = failedStop();
        r.backend.failStop = false;
        int[] result = {0};
        r.controller.disconnectForDeletion(ok -> { result[0] = ok ? 1 : -1; return kotlin.Unit.INSTANCE; });
        var unrelated = new RevocationOrderCheck.Host();
        r.controller.fail(unrelated, "vpn_permission");
        if (result[0] != 0 || unrelated.finishes != 1) throw new AssertionError("unrelated failure consumed pending reservation");
        r.settle();
        if (result[0] != 1 || r.controller.beginProfileEdit())
            throw new AssertionError("cleanup completion must atomically reserve deletion");
        r.controller.connect();
        if (r.context.serviceRequests != 0) throw new AssertionError("reserved deletion allowed a connection");
        r.controller.endProfileEdit();
        if (!r.controller.beginProfileEdit()) throw new AssertionError("deletion reservation could not be released");
        r.controller.endProfileEdit();
    }

    private static void staleCleanupFailureCannotStickAfterReplacement() throws Exception {
        var r = new RevocationOrderCheck.Rig();
        var oldHost = new RevocationOrderCheck.Host();
        var replacement = new RevocationOrderCheck.Host();
        r.enableSession(oldHost);
        replacement.enabled = true;
        r.controller.start(oldHost);
        r.settle();
        r.backend.failStop = true;
        r.backend.sink.invoke("{\"state\":\"failed\"}");
        r.worker.drain(); // cleanup fails; its completion is still queued on main
        r.backend.failStop = false;
        r.controller.start(replacement);
        r.worker.drain(); // retry cleanup, then create replacement
        android.os.Handler.drain();
        r.settle();
        var field = VpnController.class.getDeclaredField("cleanupUncertain");
        field.setAccessible(true);
        if (field.getBoolean(r.controller) || r.backend.starts != 2)
            throw new AssertionError("stale completion retained a cleared cleanup debt");
        r.controller.disconnect(null);
        r.settle();
        r.phase(VpnState.Phase.STOPPED);
    }

    // Hypothetical Android command ordering; never claim a real device delivered it.
    private static void oldHostMustNotAllowCancelledStartAfterDeletion() {
        var r = new RevocationOrderCheck.Rig();
        var oldHost = new RevocationOrderCheck.Host();
        var pendingHost = new RevocationOrderCheck.Host();
        r.enableSession(pendingHost);
        r.controller.connect();
        int[] deletion = {0};
        r.controller.disconnectForDeletion(ok -> {
            deletion[0] = ok ? 1 : -1;
            if (ok) r.controller.endProfileEdit(); // model completed local deletion
            return kotlin.Unit.INSTANCE;
        });
        r.controller.fail(oldHost, "vpn_permission");
        r.settle();
        if (deletion[0] != 1) throw new AssertionError("synthetic precondition: deletion not completed");
        // Model that the user later saves a different profile before old A arrives.
        r.controller.start(pendingHost);
        r.settle();
        if (r.backend.starts != 0)
            throw new AssertionError("old failure consumed pending cancellation and a delayed start launched the new profile");
    }

    public static void main(String[] args) throws Exception {
        switch (args[0]) {
            case "retry_failure": repeatedFailureMustNotLookStopped(); break;
            case "retry_success": retrySuccessMustActuallyCallStop(); break;
            case "replacement": uncertainStopMustNotStartReplacement(); break;
            case "watcher": watcherRegistrationCleanupMustRemainRetryable(); break;
            case "sink": sinkFailureMustRemainRetryable(); break;
            case "deletion_race": deletionReservationRejectsInterleavedFailure(); break;
            case "stale_completion": staleCleanupFailureCannotStickAfterReplacement(); break;
            case "stale_deletion": oldHostMustNotAllowCancelledStartAfterDeletion(); break;
            default: throw new IllegalArgumentException("unknown cleanup case");
        }
    }
}
