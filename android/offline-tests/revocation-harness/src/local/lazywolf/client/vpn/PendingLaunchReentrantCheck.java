package local.lazywolf.client.vpn;

import kotlin.Unit;
import kotlin.jvm.functions.Function1;
import java.util.ArrayList;
import java.util.List;

/** Executes the real controller with a synchronous, reentrant observer. */
public final class PendingLaunchReentrantCheck {
    private static void cancelBeforeLaunch() {
        var r = new RevocationOrderCheck.Rig();
        int[] cancellation = {0};
        int[] completion = {0};
        Function1<VpnState, Unit> observer = state -> {
            if (state.getPhase() == VpnState.Phase.STARTING && cancellation[0]++ == 0) {
                r.controller.disconnect(() -> { completion[0]++; return Unit.INSTANCE; });
            }
            return Unit.INSTANCE;
        };
        r.controller.observe(observer);
        r.controller.connect();
        r.settle();
        r.controller.removeObserver(observer);
        if (cancellation[0] != 1 || r.context.serviceRequests != 0 ||
                r.state.getPhase() != VpnState.Phase.STOPPED || completion[0] != 1 || r.backend.starts != 0) {
            throw new AssertionError("cancel during STARTING must prevent the service launch and complete once: " +
                "cancellations=" + cancellation[0] + ", serviceRequests=" + r.context.serviceRequests +
                ", state=" + r.state + ", completions=" + completion[0] + ", backendStarts=" + r.backend.starts);
        }
        System.out.println("Cancellation before service launch check passed");
    }

    private static void cancelDuringThrowingLaunch() {
        var r = new RevocationOrderCheck.Rig();
        int[] completion = {0};
        r.context.onStart = () -> r.controller.disconnect(() -> { completion[0]++; return Unit.INSTANCE; });
        r.context.failStart = true;
        r.controller.connect();
        r.settle();
        if (r.context.serviceRequests != 1 || r.state.getPhase() != VpnState.Phase.STOPPED ||
                r.state.getErrorCode() != null || completion[0] != 1 || r.backend.starts != 0) {
            throw new AssertionError("cancel during a throwing service request must stop and complete once: " +
                "serviceRequests=" + r.context.serviceRequests + ", state=" + r.state +
                ", completions=" + completion[0] + ", backendStarts=" + r.backend.starts);
        }
        System.out.println("Cancellation during throwing service launch check passed");
    }

    private static void uncancelledThrowingLaunchReportsError() {
        var r = new RevocationOrderCheck.Rig();
        r.context.failStart = true;
        r.controller.connect();
        r.settle();
        if (r.context.serviceRequests != 1 || r.state.getPhase() != VpnState.Phase.ERROR ||
                !"vpn_foreground".equals(r.state.getErrorCode()) || r.backend.starts != 0) {
            throw new AssertionError("uncancelled service request failure must report vpn_foreground: " +
                "serviceRequests=" + r.context.serviceRequests + ", state=" + r.state +
                ", backendStarts=" + r.backend.starts);
        }
        System.out.println("Uncancelled service launch failure check passed");
    }

    /**
     * A deliberately synthetic ordering: an already-finished host reports a
     * pre-start failure while a later, already withdrawn launch is pending.
     * On Android one LwVpnService instance exists at a time and a finished
     * instance is destroyed before the next delivery, so fail() is only
     * called by the instance handling the current delivery. The controller
     * therefore does not track which host a pending command belongs to; the
     * invariants that matter are checked: the user's stop completes exactly
     * once and stays recorded, and the withdrawn command never starts a
     * backend (66d3bd2). The stale failure may still be shown as its own
     * error state; it changes nothing that is persisted.
     */
    private static void staleHostFailureCannotRestartWithdrawnLaunch(String code) {
        var r = new RevocationOrderCheck.Rig();
        var oldHost = new RevocationOrderCheck.Host();
        var newHost = new RevocationOrderCheck.Host();
        int[] callbacks = {0};
        r.controller.start(oldHost);
        r.controller.stop(oldHost);
        r.settle();
        r.controller.connect();
        r.controller.disconnect(() -> { callbacks[0]++; return Unit.INSTANCE; });
        r.controller.fail(oldHost, code);
        r.settle();
        int callbacksBeforeDelivery = callbacks[0];
        r.enableSession(newHost);
        r.controller.start(newHost);
        r.settle();
        boolean shown = r.state.getPhase() == VpnState.Phase.STOPPED ||
            (r.state.getPhase() == VpnState.Phase.ERROR && code.equals(r.state.getErrorCode()));
        if (callbacksBeforeDelivery != 1 || callbacks[0] != 1 || r.context.serviceRequests != 0 ||
                r.backend.starts != 0 || newHost.finishes != 1 || !shown ||
                r.intentStore.value.getDesired() != DesiredConnectionJournal.Desired.STOPPED ||
                r.controller.acceptsStartCommand(null, false)) {
            throw new AssertionError("synthetic stale-host " + code +
                " broke the withdrawn launch: callbacksBeforeDelivery=" + callbacksBeforeDelivery +
                ", callbacks=" + callbacks[0] + ", serviceRequests=" + r.context.serviceRequests +
                ", finalState=" + r.state + ", backendStarts=" + r.backend.starts +
                ", newHostFinishes=" + newHost.finishes + ", desired=" + r.intentStore.value.getDesired());
        }
        System.out.println("Synthetic stale-host failure cannot restart a withdrawn launch: " + code);
    }

    /**
     * connect() is refused while a stop is being finalized (finalizingStop,
     * 25219cd): the STOPPED emit and the stop callbacks run inside that
     * window. The refusal happens before anything is recorded, so no ACTIVE
     * is left without a launch, and a connect() issued afterwards (as the app
     * does: only from a user action after VPN consent) launches normally.
     */
    private static void connectAfterFinalizedStopLaunches(RevocationOrderCheck.Rig r, List<String> events,
            List<String> expected, String label) {
        if (!events.equals(expected) || r.context.serviceRequests != 0 ||
                r.state.getPhase() != VpnState.Phase.STOPPED ||
                r.intentStore.value.getDesired() != DesiredConnectionJournal.Desired.STOPPED) {
            throw new AssertionError(label + ": reentrant connect during stop finalization must be refused " +
                "without recording ACTIVE: events=" + events + ", requests=" + r.context.serviceRequests +
                ", state=" + r.state + ", desired=" + r.intentStore.value.getDesired());
        }
        r.controller.connect();
        r.settle();
        if (r.context.serviceRequests != 1 || r.state.getPhase() != VpnState.Phase.STARTING ||
                r.intentStore.value.getDesired() != DesiredConnectionJournal.Desired.ACTIVE ||
                !events.get(events.size() - 1).equals("service")) {
            throw new AssertionError(label + ": connect after the stop finished did not launch: events=" + events +
                ", requests=" + r.context.serviceRequests + ", state=" + r.state);
        }
    }

    private static void stoppedObserverReconnectIsRefusedUntilStopFinishes() {
        var r = new RevocationOrderCheck.Rig();
        var events = new ArrayList<String>();
        boolean[] cancelled = {false};
        boolean[] reconnected = {false};
        r.context.onStart = () -> events.add("service");
        Function1<VpnState, Unit> observer = state -> {
            if (state.getPhase() == VpnState.Phase.STARTING && !cancelled[0]) {
                cancelled[0] = true;
                r.controller.disconnect(() -> { events.add("afterStop"); return Unit.INSTANCE; });
            } else if (state.getPhase() == VpnState.Phase.STOPPED && cancelled[0] && !reconnected[0]) {
                reconnected[0] = true;
                r.controller.connect();
            }
            return Unit.INSTANCE;
        };
        r.controller.observe(observer);
        r.controller.connect();
        r.settle();
        r.controller.removeObserver(observer);
        if (!reconnected[0]) throw new AssertionError("observer never saw STOPPED");
        connectAfterFinalizedStopLaunches(r, events, List.of("afterStop"), "STOPPED observer");
        System.out.println("STOPPED observer reconnect is refused until the stop finishes");
    }

    private static void afterStopReconnectIsRefusedUntilStopFinishes() {
        var r = new RevocationOrderCheck.Rig();
        var events = new ArrayList<String>();
        boolean[] cancelled = {false};
        r.context.onStart = () -> events.add("service");
        Function1<VpnState, Unit> observer = state -> {
            if (state.getPhase() == VpnState.Phase.STARTING && !cancelled[0]) {
                cancelled[0] = true;
                r.controller.disconnect(() -> {
                    events.add("first");
                    r.controller.connect();
                    return Unit.INSTANCE;
                });
                r.controller.disconnect(() -> { events.add("second"); return Unit.INSTANCE; });
            }
            return Unit.INSTANCE;
        };
        r.controller.observe(observer);
        r.controller.connect();
        r.settle();
        r.controller.removeObserver(observer);
        connectAfterFinalizedStopLaunches(r, events, List.of("first", "second"), "afterStop callback");
        System.out.println("afterStop reconnect is refused until all stop callbacks finish");
    }
    private static void repeatedCancellationCompletesEachCallbackOnce() {
        var r = new RevocationOrderCheck.Rig();
        int[] callbacks = {0, 0};
        boolean[] cancelled = {false};
        Function1<VpnState, Unit> observer = state -> {
            if (state.getPhase() == VpnState.Phase.STARTING && !cancelled[0]) {
                cancelled[0] = true;
                r.controller.disconnect(() -> { callbacks[0]++; return Unit.INSTANCE; });
                r.controller.disconnect(() -> { callbacks[1]++; return Unit.INSTANCE; });
            }
            return Unit.INSTANCE;
        };
        r.controller.observe(observer);
        r.controller.connect();
        r.settle();
        r.controller.removeObserver(observer);
        if (callbacks[0] != 1 || callbacks[1] != 1 || r.context.serviceRequests != 0 ||
                r.state.getPhase() != VpnState.Phase.STOPPED) {
            throw new AssertionError("repeated cancellation must complete each callback once: first=" + callbacks[0] +
                ", second=" + callbacks[1] + ", requests=" + r.context.serviceRequests + ", state=" + r.state);
        }
        System.out.println("Repeated cancellation completes each callback once");
    }

    private static void stoppedObserverCanCancelDeferredReconnect() {
        var r = new RevocationOrderCheck.Rig();
        int[] callbacks = {0, 0};
        boolean[] cancelled = {false};
        boolean[] retried = {false};
        Function1<VpnState, Unit> observer = state -> {
            if (state.getPhase() == VpnState.Phase.STARTING && !cancelled[0]) {
                cancelled[0] = true;
                r.controller.disconnect(() -> { callbacks[0]++; return Unit.INSTANCE; });
            } else if (state.getPhase() == VpnState.Phase.STOPPED && cancelled[0] && !retried[0]) {
                retried[0] = true;
                r.controller.connect();
                r.controller.disconnect(() -> { callbacks[1]++; return Unit.INSTANCE; });
            }
            return Unit.INSTANCE;
        };
        r.controller.observe(observer);
        r.controller.connect();
        r.settle();
        r.controller.removeObserver(observer);
        if (!retried[0] || callbacks[0] != 1 || callbacks[1] != 1 || r.context.serviceRequests != 0 ||
                r.state.getPhase() != VpnState.Phase.STOPPED) {
            throw new AssertionError("reentrant reconnect cancelled before launch: retried=" + retried[0] +
                ", first=" + callbacks[0] + ", second=" + callbacks[1] + ", requests=" +
                r.context.serviceRequests + ", state=" + r.state);
        }
        System.out.println("STOPPED observer can cancel deferred reconnect");
    }

    private static void afterStopCanRegisterAnotherStopCallback() {
        var r = new RevocationOrderCheck.Rig();
        int[] callbacks = {0, 0, 0};
        boolean[] cancelled = {false};
        Function1<VpnState, Unit> observer = state -> {
            if (state.getPhase() == VpnState.Phase.STARTING && !cancelled[0]) {
                cancelled[0] = true;
                r.controller.disconnect(() -> {
                    callbacks[0]++;
                    r.controller.disconnect(() -> { callbacks[2]++; return Unit.INSTANCE; });
                    return Unit.INSTANCE;
                });
                r.controller.disconnect(() -> { callbacks[1]++; return Unit.INSTANCE; });
            }
            return Unit.INSTANCE;
        };
        r.controller.observe(observer);
        r.controller.connect();
        r.settle();
        r.controller.removeObserver(observer);
        if (callbacks[0] != 1 || callbacks[1] != 1 || callbacks[2] != 1 ||
                r.context.serviceRequests != 0 || r.state.getPhase() != VpnState.Phase.STOPPED) {
            throw new AssertionError("nested stop callback must not be lost: first=" + callbacks[0] +
                ", second=" + callbacks[1] + ", nested=" + callbacks[2] + ", requests=" +
                r.context.serviceRequests + ", state=" + r.state);
        }
        System.out.println("Nested afterStop callback is retained");
    }

    public static void main(String[] args) {
        if (args.length > 1) throw new IllegalArgumentException("expected at most one case selector");
        String selected = args.length == 0 ? "all" : args[0];
        switch (selected) {
            case "before": cancelBeforeLaunch(); break;
            case "during": cancelDuringThrowingLaunch(); break;
            case "uncancelled": uncancelledThrowingLaunchReportsError(); break;
            case "stale_permission": staleHostFailureCannotRestartWithdrawnLaunch("vpn_permission"); break;
            case "stale_foreground": staleHostFailureCannotRestartWithdrawnLaunch("vpn_foreground"); break;
            case "observer_reconnect": stoppedObserverReconnectIsRefusedUntilStopFinishes(); break;
            case "callback_reconnect": afterStopReconnectIsRefusedUntilStopFinishes(); break;
            case "multi_cancel": repeatedCancellationCompletesEachCallbackOnce(); break;
            case "cancel_reconnect": stoppedObserverCanCancelDeferredReconnect(); break;
            case "nested_callback": afterStopCanRegisterAnotherStopCallback(); break;
            case "all":
                cancelBeforeLaunch();
                cancelDuringThrowingLaunch();
                uncancelledThrowingLaunchReportsError();
                break;
            case "handoff_all":
                stoppedObserverReconnectIsRefusedUntilStopFinishes();
                afterStopReconnectIsRefusedUntilStopFinishes();
                repeatedCancellationCompletesEachCallbackOnce();
                stoppedObserverCanCancelDeferredReconnect();
                afterStopCanRegisterAnotherStopCallback();
                break;
            default: throw new IllegalArgumentException("unknown case: " + selected);
        }
    }
}
