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

    private static void oldHostFailureDoesNotConsumeNewCancellation(String code) {
        var r = new RevocationOrderCheck.Rig();
        var oldHost = new RevocationOrderCheck.Host();
        var newHost = new RevocationOrderCheck.Host();
        int[] callbacks = {0};
        // A deliberately synthetic ordering: an already-finished host reports
        // a pre-start failure while a later launch is pending cancellation.
        // This does not assert Android can actually deliver this ordering.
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
        if (callbacksBeforeDelivery != 0 || callbacks[0] != 1 ||
                r.state.getPhase() != VpnState.Phase.STOPPED ||
                r.backend.starts != 0 || newHost.finishes != 1) {
            throw new AssertionError("synthetic stale-host " + code +
                " consumed the new cancellation: callbacksBeforeDelivery=" + callbacksBeforeDelivery +
                ", callbacks=" + callbacks[0] + ", finalState=" + r.state +
                ", backendStarts=" + r.backend.starts + ", newHostFinishes=" + newHost.finishes);
        }
        System.out.println("Synthetic stale-host failure did not consume new cancellation: " + code);
    }

    private static void stoppedObserverReconnectWaitsForStopCallback() {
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
        if (!events.equals(List.of("afterStop", "service")) || r.context.serviceRequests != 1 ||
                r.state.getPhase() != VpnState.Phase.STARTING) {
            throw new AssertionError("old stop callback must finish before reentrant launch: events=" + events +
                ", requests=" + r.context.serviceRequests + ", state=" + r.state);
        }
        System.out.println("STOPPED observer reconnect waits for stop callback");
    }

    private static void afterStopReconnectWaitsForOtherCallbacks() {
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
        if (!events.equals(List.of("first", "second", "service")) || r.context.serviceRequests != 1 ||
                r.state.getPhase() != VpnState.Phase.STARTING) {
            throw new AssertionError("all stop callbacks must finish before callback-requested launch: events=" +
                events + ", requests=" + r.context.serviceRequests + ", state=" + r.state);
        }
        System.out.println("afterStop reconnect waits for remaining stop callbacks");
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
            case "stale_permission": oldHostFailureDoesNotConsumeNewCancellation("vpn_permission"); break;
            case "stale_foreground": oldHostFailureDoesNotConsumeNewCancellation("vpn_foreground"); break;
            case "observer_reconnect": stoppedObserverReconnectWaitsForStopCallback(); break;
            case "callback_reconnect": afterStopReconnectWaitsForOtherCallbacks(); break;
            case "multi_cancel": repeatedCancellationCompletesEachCallbackOnce(); break;
            case "cancel_reconnect": stoppedObserverCanCancelDeferredReconnect(); break;
            case "nested_callback": afterStopCanRegisterAnotherStopCallback(); break;
            case "all":
                cancelBeforeLaunch();
                cancelDuringThrowingLaunch();
                uncancelledThrowingLaunchReportsError();
                break;
            case "handoff_all":
                stoppedObserverReconnectWaitsForStopCallback();
                afterStopReconnectWaitsForOtherCallbacks();
                repeatedCancellationCompletesEachCallbackOnce();
                stoppedObserverCanCancelDeferredReconnect();
                afterStopCanRegisterAnotherStopCallback();
                break;
            default: throw new IllegalArgumentException("unknown case: " + selected);
        }
    }
}
