# Offline VPN controller ordering harness

This runs the compiled, unmodified `VpnController` class from an Android debug
build on a desktop JVM. A fake main-handler queue and manually drained workers
(including the desired-connection journal executor) let the test place
cancellation, replacement and late callbacks in a chosen order. Android
service launching and profile access are placeholders. No real VPN, device,
network, Keystore or service is used.

Run from the project root after compiling the app, for example:

```powershell
pwsh -NoProfile -File android/offline-tests/revocation-harness/run.ps1 -ClassesDir android/app/build/tmp/kotlin-classes/debug
```

`-ClassesDir` must point to the Kotlin classes of the source revision being
examined. The script uses Android Studio's JBR and Kotlin 1.9.24 from the
Gradle cache; both paths are overridable. Output is written to a fresh directory
inside the harness's ignored `build` directory. Every mode compiles every
check, so a stale source cannot hide behind a mode that skips it.

## Default run

With no mode switch the script runs every check and prints
`Revocation harness: all N checks passed` only if all of them pass:

- the baseline and owned-revocation contract (`RevocationOrderCheck`,
  `LeaseContractCheck`); the baseline also reports known gaps, and a passing
  run does not mean those gaps are fixed;
- every `-PendingCase`, `-CleanupCase`, `-ServiceCase`, `-RecoveryCase` and
  `-EditRecoveryCase` target listed below;
- the start-command identity checks (`-Identity`).

Each target runs in its own JVM. A missing contract method fails rather than
silently passing. Pass `-BaselineOnly` only to examine older candidates that
lack the contract. The checks exercise direct controller calls; they cannot
prove Android's Binder callback order, Service lifecycle, framework
permissions, file-descriptor ownership or secret clearing. A controller-level
gap is not proof that a specific phone delivered the relevant callback.

The rigs model the desired-connection journal introduced with the dual-process
worker: a fresh install records nothing, so a sticky or compatible restart is
refused until an `ACTIVE` record exists, and stop/revoke writes complete on
the journal executor before their callbacks run. Checks that model a running
or restartable session therefore seed `ACTIVE` and settle the queues where the
product waits for a journal write.

## Selectors

Any one selector runs a single target; selectors cannot be combined.

`-PendingCase before`, `during`, `uncancelled`, `all`, `observer_reconnect`,
`callback_reconnect`, `multi_cancel`, `cancel_reconnect`, `nested_callback`,
`handoff_all`, `stale_permission` and `stale_foreground` cover synchronous
cancellation around service startup and observer/callback handoff. A
reconnect while a stop is still being recorded is refused before any journal
write; the reconnect is accepted once the stop is final. The stale selectors
model a finished old host reporting a pre-start failure after a new connect
was requested and cancelled: the failure is shown, but it neither completes
the new cancellation early nor lets the cancelled host start a backend. This
is a deliberately synthetic ordering, not evidence that Android delivers it.

`-CleanupCase retry_failure`, `retry_success`, `replacement`, `watcher`,
`sink`, `deletion_race`, `stale_completion` and `stale_deletion` model
cleanup exceptions, registered resources, replacement and deletion timing.
A non-compatible start for a command that was withdrawn before any delivery
consumed it is finished without reading the profile, until the next
`connect()`. These fake exceptions do not establish that a device experienced
them. `JournalControllerCheck.cancelledCommandCannotStartAfterDeletion` in the
recovery contract covers the deletion order with the journal rig.

`-ServiceCase old_failure`, `explicit_stop`, `running_duplicate`,
`cleanup_failure`, `revoked`, `multi_delivery`, `stale_revoke` and `destroyed`
model same-host deliveries through both entry paths the Service uses: an
always-on `SERVICE_INTERFACE` start and a sticky (null-intent) restart. A
sticky restart while cleanup failed retries the retained cleanup and never
replaces the session. The synthetic host records the start ID its `finish()`
would stop and a foreground flag; these checks do not execute the real
Service, `stopSelfResult`, notifications or lifecycle.

`-RecoveryCase before`, `after`, `other_vpn_before_revoke`,
`other_vpn_unsafe_model`, `event_after_fd_closed`, `underlying_error`,
`stale_sink`, `stop`, `revoke`, `cleanup_failure`, `terminal`,
`status_linkage`, `budget`, `revoke_before_handoff`, `revoke_after_handoff`,
`fd_close_retry`, `cancel_during_start` and `system_while_waiting` use fake
native code, a fake watcher and integer tokens in place of file descriptors.
They check network events around a startup failure, stale status callbacks,
user stop/revoke, cleanup failure, permanent errors and the limit of three
automatic reattempts. `other_vpn_before_revoke` models another VPN taking
ownership before Binder revoke is recorded; the controller must not start a
new native session. `other_vpn_unsafe_model` is a negative control: its fake
host models a pre-consented `prepare()` check reclaiming ownership (as in the
Android 10 AOSP implementation), and the target passes only if the harness
detects that. The product never calls `prepare()` during recovery. These
targets do not test the real Go bridge, actual TUN ownership or Keystore. For
direct compiled Service call checks run `../service-prepare-guard/verify.ps1`.

`-EditRecoveryCase` (see `$EditRecoveryCases` in `run.ps1`, including
`unmarked`, `old_process`, `stop`, `revoke`, `duplicate`, `delete`,
`owned_revoke`, `destroy` and `stale_revoke`) model a compatible start
delivered while a profile edit owns the reservation. A valid delivery is
retained until the edit finishes without starting a TUN during the edit;
explicit user stop or revoke cancels it, and a deletion's reservation is
granted only once its stop is recorded. The stop/revoke tests assert that a
delivery was retained first, avoiding a vacuous pass.

`-Identity` exercises captured app Intent identities: stale app-command
rejection, matching pending cancellation, deletion followed by a new profile,
and redelivery to a new process. When the issuing process died before the
Service received its `ACTION_CONNECT`, Android redelivers that Intent to a new
process; it (like a legacy unmarked app command) is honoured only while
`ACTIVE` is recorded, no stop or revoke write is pending, the journal is
readable and no user action happened in the new process. A recorded stop,
revoke or deletion, and a fresh install, refuse it. These are synthetic
controller calls; they do not execute `Service.onStartCommand`, the
foreground-service deadline, `stopSelfResult`, Binder callbacks or a system
restart.
