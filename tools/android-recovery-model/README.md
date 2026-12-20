# Android recovery reference model (JVM only)

This directory is an isolated specification experiment, not an Android app change.
The synchronized state machine models one active user lease, a conceptual system
restart record, at most one recovery, and cancellation that wins once committed.
It has no Android SDK, device, service, VPN, network, or production configuration access.

On Windows with Android Studio's bundled JDK:

```powershell
pwsh -NoProfile -File .\tools\android-recovery-model\run-tests.ps1
```

To select another JDK: add `-JavaHome 'C:\path\to\jdk'`. Requires JDK 8 or later.
Build outputs remain in this directory's ignored `build` folder.

Tests cover system restart delivery, cancel before and during recovery for disconnect,
delete, revoke and user stop, old-generation events, other VPN owner, denied start,
establish failure, and 32 simultaneous duplicate deliveries. Assertions are checked
unconditionally, without `-ea`.

## Limits and integration obligations

These are model tests only. They do **not** prove Android will restart any service,
allow a new foreground service, deliver a callback after a user stop, or safely
perform VPN operations on any device. `systemRestartDelivery` is an injected event;
the numeric lease is conceptual bookkeeping and is **not** supplied by Android's
null sticky Intent. The model also assumes an abstract durable lease and a system
restart record: a production solution must design and verify persistence, atomic
write failures, event identification, start/disarm acknowledgement and crashes in
each transition. Model cancellation is atomic; real binder calls, TUN establish,
and deletion are asynchronous and need their own generation fences and cleanup.

The owner outcome models `Builder.establish()` failing if another VPN is prepared.
The production code must never invoke `VpnService.prepare()` during background
recovery, must check actual system behavior and permissions, and must stop after a
rejected foreground start or an ambiguous/revoked owner. `USER_STOPPED` is an
injected observation, not a claim that all Android versions supply one. Force stop,
Task Manager stop, cross-process restart and OEM behavior need independent testing.
