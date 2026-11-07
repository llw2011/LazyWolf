# Non-production recovery journal and gate prototype

This is isolated Java code with no Android imports, app integration, network, or device
access. Run from the repository root with an installed Android Studio JDK:

```powershell
pwsh -NoProfile -File .\tools\android-recovery-gate\run-tests.ps1
```

Pass `-JavaHome 'C:\path\to\jdk'` for another JDK 8+. Tests use a new private
temporary directory and remove it afterward; compiled classes remain under ignored
`build/`. The reported total counts assertions, not independent test cases. Tests
exercise actual journal bytes, synced temporary writes, atomic rename, new gate
instances, corruption, old tokens, denial, and injected failures. The 32 concurrent
calls exercise duplicate requests to one gate; they do not test a concurrent cancel.
Exception injection is not a power-loss or partial-write test. For disarm it covers
failure before the temp write, after temp sync and after rename; for arm it covers
only failure before the temp write, not the two later failure points.

## Assumptions and explicit limitations

* `RecoveryGate` is a single-writer state machine: exactly one object in exactly one
  process owns a journal at any time. It is **not** a multi-process lock. Rebuilding
  a gate in tests represents process death only after the prior gate has stopped.
* The journal contains only a random UUID, revision, state and SHA-256 checksum.
  The checksum detects accidental corruption; it is not authentication. The design
  assumes an app-private trusted local directory. This Java filesystem implementation
  is not `android.util.AtomicFile` and must not be copied into the app without an
  Android-specific review. Atomic rename depends on the filesystem. File fsync is
  requested; directory fsync, power failure and storage hardware guarantees are not
  tested or guaranteed. There is no fallback to a non-atomic rename.
  Only `NoSuchFileException` is treated as a missing journal; other read errors
  latch the gate closed. The tests inject a denied read rather than modifying OS
  permissions, so platform-specific permission behavior remains unverified.
  A missing path can also mean a missing parent, dangling link, or lost former
  record; it does not prove a first run or successful cancellation. Recovery is
  blocked for an empty journal, but an explicit new user arm may initialize it.
* The interface assumes the caller can supply a trusted session UUID on a restart
  event. Android's null sticky Intent carries no UUID; this prototype does **not**
  solve attribution of system restart, old deliveries, or always-on requests. It
  cannot be used to claim an old event is distinguishable from a new session.
* If the disarm write fails before rename, the current instance fails closed and
  does not acknowledge stop, but the old ARMED record may survive process death.
  The test explicitly demonstrates that a reconstructed gate may accept it. No
  design can claim a durable stop or deletion until all required commit and actual
  service cleanup steps succeed; a stronger integration protocol is still required.
  If the rename occurred but acknowledgement failed, the caller still sees uncertain.
* Inputs describing owner and foreground permission are simulated; the prototype
  neither calls `VpnService.prepare()` nor checks `Builder.establish()`. It cannot
  prove another VPN is preserved. Android service registration, lifecycle, Task
  Manager/force-stop handling, `onRevoke` races, TUN/native cleanup, cancellation,
  direct `LwVpnService` starts, foreground deadlines and OEM behavior remain untested.
* No actual Android state, TUN, service, keys, profiles, router or settings are read
  or changed. This artifact is not a fix and does not demonstrate automatic recovery.
