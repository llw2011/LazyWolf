# Recovery state and race model — no Android runtime

From the repository root, using Android Studio's bundled JDK:

```powershell
pwsh -NoProfile -File .\tools\android-recovery-races\run-tests.ps1
```

Use `-JavaHome 'C:\path\to\jdk'` to select another JDK 8+. The count is
assertions, not independent test cases. Compiled classes are kept under `build/`.

The model distinguishes a durable session UUID, a process-local request number,
and an individual binding generation. A valid cold notification can stop its
matching durable session before any bind; an old UUID cannot stop a new session.
Connected, disconnected, binding-died and null-binding callback outcomes all
use the same binding fence. Attach failure attempts disarm, and write failure
returns uncertainty. It uses real competing JVM threads for 100 stop-vs-connect
iterations. The journal is **in-memory and injected**, not a filesystem or
Android `AtomicFile`; sequential reconstructed objects represent hypothetical
processes and are not run concurrently against a shared journal. Separate tests
also explicitly run bind-then-stop and stop-then-bind; the concurrent test does not
require the scheduler to exercise both orders.

`stickyDelivery()` deliberately accepts **no** session UUID or source proof.
It reads the journal's current ARMED session. One counterexample simulates two
externally different histories with identical current inputs and shows that the
model cannot distinguish a hypothetical stale null delivery from a current one;
this does not claim Android actually delivers that stale event. Another shows a
failed disarm can leave ARMED and allow a later reconstruction to start. A third
shows an arm write may commit even when the caller observes an error. All are
expected demonstrations of limits, not passing safety claims.

The lock models ideal serialized transitions. Tests do not cover asynchronous
disk writes, partial writes, directory sync, Android Binder or service callbacks,
TUN creation, notifications, actual user-stop/revoke delivery, always-on,
foreground service eligibility, or network isolation. Observed stop/revoke is an
injected event, and a real user stop can happen without any callback. In particular,
the session UUID passed to observed revoke is injected by the test; Android's
`onRevoke()` does not deliver this UUID, and mapping it safely to a session is
not demonstrated. `userConnect()` replaces any active model session immediately;
the model does not close or wait for the old TUN, native resources, or service
binding, so it does not validate safe replacement of an active connection. There is no
call to `VpnService.prepare()` or actual current-VPN ownership check in this JVM
model. This work does not change the candidate, the product, or any device.
