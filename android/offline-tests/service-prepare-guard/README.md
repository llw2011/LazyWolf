# Background VPN preparation guard

After compiling the Android application, run from the project root:

```powershell
pwsh -NoProfile -File android/offline-tests/service-prepare-guard/verify.ps1 -ClassesDir <compiled-debug-kotlin-classes>
```

The guard disassembles all compiled application classes under
`local.lazywolf.client`, verifies that only `MainActivity` and the lambda classes Kotlin generates for
its methods (`MainActivity$<method>$<n>`, such as the consent check in
`deadSessionReconnectAllowed`) reference `VpnService.prepare`, and checks that `LwVpnService` calls
`VpnService.Builder.establish`. It also instantiates the actual compiled
`LwVpnService` against JVM-only Android stubs and calls
`isRecoveryAllowed`: the fake `prepare` would record a modeled takeover.
The test fails if that method calls the fake `prepare`.

This is a static direct-call guard and a single fake-platform method check.
It does not detect reflection, dynamically loaded code, transitive calls in
external libraries, or prove that every path in the Activity is user initiated.
It does not run `onStartCommand`, `Builder.establish`, Android Service, Binder,
the VPN permission flow, or any device. Platform behavior depends on the OS.
`-RecoveryCase other_vpn_before_revoke` in the separate revocation harness
models the controller's cleanup after a fake `establish` returns null.
