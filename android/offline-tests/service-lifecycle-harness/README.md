# Service lifecycle fake-platform harness

After compiling the Android application, run from the project root:

```powershell
pwsh -NoProfile -File android/offline-tests/service-lifecycle-harness/verify.ps1 -ClassesDir <compiled-debug-kotlin-classes>
```

The JVM loads the actual compiled `LwVpnService`, its actual `RevocationFence` and model classes. Lightweight synthetic Android and controller classes simulate delivery, foreground operations, permission denial, lease ownership and PendingIntent identity. Tests cover rejected old starts and provisional notifications, failed foreground promotion and a newer start, an editing-retained start including first and repeated foreground promotion failures and fallback, revocation before the first lease bind for both retained and ordinary starts, revocation queued before service destruction, `stopSelfResult` refusing to stop, `establish()` returning null, old/legacy/cross-instance disconnect actions and current-lease disconnect, plus cancellation of replaced/destroyed handles and synthetic PendingIntent creation or cancellation failures.

The fake PendingIntent model keys a service intent by action, component and request code (it intentionally does not use extras); it is not Android's full implementation. The controller is a behavioral stub, so this suite does not prove actual controller-service integration, real framework lifecycle or permission behavior, native VPN establishment, process recovery, or device acceptance. It uses no device, VPN, server, or production configuration.
