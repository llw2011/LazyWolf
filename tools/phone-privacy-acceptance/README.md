# Synthetic USB acceptance

This local driver exercises the desktop product's `phoneprivacy.Manager` safety,
planning, mutation journal and recovery APIs. It may only disable and restore
`local.lazywolf.trafficprobe`. It cannot install or uninstall apps, change VPN or
network settings, or target another package. It does not create an exception to
the Manager's safety checks.

Prerequisites: the locally built synthetic fixture is already installed; its
complete APK SHA-256 is known; the user has authorized this specific test. Select
the USB serial and current Android user explicitly. A new private evidence
directory is required for each run. Use an installed absolute adb executable;
the driver does not install tools.

```powershell
$env:GOTMPDIR = 'D:\Apps\LazyWolf\.gotmp'
$env:GOPROXY = 'off'
go run ./tools/phone-privacy-acceptance -adb $adbPath -serial $usbSerial -expected-user $androidUser -expected-apk-sha256 $fixtureSHA256 -out $newEvidenceDirectory
```

Preflight requires an independent user app, complete identity and protection
checks, exact whole-APK hash, and an originally enabled state. The driver saves
the original package state before asking the Manager for a disable plan. After
the disable attempt, it uses a separate bounded context to recover using the
product record, then verifies the original enabled enum, identity and APK hash.
Successful cleanup does not turn a failed acceptance step into a passing result.

If the process is killed, use the same directory and target with
`-recover-only`. That mode never begins another disable. It refuses mismatched
baselines, replaced APKs, stale records or changes requiring explicit recovery
review. Inspect the desktop's recovery details instead of forcing a retry.

Console output is limited to pass/fail booleans. `baseline.json` and `result-*.json`
contain only this synthetic package and hashed device identifiers. The private
`state` subdirectory contains the Manager's original action journal, including
the exact USB target needed for safe recovery. Treat the entire directory as
private test evidence, not a public distribution artifact. Remove it only after
the independent post-test baseline check is complete.

Mock-only unit tests never execute adb:

```powershell
go test ./tools/phone-privacy-acceptance
```
