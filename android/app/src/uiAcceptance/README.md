# Android UI acceptance build

This opt-in debug build uses the production `MainActivity` and actual production details, settings, and service catalog views in a separate package, `local.lazywolf.client.uicheck`. The fixture supplies fixed synthetic display data only. It has no INTERNET permission and its merged manifest removes the VPN and native worker services. The fixture does not claim, install, or store a connection. It does not prove network or VPN behavior.

Build from `android/` using a configured Android SDK and Java 17:

```powershell
.\gradlew.bat -PuiAcceptance=true :app:assembleDebug :app:lintDebug
```

APK: `ui-acceptance/build/outputs/apk/debug/app-debug.apk`. Without this property the normal package and build location are unchanged. This option disables the release variant and cannot be combined with emulator or live acceptance properties. UI-only lint suppresses `ForegroundServiceType` because the VPN Service is intentionally absent from its manifest, while its production source is still compiled; normal-build lint remains unchanged.

After independently confirming the intended USB device, the operator may install the APK and start the production empty-state `MainActivity` using the package launcher. For the standalone synthetic dialogs, choose one `screen` extra (`details`, `settings`, `catalog`, or `purpose`):

```powershell
adb -s <serial> shell am start -n local.lazywolf.client.uicheck/local.lazywolf.client.UiAcceptanceActivity --es screen details
adb -s <serial> shell am start -n local.lazywolf.client.uicheck/local.lazywolf.client.UiAcceptanceActivity --es screen settings --ef fontScale 1.5
adb -s <serial> shell am start -n local.lazywolf.client.uicheck/local.lazywolf.client.UiAcceptanceActivity --es screen catalog --ef fontScale 1.5
adb -s <serial> shell am start -n local.lazywolf.client.uicheck/local.lazywolf.client.UiAcceptanceActivity --es screen purpose --ef fontScale 1.5
```

The optional per-fixture `fontScale` accepts only 1.0 or 1.5 and does not change device configuration. Omitting it preserves the current device font scale. The Activity accepts a new explicit intent while open; close the current dialog first if the platform does not deliver the intent as expected. UI text follows the application's system language setting, with English fallback. System language changes, if desired, are a separate operator action and affect device state. MainActivity smoke covers the actual empty home, add-connection, and about pages; populated dialogs are synthetic fixture states, not a real connection.
