# Android locale formatter offline check

Run `pwsh -NoProfile -File android/offline-tests/i18n-format/run.ps1` from the repository root. The script compiles the current Android Kotlin source, then runs `src/Check.java` against the resulting formatter using the Android Studio JBR and cached Kotlin standard library. Output remains under this directory's `build/`.

This checks locale-aware numeric/date formatting, time zones, invalid timestamps, and explicit 12/24-hour patterns. It does not exercise Android settings, resources, UI, or device behavior; Android instrumentation and visual verification remain separate.
