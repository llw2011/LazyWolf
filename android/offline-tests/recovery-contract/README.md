# Recovery contract checks

Build the current Android sources with `:app:compileDebugKotlin :app:compileDebugUnitTestKotlin`, then run `pwsh -NoProfile -File android/offline-tests/recovery-contract/run-check.ps1` from the repository root.

The runner uses Android Studio's JBR, the local SDK and cached Kotlin standard library. It executes the actual compiled controller with deterministic fake platform, storage and native backend implementations, followed by the journal and worker policy checks. It does not access a phone, start a VPN, or validate real Binder/TUN behavior.

Generated classes are confined to the ignored `build/` directory.
