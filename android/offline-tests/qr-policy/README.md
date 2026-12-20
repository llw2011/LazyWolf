# QR admission check

Run `pwsh -NoProfile -File android/offline-tests/qr-policy/run.ps1`. It compiles the production admission gate with a fake parser and checks bounds, disallowed states, malformed inputs and parser failures. It does not test ZXing, Android Camera2, JNI parsing, lifecycle, permissions, network, or real devices. Build output stays under `build/`.
