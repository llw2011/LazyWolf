# QR camera luminance offline check

Run `pwsh -NoProfile -File android/offline-tests/qr-camera/run.ps1`. This compiles the production Y-plane copier in isolation and tests buffers with row padding, pixel stride, nonzero positions, direct buffers and malformed sizes. It does not launch Camera2, access the camera, decode a QR image, or prove device lifecycle behavior.

After ZXing core 3.5.4 is present in the local Gradle cache, `pwsh -NoProfile -File android/offline-tests/qr-camera/run-decode.ps1` runs the production decoder on generated synthetic QR pixels, including rotation, padded/pixel-stride images and non-QR/invalid inputs. It does not download dependencies or test optical capture, permissions, camera lifetime, or on-device UI.
