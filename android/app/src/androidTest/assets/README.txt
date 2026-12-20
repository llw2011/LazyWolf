claim-fixture.p12 is a generated, synthetic loopback TLS fixture.
Alias: fixture. Password: lazywolf-test-only.
It is packaged ONLY in the instrumentation test APK, never the client APK.
Its private key is deliberately a public test fixture and must never protect a real service.
The tests bind 127.0.0.1 with a random port and create no production device records.

SECURITY NOTE: this certificate, its private key and the password above are test-only
and intentionally public. They are used solely by instrumentation tests that listen on
loopback (127.0.0.1). Never reuse them for a real console, server or release signing.
