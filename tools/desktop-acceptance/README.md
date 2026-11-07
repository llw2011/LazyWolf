# Windows desktop acceptance fixture

This private tool creates a new, temporary LazyWolf server for a real Windows
GUI claim and service-access check. It never opens the production store, starts
the installed service, or changes network adapters, routes, DNS or firewall
rules. `serve` does not start any windows; the separate `gui` command starts only
the specified desktop executable, after permission to show it has been given.

Build from the private repository with the existing Go toolchain:

```powershell
$env:GOTMPDIR = 'D:\Apps\LazyWolf\.gotmp'
go test ./tools/desktop-acceptance
go build -o artifacts/desktop-live-20261105/desktop-acceptance.exe ./tools/desktop-acceptance
```

The tool is Windows-only: the real store and claimed client use current-account
DPAPI, and the claim/control files have a protected ACL granting access only to
the current Windows user. No password, key, token or claim URI is printed.

## Start

First choose existing service targets for the machine running the fixture.
Every target is required and must be an exact private/loopback IPv4 address and
nonzero port. Hostnames, public IPs, unspecified addresses and IPv6 are refused.
Do not reuse example targets without confirming the test topology.

```powershell
& $fixture serve -root $sessionRoot -ttl 30m `
  -web-target $webIPv4AndPort -ssh-target $sshIPv4AndPort -rdp-target $rdpIPv4AndPort
```

`$sessionRoot` must not exist yet. Its existing parent must have no junctions or
symlinks. Allowed directory names are `desktop-acceptance-<suffix>`, or `session`
inside `desktop-live-<suffix>`. The helper creates a marker tied to that exact
absolute directory and refuses to reuse a prior run.

All listener endpoints are fixed: HTTPS `127.0.0.1:17861` and WireGuard UDP
`127.0.0.1:17862`. An occupied port fails; it is never evicted. The isolated
engine uses `127.0.0.1:9` for in-tunnel DNS, and all real targets use numeric IPs.
It does not query the router DNS or create a DNS listener. The standard
`10.66.66/67` virtual ranges exist solely inside separate userspace network
stacks; these ranges are required by the current service-catalog protocol and
are not installed as host routes.

Exactly one temporary device receives three services: HTTP Web (virtual port
80 with compatibility mode), SSH (22), and RDP (3389). The chosen target ports
may differ. No administrative password or login is needed: setup uses only the
new store, while the GUI exercises the actual pinned HTTPS claim and device
catalog handlers. Other administrative API calls remain unavailable.

The first stdout JSON line reports `state: ready` and the deadline. Read
`<root>\claim-uri-private.txt` only into the GUI automation process's memory;
never echo it or include it in screenshots/logs. Launch the unchanged desktop
GUI through the lifecycle wrapper, never directly against this scratch data:

```powershell
& $fixture gui -root $sessionRoot -desktop $absoluteDesktopExe
```

Put the desktop executable in a sibling `bin` directory and the session in a
separate directory. The wrapper refuses data inside the executable directory,
matching the product's existing data-path protection. It passes only
`-data <root>\client-data`, then waits for the actual GUI process to exit.

The wrapper holds a stable, current-user-only sibling lock from before the
active-fixture check until GUI exit. The GUI explicitly inherits that lock
handle, so a wrapper crash cannot allow cleanup while its GUI remains alive.
This covers an idle GUI, initial claim, and connection operations alike. Paste
the claim code through the normal Add connection flow. The helper does not
approve visible windows or perform remote login on the user's behalf.

For a later service-only acceptance run after GUI claim has already been
verified, the helper can pre-claim the single device without copying the code:

```powershell
& $fixture claim-client -root $sessionRoot
```

This command holds the same lifecycle guard, verifies the active server using
its fixed TLS pin, reads the private claim file only into memory, and calls the
production desktop controller's Claim method. The code's origin and pin must
match this fixture. It does not connect, start the GUI, print the code or pass
it through command-line arguments. The controller closes afterward; a repeated
claim is refused. Start the GUI using the guarded `gui` command when ready.

## Status and stop

```powershell
& $fixture status -root $sessionRoot
& $fixture stop -root $sessionRoot
```

Both commands read the private control file internally and use pinned HTTPS.
Status prints only the temporary device state, claim/handshake booleans, active
flow count and deadline. Stop asks the helper to end, waits at most 20 seconds
for that exact process, and reports whether cleanup remains pending. No shell
command contains an access token.

Disconnect and close the acceptance GUI before stopping the fixture. Stop (or
the deadline) shuts down HTTPS, revokes the temporary device, closes the engine
and listeners, deletes the claim file, and removes the marked run directory.
If the GUI is still alive (even idle or before claiming), the engine still stops
and revocation is applied, but the run directory remains for explicit cleanup:

```powershell
& $fixture cleanup -root $sessionRoot
```

Cleanup refuses a live wrapped GUI, running fixture, running client profile,
mismatched marker, or reparse point. It holds the stable sibling lock throughout
verification and deletion, first marks the session closed, then deletes the
exact absolute run directory. A later GUI launch must reacquire that same lock
and recheck the closed/missing marker plus pinned active server status.

The empty `.<session-name>.desktop-gui.lock` remains in the parent as a stable
synchronization object; it contains no token, configuration or credentials.
Keep it until all acceptance processes have exited. On setup failure, use the
same cleanup command for a successfully marked run. Keep non-secret acceptance
notes outside the session root if they need to survive cleanup.

The maximum/default lifetime is 30 minutes (minimum 1 minute). Expiry revokes
access and closes the fixture even if a GUI remains open; it never terminates
the GUI or logs out a remote account. The Windows GUI, browser rendering, SSH
login and RDP desktop checks must be recorded separately from the fixture's
unit tests.
