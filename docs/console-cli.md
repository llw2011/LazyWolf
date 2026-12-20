# Console CLI and device deletion

Current as of 2026-11-07: these commands and device tombstones are implemented.
This is an operational reference, not a remaining implementation plan. Source:
`cmd/lazywolf/consolecmd.go` and `internal/console`. See [source architecture](architecture.md) for module boundaries; no live server status is inferred here.

## 1. `lazywolf console`

Command-line admin for a running LazyWolf. It is a client of the same HTTPS
console API the web page uses, so every server-side rule (session, CSRF
header, Host check, login rate limits, validation) applies unchanged.

```
lazywolf console devices                         id, name, status, tunnel IP, last handshake (no keys)
lazywolf console device revoke <id>
lazywolf console device delete <id>              revoked devices only
lazywolf console services
lazywolf console grants
lazywolf console claim new -name <device> [-grant <svc>]...   or  -device <pending id>
                          [-qr <file.png> [-qr-host <host>]]
common flags: -url https://127.0.0.1:7660  -tls-spki-sha256 <pin>  -data <dir>
```

- Trust: the same SPKI pin as `client claim` (internal/tlspin): no CA,
  `InsecureSkipVerify` with `VerifyPeerCertificate` + `VerifyConnection`,
  re-checked on the finished connection, no session cache (resumption would
  skip the callback), no proxy, plain dials refused, HTTP/1.1 only, no
  redirects. Both use the one constructor
  `tlspin.HTTPClient(pin, HTTPOptions)` (internal/tlspin/http.go); the
  options are only what differs: keep-alive (the CLI reuses one pinned
  connection for login, calls and logout; claim makes one connection per
  request), the timeout and the response header cap (claim 16 KiB, CLI
  64 KiB). Compression is never requested. Each TLS handshake has its own
  bound (`HTTPOptions.HandshakeTimeout`, 0 = 10 s default, never unlimited), since `DialTLSContext` bypasses `Transport.TLSHandshakeTimeout`.
- Pin source: `-tls-spki-sha256`, or else the console certificate in the
  data dir (`tlscert.Inspect`, the same file `lazywolf tls pin` reads); the
  pin used is printed on stderr. The local pin is used only when the `-url`
  host is this machine: loopback, `localhost`, or an IP literal equal to one
  of its interface addresses (e.g. its own LAN IP). Any other host, including
  every other host name (no DNS lookup is made to decide), exits 2 with
  "remote console: pass -tls-spki-sha256 (get it with `lazywolf tls pin` on
  that machine)" before reading the data dir, the password or the network.
  Without a pin and without a readable local certificate: exit 2 as well.
  `http://` is accepted only for a loopback host (a console run without
  `-allow-lan`).
- Password: read once per invocation from the terminal without echo, or as
  one line from redirected stdin (`readSecretLine`, as `passwd`); never from
  argv or the environment. The JSON body is built in one preallocated buffer
  and wiped with the password after the request. Not printed, not logged.
  Copies outside our reach are listed at `loginBody` (net/http and TLS
  write buffers, OS buffers, and the console's own decoded string).
- Session: the cookie lives in memory for the one command and is signed out
  (`POST /api/logout`) on exit; nothing is written to disk.
- Requests send `X-LazyWolf: 1` on non-GET and `Content-Type:
  application/json` with a body; no Origin, which the console accepts (the
  Origin / Referer / Sec-Fetch-Site checks apply only when present).
- Output: public data only. The device structs decode no key fields. `claim
  new` prints the one-time link (that is its purpose), the expiry, the pin
  and the `lazywolf client claim <link> -tls-spki-sha256 <pin> -name <profile>`
  line; the link is stdout only. It also prints each link with
  the pin as `lazywolf://claim?v=1&u=<query-escaped link>&spki=<pin>` (built
  and checked by internal/claimuri, the parser the phone app will use), with
  a warning for a loopback link (a phone cannot reach it: start LazyWolf
  with `-allow-lan`). `-qr <file.png>` writes that URI as a QR code PNG
  (console.DefaultQR, as in the web page): a new file only (checked before
  anything is created, opened with O_EXCL; the directory is created), for
  the link on `-qr-host <host|host:port>` (default: the first link). It
  holds the token: delete it once the phone has scanned it. A `-qr` failure
  after the claim was opened exits 1 but leaves the printed link valid.
  The PNG is made owner-only before anything is written, with
  the data directory's helper (paths.Restrict: on Windows a protected DACL
  for the current user, SYSTEM and Administrators replaces the folder's
  inherited ACL, so a shared folder such as %TEMP% no longer passes its
  access on; elsewhere mode 0600). Still: prefer a folder in your own
  profile, and delete the file after scanning (the CLI says so too).
- `claim new` also prints, under `on the device:`, the same
  claim as `lazywolf client claim "<URI>" -name <profile>` (the claim code
  carries the pin; printed in full like the link, for the first link that
  has a URI). The Web console also provides the claim code/URI and its usage
  guidance; this is no longer a pending server change.
  That line ends with `   (host <host:port>)`, the link's
  host, as it need not be the first link's.
- A malformed `-tls-spki-sha256` (also when a claim link or code is pasted
  into it) is refused with a fixed reason that never repeats the value, so a pasted one-time token does not reach stderr. A claim-like value there says "this is a claim link or claim
  code, not a pin".
- Pasted claim links/codes elsewhere: input that looks like one
  (claimuri.LooksLikeClaim: contains `://`, `/claim/`, `%2Fclaim%2F` or
  `lazywolf:` in any case) as the command, `-name`, `-device`, `-grant`,
  `-qr`, `-qr-host`, a device id, `-data` or a `-flag=value` argument is
  refused (exit 2) with "this looks like a claim link or claim code, not
  <what was expected>", never repeating it, before anything reaches the
  console. `-url` uses the narrower LooksLikeClaimLink (no `://` rule, as
  https:// is expected there). Ordinary typos are still repeated.
- Claim URIs exist only for links on an IPv4 address or an ASCII host name
  (claimuri.CheckHost; `client claim` applies the same rule): an
  IPv6 link is still printed for a browser, without a URI. Loopback is
  decided by claimuri.IsLoopbackHost, shared by the console's warning and
  this CLI's plain-http rule.
- `claim new` resolves `-grant` ids/names (case-insensitive, duplicates
  merged, ambiguous names refused) before changing anything; if a grant or
  the claim fails after the device was added, the device is revoked and
  deleted again (its address stays retired, see below).
- Exit codes: 0 ok, 1 API/network/sign-in error, 2 usage.

## 2. Deleting devices

`DELETE /api/devices/{id}` (session + CSRF like every mutating route):
204; 409 `not_revoked` unless the device is revoked (revoke first, so the
engine has dropped the peer); 404 `not_found`. The Web page currently offers
revocation, while permanent device deletion is available through this CLI/API.

Deletion removes the device, its grants and its claims, and appends a
tombstone `{id, name, tunnel_ip, public_key, deleted_at}` to
`deleted_devices` in state.json:

- the tunnel IP stays retired, as for revoked devices: logs, old configs and
  peers never point at a different device later. With the default /24 that
  bounds lifetime devices to about 253; when it runs out, adding a device
  fails with "no free tunnel address left in <cidr>: the remaining addresses
  are taken by N existing device(s) (revoked ones included) and M
  deleted-device tombstone(s) ...; widen settings.device_cidr ..." (the new
  range must still contain the existing devices' addresses);
- the public key is never accepted again (claims, activation);
- the id is never reused (also not as a service id); the name is free again.
- the tombstone name is only sanity-checked on load (valid UTF-8, at most
  1024 bytes), not with the device name rules, so tightening those rules
  later cannot make an existing state.json unreadable.

Schema v5 (state.json `"version": 5`) adds `deleted_devices`. v4 files are
migrated on open; the v4 file is kept as `state.json.bak`. Older builds
refuse v5 (unknown schema) instead of dropping tombstones, because decoding
uses `DisallowUnknownFields`.
