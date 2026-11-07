// Isolated browser fixture; never opens the production data directory or a VPN.
// Start: node scripts/console-ui-fixture.mjs [17760]
// Login: ui-preview-only (public fixture value, not a real credential).
// GET /__test/state requires X-LazyWolf: 1 and reports public state + method/path
// counts only. POST /__test/control requires the same header and JSON:
//   {reset:true, scenario:"default"|"empty"|"long"|"warning", authenticated:true|false}
//   {setup:true|false, expire:true, qr_available:true|false}
//   {next:{method:"POST",path:"/api/devices",delay_ms:1000,status:503,error:"internal"}}
//   {afterMutationFailure:{path:"/api/devices",status:503,error:"internal"}}
// The same controls support POST /api/services and its following GET refresh.
// Rules are one-shot; exact paths only. delay_ms delays a response AFTER its
// mutation commits, allowing close-dialog/logout races to be tested safely.
// Claim codes and WireGuard config are deliberately invalid synthetic fixtures.

import http from "node:http";
import { readFile } from "node:fs/promises";
import { fileURLToPath, pathToFileURL } from "node:url";
import path from "node:path";

const staticRoot = fileURLToPath(new URL("../internal/console/static/", import.meta.url));
const password = "ui-preview-only";
const png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVQIHWP4z8DwHwAFgAI/ScLbtAAAAABJRU5ErkJggg==";
const stamp = () => new Date().toISOString();
const id = (prefix, value) => `${prefix}_${value.toString(16).padStart(16, "0")}`;
const clone = (value) => structuredClone(value);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const csp = "default-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'";

export function createFixtureServer({ port = 17760 } = {}) {
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error("invalid_fixture_port");
  let data, authenticated, setup, qrAvailable, nextRule, afterMutationFailure, sequence, requests;
  const warningStreams = new Set();
  function reset(scenario = "default") {
    if (!["default", "empty", "long", "warning"].includes(scenario)) throw new Error("invalid_fixture_scenario");
    const settings = { listen_port: 51888, mtu: 1412, device_cidr: "10.66.66.0/24", service_cidr: "10.66.67.0/24", endpoint: "192.0.2.10:51888", claim_ttl_minutes: 15 };
    data = { devices: [], services: [], grants: [], claims: [], rate_warnings: [], settings: { saved: settings, running: clone(settings), pending_restart: [] } };
    if (scenario !== "empty") {
      data.devices = [
        { id: id("dev", 1), name: "我的手机", status: "active", tunnel_ip: "10.66.66.2/32", last_handshake: stamp(), endpoint: "192.0.2.22:53128" },
        { id: id("dev", 2), name: "工作电脑", status: "active", tunnel_ip: "10.66.66.3/32", never_handshaked: true },
        { id: id("dev", 3), name: "新设备", status: "pending", tunnel_ip: "10.66.66.4/32" },
        { id: id("dev", 4), name: "旧设备", status: "revoked", tunnel_ip: "10.66.66.5/32", revoked_at: stamp() },
      ].map((device) => ({ ...device, created_at: stamp() }));
      data.services = [
        { id: id("svc", 1), name: "远程桌面", virtual_ip: "10.66.67.2", port: 3389, proto: "tcp", target_host: "127.0.0.1", target_port: 3389, login_protect: null, strict_rate_limit: true, strict_rate_limit_auto: true },
        { id: id("svc", 2), name: "家庭相册", virtual_ip: "10.66.67.3", port: 80, proto: "tcp", target_host: "192.0.2.30", target_port: 5000, login_protect: null, strict_rate_limit: false, strict_rate_limit_auto: true },
      ];
      data.grants = [{ device_id: id("dev", 1), service_id: id("svc", 1) }];
      data.claims = [{ id: id("clm", 1), device_id: id("dev", 1), device_name: "我的手机", kind: "link", status: "used", created_at: stamp(), expires_at: stamp(), used_at: stamp(), used_from: "192.0.2.22" }];
      if (scenario === "long") {
        data.devices[0].name = "长设备名称用于窄屏换行验证-".repeat(4);
        data.devices[1].name = '<img src=x onerror=alert("fixture")>';
        data.services[0].name = "很长的家庭远程桌面服务名称-".repeat(3);
      }
      if (scenario === "warning") {
        data.rate_warnings = [
          { at: stamp(), device_name: "我的手机", service_name: "远程桌面", cooldown_seconds: 300 },
          { at: stamp(), device_name: '<img src=x onerror=alert("fixture")>', service_name: "SSH", cooldown_seconds: 30 },
        ];
      }
    }
    authenticated = false; setup = false; qrAvailable = true;
    nextRule = null; afterMutationFailure = null; sequence = 10; requests = [];
  }
  reset();
  const result = (status, body, headers = {}) => ({ status, body, headers });
  const error = (status, kind) => result(status, { error: kind, message: "Synthetic fixture response" });
  function rule(value) {
    if (!value || typeof value !== "object" || !/^\/api\/[a-z0-9/_-]+$/.test(value.path || "")) throw new Error("invalid_fixture_rule");
    const method = value.method || "GET";
    if (!["GET", "POST", "PUT", "PATCH", "DELETE"].includes(method)) throw new Error("invalid_fixture_rule");
    const delay = value.delay_ms || 0;
    if (!Number.isInteger(delay) || delay < 0 || delay > 10000 || value.status && (!Number.isInteger(value.status) || value.status < 400 || value.status > 599)) throw new Error("invalid_fixture_rule");
    const kind = value.error || "internal";
    if (!/^[a-z_]{1,40}$/.test(kind)) throw new Error("invalid_fixture_rule");
    return { path: value.path, method, delay_ms: delay, status: value.status || 0, error: kind };
  }
  function status() {
    const peers = data.devices.filter((device) => device.status === "active").map((device) => ({ device_id: device.id, name: device.name, tunnel_ip: device.tunnel_ip.split("/")[0], last_handshake: device.last_handshake || null, endpoint: device.endpoint || "", rx_bytes: device.last_handshake ? 2097152 : 0, tx_bytes: device.last_handshake ? 524288 : 0, flows: device.last_handshake ? 1 : 0 }));
    return { version: "UI fixture", engine: true, devices_active: peers.length, services: data.services.length, listen_port: 51888, dns_upstream: "192.0.2.1:53", flows: peers.filter((peer) => peer.last_handshake).length, peers: peers.length, peers_handshaked: peers.filter((peer) => peer.last_handshake).length, peers_online: peers.filter((peer) => peer.last_handshake && Date.now() - Date.parse(peer.last_handshake) < 180000).length, peer_list: peers, rate_warnings: clone(data.rate_warnings), tls: { cert_sha256: "AA:".repeat(31) + "AA", spki_sha256: "ab".repeat(32), not_after: "2027-10-26T00:00:00Z" } };
  }
  function handleAPI(method, pathname, body, req) {
    if (setup) return error(503, "setup_required");
    if (method === "POST" && pathname === "/api/login") {
      if (body.password !== password) return error(401, "bad_password");
      authenticated = true;
      return result(200, { authenticated: true }, { "Set-Cookie": "ui_fixture_session=preview; Path=/; HttpOnly; SameSite=Strict" });
    }
    if (!authenticated || !/(?:^|;\s*)ui_fixture_session=preview(?:;|$)/.test(req.headers.cookie || "")) return error(401, "unauthenticated");
    if (method === "POST" && pathname === "/api/logout") { authenticated = false; return result(204, null, { "Set-Cookie": "ui_fixture_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict" }); }
    if (method === "GET") {
      if (pathname === "/api/status") return result(200, status());
      if (pathname === "/api/session") return result(200, { authenticated: true });
      const key = pathname.slice(5);
      if (key === "claims") return result(200, data.claims.map((claim) => ({ ...clone(claim), device_name: data.devices.find((device) => device.id === claim.device_id)?.name || "" })));
      if (["devices", "services", "grants", "settings"].includes(key)) return result(200, clone(data[key]));
    }
    if (method === "POST" && pathname === "/api/devices") {
      const name = typeof body.name === "string" ? body.name.trim() : "";
      if (!name || name.length > 128 || /:\/\/|\/claim\/|lazywolf:|%2fclaim%2f/i.test(name)) return error(400, "invalid");
      if (data.devices.some((device) => device.status !== "revoked" && device.name === name)) return error(400, "invalid");
      const device = { id: id("dev", ++sequence), name, status: "pending", tunnel_ip: `10.66.66.${sequence}/32`, created_at: stamp() };
      data.devices.push(device); return result(201, clone(device));
    }
    let match = pathname.match(/^\/api\/devices\/(dev_[a-f0-9]{16})(?:\/(revoke|claims))?$/);
    if (match) {
      const device = data.devices.find((item) => item.id === match[1]);
      if (!device) return error(404, "not_found");
      if (method === "PATCH" && !match[2]) {
        if (typeof body.name !== "string" || !body.name.trim() || body.name.length > 128 || /:\/\/|\/claim\/|lazywolf:|%2fclaim%2f/i.test(body.name)) return error(400, "invalid");
        if (data.devices.some((other) => other.id !== device.id && other.status !== "revoked" && other.name === body.name.trim())) return error(400, "invalid");
        device.name = body.name.trim(); return result(200, clone(device));
      }
      if (method === "POST" && match[2] === "revoke") {
        device.status = "revoked"; device.revoked_at = stamp();
        data.claims.filter((claim) => claim.device_id === device.id && claim.status === "open").forEach((claim) => { claim.status = "revoked"; claim.revoked_at = stamp(); });
        return result(200, clone(device));
      }
      if (method === "POST" && match[2] === "claims") {
        if (device.status !== "pending") return error(400, "invalid");
        if (!["link", "qr"].includes(body.kind)) return error(400, "invalid");
        data.claims.filter((claim) => claim.device_id === device.id && claim.status === "open").forEach((claim) => { claim.status = "revoked"; });
        const claim = { id: id("clm", ++sequence), device_id: device.id, device_name: device.name, kind: body.kind, status: "open", created_at: stamp(), expires_at: new Date(Date.now() + data.settings.saved.claim_ttl_minutes * 60000).toISOString() };
        data.claims.unshift(claim);
        if (body.kind === "qr") return result(201, clone(claim));
        const urls = [`https://192.0.2.10:7660/claim/INVALID-UI-FIXTURE-${sequence}`, `https://127.0.0.1:7660/claim/INVALID-UI-FIXTURE-${sequence}`];
        const qrs = urls.map((url) => ({ url, uri: `lazywolf://claim?v=1&u=${encodeURIComponent(url)}&spki=${"ab".repeat(32)}`, png, loopback: url.includes("127.0.0.1") }));
        return result(201, { ...clone(claim), path: `/claim/INVALID-UI-FIXTURE-${sequence}`, urls, qrs, tls: status().tls, note: "Invalid preview fixture; cannot be used for a real connection." });
      }
      if (method === "DELETE" && !match[2]) {
        if (device.status !== "revoked") return error(409, "not_revoked");
        data.devices = data.devices.filter((item) => item !== device); data.claims = data.claims.filter((claim) => claim.device_id !== device.id); data.grants = data.grants.filter((grant) => grant.device_id !== device.id); return result(204);
      }
    }
    match = pathname.match(/^\/api\/claims\/(clm_[a-f0-9]{16})(\/deliver)?$/);
    if (match) {
      const claim = data.claims.find((item) => item.id === match[1]);
      if (!claim) return error(404, "not_found");
      if (method === "DELETE" && !match[2]) { claim.status = "revoked"; claim.revoked_at = stamp(); return result(204); }
      if (method === "POST" && match[2]) {
        if (claim.kind !== "qr" || claim.status !== "open") return error(410, "claim_closed");
        claim.status = "used"; claim.used_at = stamp(); claim.used_from = "127.0.0.1";
        const device = data.devices.find((item) => item.id === claim.device_id); device.status = "active"; device.never_handshaked = true;
        return result(200, { claim: clone(claim), filename: "INVALID-UI-FIXTURE.conf", config: "# INVALID UI FIXTURE — not a WireGuard configuration\nPrivateKey = INVALID-UI-FIXTURE\n", qr: { available: qrAvailable, message: qrAvailable ? "" : "fixture QR unavailable" }, ...(qrAvailable ? { qr_png_base64: png } : {}) });
      }
    }
    match = pathname.match(/^\/api\/grants\/(dev_[a-f0-9]{16})\/(svc_[a-f0-9]{16})$/);
    if (match && ["PUT", "DELETE"].includes(method)) {
      if (!data.devices.some((device) => device.id === match[1] && device.status !== "revoked") || !data.services.some((service) => service.id === match[2])) return error(404, "not_found");
      data.grants = data.grants.filter((grant) => grant.device_id !== match[1] || grant.service_id !== match[2]);
      if (method === "PUT") data.grants.push({ device_id: match[1], service_id: match[2] });
      return result(204);
    }
    if (method === "PUT" && pathname === "/api/settings") {
      if (Object.keys(body).sort().join() !== Object.keys(data.settings.saved).sort().join() || !Number.isInteger(body.claim_ttl_minutes) || body.claim_ttl_minutes < 1 || body.claim_ttl_minutes > 1440) return error(400, "invalid");
      data.settings.saved = clone(body); data.settings.running.endpoint = body.endpoint; data.settings.running.claim_ttl_minutes = body.claim_ttl_minutes;
      data.settings.pending_restart = ["listen_port", "mtu", "device_cidr", "service_cidr"].filter((key) => data.settings.saved[key] !== data.settings.running[key]); return result(200, clone(data.settings));
    }
    if (method === "POST" && pathname === "/api/services") {
      const name = typeof body.name === "string" ? body.name.trim() : "";
      const host = typeof body.target_host === "string" ? body.target_host : "";
      if (Object.keys(body).sort().join() !== ["name", "port", "proto", "target_host", "target_port"].sort().join() ||
          !name || name.length > 128 || /[\x00-\x1f\x7f]/.test(name) ||
          !host || host.length > 253 || /[\s/\x00-\x1f\x7f]/.test(host) ||
          !Number.isInteger(body.port) || body.port < 1 || body.port > 65535 || body.port !== body.target_port ||
          !["tcp", "udp"].includes(body.proto) || data.services.some((service) => service.name.toLowerCase() === name.toLowerCase())) return error(400, "invalid");
      const used = new Set(data.services.map((service) => service.virtual_ip));
      let hostNumber = 1;
      while (hostNumber < 255 && used.has(`10.66.67.${hostNumber}`)) hostNumber++;
      if (hostNumber === 255) return error(400, "invalid");
      const local = ["127.0.0.1", "localhost", "::1", "[::1]"].includes(host);
      const service = { ...clone(body), id: id("svc", ++sequence), name, virtual_ip: `10.66.67.${hostNumber}`,
        login_protect: null, http_compat: false, strict_rate_limit_auto: true,
        strict_rate_limit: local && [22, 3389, 5900, 5985, 5986].includes(body.target_port) };
      data.services.push(service);
      return result(201, clone(service));
    }
    match = pathname.match(/^\/api\/services\/(svc_[a-f0-9]{16})$/);
    if (method === "PUT" && match) {
      const service = data.services.find((item) => item.id === match[1]);
      if (!service) return error(404, "not_found");
      if (typeof body.http_compat !== "boolean" || body.http_compat && body.proto !== "tcp") return error(400, "invalid");
      if (![null, true, false].includes(body.login_protect)) return error(400, "invalid");
      for (const key of ["name", "virtual_ip", "port", "proto", "target_host", "target_port"]) if (body[key] !== service[key]) return error(400, "invalid");
      service.http_compat = body.http_compat;
      service.login_protect = body.login_protect;
      service.strict_rate_limit_auto = body.login_protect === null;
      const local = ["127.0.0.1", "localhost", "::1", "[::1]"].includes(service.target_host);
      service.strict_rate_limit = body.login_protect === null ? local && [22, 3389, 5900, 5985, 5986].includes(service.target_port) : body.login_protect;
      return result(200, clone(service));
    }
    if (method === "DELETE" && match) { data.services = data.services.filter((service) => service.id !== match[1]); data.grants = data.grants.filter((grant) => grant.service_id !== match[1]); return result(204); }
    return error(404, "not_found");
  }
  const server = http.createServer(async (req, res) => {
    const origin = `http://127.0.0.1:${server.address().port}`;
    res.setHeader("Content-Security-Policy", csp); res.setHeader("X-Frame-Options", "DENY"); res.setHeader("X-Content-Type-Options", "nosniff"); res.setHeader("Referrer-Policy", "same-origin"); res.setHeader("Cross-Origin-Opener-Policy", "same-origin"); res.setHeader("Cross-Origin-Resource-Policy", "same-origin"); res.setHeader("Cache-Control", "no-store");
    const send = ({ status: code, body, headers = {} }) => { if (res.destroyed) return; res.writeHead(code, { "Content-Type": "application/json; charset=utf-8", ...headers }); res.end(body === undefined || body === null ? "" : JSON.stringify(body)); };
    try {
      if (req.socket.remoteAddress !== "127.0.0.1" || req.headers.host !== `127.0.0.1:${server.address().port}` || !req.url.startsWith("/")) return send(error(421, "bad_host"));
      const url = new URL(req.url, origin), method = req.method, pathname = url.pathname;
      if (url.search) return send(error(400, "bad_request"));
      const control = pathname.startsWith("/__test/");
      if (control || !["GET", "HEAD"].includes(method)) {
        if (req.headers["x-lazywolf"] !== "1" || req.headers.origin && req.headers.origin !== origin || req.headers["sec-fetch-site"] && !["same-origin", "none"].includes(req.headers["sec-fetch-site"])) return send(error(403, "csrf"));
      }
      const chunks = []; let size = 0;
      for await (const chunk of req) { size += chunk.length; if (size > 65536) return send(error(413, "body_too_large")); chunks.push(chunk); }
      let body = {};
      if (size) { if (!/^application\/json(?:;|$)/i.test(req.headers["content-type"] || "")) return send(error(415, "content_type")); body = JSON.parse(Buffer.concat(chunks).toString("utf8")); if (!body || Array.isArray(body) || typeof body !== "object") return send(error(400, "bad_request")); }
      if (method === "GET" && pathname === "/__test/state") return send(result(200, { fixture: true, authenticated, setup, qr_available: qrAvailable, ...clone(data), requests: clone(requests), mutation_count: requests.filter((entry) => entry.method !== "GET").length }));
      if (method === "POST" && pathname === "/__test/control") {
        if (body.reset) reset(body.scenario || "default");
        if (typeof body.authenticated === "boolean") authenticated = body.authenticated;
        if (typeof body.setup === "boolean") setup = body.setup;
        if (body.expire) authenticated = false;
        if (typeof body.qrAvailable === "boolean") qrAvailable = body.qrAvailable;
        if (typeof body.qr_available === "boolean") qrAvailable = body.qr_available;
        if (body.next) nextRule = rule(body.next);
        if (body.afterMutationFailure) afterMutationFailure = rule({ ...body.afterMutationFailure, method: "GET" });
        if (body.reset) for (const stream of warningStreams) stream.write(`event: warnings\ndata: ${JSON.stringify(data.rate_warnings)}\n\n`);
        return send(result(200, { fixture: true, ok: true }));
      }
      if (method === "GET" && pathname === "/api/warnings/events") {
        if (!authenticated || !/(?:^|;\s*)ui_fixture_session=preview(?:;|$)/.test(req.headers.cookie || "")) return send(error(401, "unauthenticated"));
        if (warningStreams.size >= 16) return send(error(503, "busy"));
        res.writeHead(200, { "Content-Type": "text/event-stream; charset=utf-8", "X-Accel-Buffering": "no" });
        warningStreams.add(res);
        res.on("close", () => warningStreams.delete(res));
        res.write(`event: warnings\ndata: ${JSON.stringify(data.rate_warnings)}\n\n`);
        return;
      }
      if (pathname.startsWith("/api/")) {
        const known = /^\/api\/(?:login|logout|session|status|devices(?:\/dev_[a-f0-9]{16}(?:\/(?:claims|revoke))?)?|services(?:\/svc_[a-f0-9]{16})?|claims(?:\/clm_[a-f0-9]{16}(?:\/deliver)?)?|grants(?:\/dev_[a-f0-9]{16}\/svc_[a-f0-9]{16})?|settings)$/.test(pathname);
        if (!known) return send(error(404, "not_found"));
        const current = nextRule && nextRule.method === method && nextRule.path === pathname ? nextRule : null;
        if (current) nextRule = null;
        const reply = current?.status ? error(current.status, current.error) : handleAPI(method, pathname, body, req);
        requests.push({ method, path: pathname, status: reply.status });
        if (requests.length > 1000) requests.shift();
        if (afterMutationFailure && !["GET", "HEAD"].includes(method) && reply.status < 400) { nextRule = afterMutationFailure; afterMutationFailure = null; }
        if (current?.delay_ms) await sleep(current.delay_ms);
        return send(reply);
      }
      const assets = { "/": ["index.html", "text/html; charset=utf-8"], "/app.js": ["app.js", "application/javascript; charset=utf-8"], "/app.css": ["app.css", "text/css; charset=utf-8"] };
      if (method !== "GET" || !Object.hasOwn(assets, pathname)) return send(error(404, "not_found"));
      const [file, type] = assets[pathname];
      res.writeHead(200, { "Content-Type": type }); res.end(await readFile(path.join(staticRoot, file)));
    } catch { if (!res.headersSent) send(error(400, "fixture_request_failed")); else res.destroy(); }
  });
  server.requestTimeout = 15000; server.headersTimeout = 10000;
  return { server, listen: () => new Promise((resolve, reject) => { server.once("error", reject); server.listen(port, "127.0.0.1", () => resolve(server.address().port)); }) };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  if (process.argv.length > 3 || process.argv[2] && !/^\d{1,5}$/.test(process.argv[2])) throw new Error("usage: node console-ui-fixture.mjs [port]");
  const fixture = createFixtureServer({ port: process.argv[2] ? Number(process.argv[2]) : 17760 });
  const actualPort = await fixture.listen();
  process.stdout.write(`UI fixture only: http://127.0.0.1:${actualPort}\n`);
  for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => { fixture.server.closeAllConnections(); fixture.server.close(() => process.exit(0)); });
}
