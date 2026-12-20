// Isolated browser fixture; never opens the production data directory or a VPN.
// Start: node scripts/console-ui-fixture.mjs [17760]
// Login: ui-preview-only (public fixture value, not a real credential).
// GET /__test/state requires X-LazyWolf: 1 and reports public state + method/path
// counts only. POST /__test/control requires the same header and JSON:
//   {reset:true, scenario:"default"|"empty"|"long"|"warning"|"apps"|"home-review", authenticated:true|false}
//   {setup:true|false, expire:true, qr_available:true|false}
//   {next:{method:"POST",path:"/api/devices",delay_ms:1000,status:503,error:"internal"}}
//   {afterMutationFailure:{path:"/api/devices",status:503,error:"internal"}}
// The same controls support POST /api/services and its following GET refresh.
// Rules are one-shot; exact paths only. delay_ms delays a response AFTER its
// mutation commits, allowing close-dialog/logout races to be tested safely.
// Claim codes and WireGuard config are deliberately invalid synthetic fixtures.

import http from "node:http";
import { createHash } from "node:crypto";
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

export function createFixtureServer({ port = 17760, scenario = "default", layoutAssistant = false } = {}) {
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error("invalid_fixture_port");
  let data, authenticated, setup, qrAvailable, nextRule, afterMutationFailure, sequence, requests;
  const warningStreams = new Set();
  const sampleSource = "https://updates.example.com/releases/";
  const layoutChecks = new Map();
  if (layoutAssistant) {
    layoutChecks.set("/api/folder-apps/" + id("svc", 3) + "/status", { status: "readable" });
    layoutChecks.set("/api/devices/" + id("dev", 2) + "/service-statuses", {
      states: { LazyWolfClient: "running", LazyWolf: "not_installed", LazyWolfRelay: "unknown", TermService: "stopped", sshd: "paused" },
    });
  }
  let sync;
  function reset(scenario = "default") {
    if (!["default", "empty", "long", "warning", "apps", "home-review"].includes(scenario)) throw new Error("invalid_fixture_scenario");
    const settings = { listen_port: 51888, mtu: 1412, device_cidr: "10.66.66.0/24", service_cidr: "10.66.67.0/24", endpoint: "192.0.2.10:51888", claim_ttl_minutes: 15 };
    data = { devices: [], services: [], grants: [], claims: [], rate_warnings: [], settings: { saved: settings, running: clone(settings), pending_restart: [] } };
    sync = {enabled:false,source:"",running:false};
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
      if (scenario === "apps" || scenario === "home-review") {
        data.settings.running.connect_path = data.settings.saved.connect_path = "enhanced";
        data.devices[0].purpose = "home";
        Object.assign(data.devices[1], { name: "书房电脑", purpose: "office", last_handshake: stamp(), never_handshaked: false, can_publish: true, can_check_services: true });
        Object.assign(data.devices[2], { name: "出差笔记本", purpose: "home", status: "active", last_handshake: stamp(),
          purpose_request: { id: id("req", 1), target: "office", expires_at: new Date(Date.now() + 86400000).toISOString() } });
        for (const service of data.services) data.grants.push({ device_id: data.devices[2].id, service_id: service.id });
        data.services[1].target_host = "album.home";
        if (scenario === "home-review") {
          Object.assign(data.devices[1], { purpose_request: { id: id("req", 2), target: "home", expires_at: new Date(Date.now() + 86400000).toISOString() } });
          Object.assign(data.services[0], { provider_ip: "10.66.66.3", target_host: "10.66.66.3" });
          data.grants = [{ device_id: data.devices[0].id, service_id: data.services[0].id },
            { device_id: data.devices[1].id, service_id: data.services[1].id }];
        }
        if (layoutAssistant) {
          data.devices[1].online = true;
          data.services.push({ id: id("svc", 3), kind: "folder", folder_device_id: id("dev", 2), name: "旅行照片", folder_root: "D:\\旅行照片" });
        }
      }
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
  reset(scenario);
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
  // auditRecords is a synthetic, fixed-shape history so the log page and its
  // filters can be laid out in isolation. Times are relative to load.
  function auditRecords(params) {
    const now = Date.now();
    const seed = [
      ["operation", "登录", "成功", "", "", ""],
      ["operation", "添加设备", "成功", "我的手机", "", ""],
      ["connection", "一次连接结束", "正常结束", "我的手机", "远程桌面", "发送 12.4 KB · 接收 48.1 KB · 4 分 12 秒"],
      ["operation", "允许访问应用", "成功", "我的手机", "远程桌面", ""],
      ["connection", "一次连接结束", "正常结束", "工作电脑", "家庭相册", "发送 3.0 KB · 接收 220.5 KB · 1 分 03 秒"],
      ["operation", "撤销设备", "成功", "旧设备", "", ""],
      ["operation", "修改密码", "成功", "", "", ""],
      ["connection", "一次连接结束", "权限变更后中断", "我的手机", "远程桌面", "发送 1.1 KB · 接收 800 B · 2 秒"],
      ["operation", "删除设备", "成功", "旧设备", "", ""],
    ];
    const all = seed.map(([kind, title, resultText, deviceName, serviceName, detail], i) => ({ time: new Date(now - (seed.length - i) * 37 * 60000).toISOString(), kind, kind_label: kind === "connection" ? "连接" : "操作", title, result: resultText, device_name: deviceName, service_name: serviceName, detail }));
    const kind = params.get("kind") || "";
    const q = (params.get("q") || "").trim().toLocaleLowerCase();
    const from = params.get("from") || "";
    const to = params.get("to") || "";
    if (!kind && !q && !from && !to) {
      return { available: true, operations: 6, connections: 3, first_at: all[0].time, last_at: all[all.length - 1].time, recent: all.slice(-5).reverse() };
    }
    const matches = all.filter((item) => (!kind || item.kind === kind)
      && (!q || [item.title, item.result, item.device_name, item.service_name, item.detail].join(" ").toLocaleLowerCase().includes(q))
      && (!from || item.time.slice(0, 10) >= from)
      && (!to || item.time.slice(0, 10) <= to));
    return {
      available: true, operations: 6, connections: 3,
      filter: { kind, query: q, from: from ? new Date(from + "T00:00:00").toISOString() : undefined, to: to ? new Date(to + "T00:00:00").toISOString() : undefined },
      total: matches.length,
      recent: matches.slice(-200).reverse(),
    };
  }
  // auditExport mirrors the server's CSV shape (UTF-8 BOM + Chinese header) so
  // the filtered download path can be exercised without touching real history.
  function auditExport(params) {
    const response = auditRecords(params);
    const rows = response.filter
      ? response.recent.slice().sort((a, b) => a.time.localeCompare(b.time))
      : response.recent.slice().reverse();
    const cell = (value) => `"${String(value ?? "").replaceAll('"', '""')}"`;
    const lines = [["时间", "类别", "动作", "结果", "设备", "应用", "详情"].map(cell).join(",")];
    for (const item of rows) lines.push([item.time, item.kind_label, item.title, item.result, item.device_name, item.service_name, item.detail].map(cell).join(","));
    return result(200, "\uFEFF" + lines.join("\r\n") + "\r\n", { "Content-Type": "text/csv; charset=utf-8", "Content-Disposition": 'attachment; filename="lazywolf-audit-fixture.csv"' });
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
      const lifetime = body.remember === true ? "; Max-Age=2592000" : "";
      return result(200, { authenticated: true }, { "Set-Cookie": "ui_fixture_session=preview; Path=/; HttpOnly; SameSite=Strict" + lifetime });
    }
    if (!authenticated || !/(?:^|;\s*)ui_fixture_session=preview(?:;|$)/.test(req.headers.cookie || "")) return error(401, "unauthenticated");
    // Synthetic metadata only. The fixture never fetches an update.
    if (pathname === "/api/updates/sync") {
      if (method === "GET") return result(200, sync);
      if (method === "POST" && scenario === "apps") {
        if (body.action === "enable" && body.source === sampleSource) sync = {enabled:true,source:sampleSource,running:true};
        else if (body.action === "disable") sync = {enabled:false,source:sampleSource,running:false};
        else return error(400, "update_source_invalid");
        return result(200, sync);
      }
    }
    if (method === "POST" && pathname === "/api/logout") { authenticated = false; return result(204, null, { "Set-Cookie": "ui_fixture_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict" }); }
    if (method === "GET") {
      if (pathname === "/api/status") return result(200, status());
      if (layoutChecks.has(pathname)) return result(200, layoutChecks.get(pathname));
      if (pathname === "/api/session") return result(200, { authenticated: true });
      // Metadata only. There is no upload, release or download backend here.
      if (pathname === "/api/updates") return result(200, [
        { product: "windows-amd64", current: { version: "0.1.29" }, current_id: "a".repeat(64),
          candidate: { version: "0.1.30" }, id: "b".repeat(64) },
        { product: "android-arm64", candidate: { version: "0.1.30" }, id: "c".repeat(64) }
      ]);
      if (pathname === "/api/audit/records") return result(200, auditRecords(new URL(req.url, "http://fixture").searchParams));
      if (pathname === "/api/audit/export") return auditExport(new URL(req.url, "http://fixture").searchParams);
      const key = pathname.slice(5);
      if (key === "tokens" && layoutAssistant) return result(200, [
        {id: id("atk", 1), name: "家庭助手", scopes: ["control"], status: "active", permission_key: "layout-1", expires_at: new Date(Date.now()+86400000).toISOString()}
      ]);
      if (key === "tokens" || key === "folder-proposals" || key === "share-requests") return result(200, []);
      if (key === "claims") return result(200, data.claims.map((claim) => ({ ...clone(claim), device_name: data.devices.find((device) => device.id === claim.device_id)?.name || "" })));
      if (key === "services" && scenario === "apps") return result(200, data.services.map((service) => ({
        ...service, approval_key: createHash("sha256").update(JSON.stringify(service)).digest("hex")
      })));
      if (["devices", "services", "grants", "settings"].includes(key)) return result(200, clone(data[key]));
    }
    if (method === "POST" && pathname === "/api/devices") {
      const name = typeof body.name === "string" ? body.name.trim() : "";
      if (!name || name.length > 128 || /:\/\/|\/claim\/|lazywolf:|%2fclaim%2f/i.test(name)) return error(400, "invalid");
      if (data.devices.some((device) => device.status !== "revoked" && device.name === name)) return error(400, "invalid");
      const device = { id: id("dev", ++sequence), name, purpose: body.purpose || "home", status: "pending", tunnel_ip: `10.66.66.${sequence}/32`, created_at: stamp() };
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
      const provider = data.devices.find((d) => d.id === body.provider_device_id && d.status === "active" && d.can_publish);
      const recipients = body.device_ids ?? [];
      const host = provider ? provider.tunnel_ip.split("/")[0] : typeof body.target_host === "string" ? body.target_host : "";
      if (Object.keys(body).some((key) => !["name", "port", "proto", "target_host", "target_port", "device_ids", "provider_device_id", "http_compat"].includes(key)) ||
          (body.provider_device_id && (!provider || body.target_host || data.settings.saved.connect_path !== "enhanced")) ||
          !Array.isArray(recipients) || new Set(recipients).size !== recipients.length ||
          recipients.some((rid) => rid === provider?.id || !data.devices.some((d) => d.id === rid && d.status !== "revoked")) ||
          !name || Array.from(name).length > 64 || /[\x00-\x1f\x7f]/.test(name) ||
          !host || host.length > 253 || /[\s/\x00-\x1f\x7f]/.test(host) ||
          ![body.port, body.target_port].every((p) => Number.isInteger(p) && p >= 1 && p <= 65535) ||
          !["tcp", "udp"].includes(body.proto) || data.services.some((service) => service.name.toLowerCase() === name.toLowerCase())) return error(400, "invalid");
      const used = new Set(data.services.map((service) => service.virtual_ip));
      let hostNumber = 1;
      while (hostNumber < 255 && used.has(`10.66.67.${hostNumber}`)) hostNumber++;
      if (hostNumber === 255) return error(400, "invalid");
      const local = ["127.0.0.1", "localhost", "::1", "[::1]"].includes(host);
      const service = { ...clone(body), id: id("svc", ++sequence), name, virtual_ip: `10.66.67.${hostNumber}`,
        target_host: host, login_protect: null, http_compat: body.http_compat === true, strict_rate_limit_auto: true,
        strict_rate_limit: local && [22, 3389, 5900, 5985, 5986].includes(body.target_port) };
      delete service.device_ids;
      delete service.provider_device_id;
      data.services.push(service);
      for (const device_id of recipients) data.grants.push({ device_id, service_id: service.id });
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
      const filterable = pathname === "/api/audit/records" || pathname === "/api/audit/export";
      if (url.search && !(filterable && method === "GET")) return send(error(400, "bad_request"));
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
      if (method === "GET" && (pathname === "/api/warnings/events" || pathname === "/api/updates/sync/events")) {
        if (!authenticated || !/(?:^|;\s*)ui_fixture_session=preview(?:;|$)/.test(req.headers.cookie || "")) return send(error(401, "unauthenticated"));
        if (warningStreams.size >= 16) return send(error(503, "busy"));
        res.writeHead(200, { "Content-Type": "text/event-stream; charset=utf-8", "X-Accel-Buffering": "no" });
        warningStreams.add(res);
        res.on("close", () => warningStreams.delete(res));
        if (pathname === "/api/updates/sync/events") {
          if (sync.running) Object.assign(sync, {product:"windows-amd64",received:43,total:97});
          res.write(`event: sync\ndata: ${JSON.stringify(sync)}\n\n`);
        } else res.write(`event: warnings\ndata: ${JSON.stringify(data.rate_warnings)}\n\n`);
        return;
      }
      if (pathname.startsWith("/api/")) {
        const known = /^\/api\/(?:login|logout|session|status|tokens|folder-proposals|share-requests|devices(?:\/dev_[a-f0-9]{16}(?:\/(?:claims|revoke))?)?|services(?:\/svc_[a-f0-9]{16})?|claims(?:\/clm_[a-f0-9]{16}(?:\/deliver)?)?|grants(?:\/dev_[a-f0-9]{16}\/svc_[a-f0-9]{16})?|settings|audit\/(?:records|export))$/.test(pathname);
        if (!known && !layoutChecks.has(pathname) && pathname !== "/api/updates/sync" && !/^\/api\/updates(?:\/(?:windows-amd64|android-arm64)(?:\/(?:publish|stop))?)?$/.test(pathname)) return send(error(404, "not_found"));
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
  if (scenario === "apps") {
    // One read-only opening snapshot. Sharing changes use the normal HTTP
    // mutation and reload paths. This fixture never accepts client messages.
    server.on("upgrade", (req, socket) => {
      const host = "127.0.0.1:" + server.address().port;
      const key = req.headers["sec-websocket-key"];
      // After this fixture's idle timeout, the console resumes at our only published revision.
      if (!authenticated || req.method !== "GET" || !["/api/status/stream", "/api/status/stream?since=1"].includes(req.url) ||
          socket.remoteAddress !== "127.0.0.1" || req.headers.host !== host || req.headers.origin !== "http://" + host ||
          !/(?:^|;\s*)ui_fixture_session=preview(?:;|$)/.test(req.headers.cookie || "") ||
          req.headers.upgrade?.toLowerCase() !== "websocket" || !/^[A-Za-z0-9+/]{22}==$/.test(key)) return socket.destroy();
      socket.on("error", () => socket.destroy());
      socket.once("data", () => socket.destroy());
      socket.setTimeout(30000, () => socket.destroy());
      const accept = createHash("sha1").update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
      socket.write("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n");
      const snapshot = Buffer.from(JSON.stringify({ type: "sync", revision: 1, connect_path: data.settings.saved.connect_path }));
      socket.write(Buffer.concat([Buffer.from([0x81, snapshot.length]), snapshot]));
    });
  }
  server.requestTimeout = 15000; server.headersTimeout = 10000; server.keepAliveTimeout = 1000;
  return { server, listen: () => new Promise((resolve, reject) => { server.once("error", reject); server.listen(port, "127.0.0.1", () => resolve(server.address().port)); }) };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  if (process.argv.length > 3 || process.argv[2] && !/^\d{1,5}$/.test(process.argv[2])) throw new Error("usage: node console-ui-fixture.mjs [port]");
  const fixture = createFixtureServer({ port: process.argv[2] ? Number(process.argv[2]) : 17760 });
  const actualPort = await fixture.listen();
  process.stdout.write(`UI fixture only: http://127.0.0.1:${actualPort}\n`);
  for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => { fixture.server.closeAllConnections(); fixture.server.close(() => process.exit(0)); });
}
