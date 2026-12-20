// M2 form-A acceptance: embedded TLS relay + desktop client --path-force=relay-tls.
// Isolated data dir on loopback only. Never touches 188 or production.
//
//   node scripts/livecheck-m2-relay.mjs <path-to-exe> <workdir>
import { spawn } from "node:child_process";
import https from "node:https";
import { mkdir, rm, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { createServer } from "node:net";

const exe = process.argv[2];
const work = path.resolve(process.argv[3] || ".gotmp/m2-accept-run");
if (!exe) throw new Error("usage: node scripts/livecheck-m2-relay.mjs <exe> <workdir>");

const CONSOLE_PORT = 18766;
const RELAY_PORT = 19443;
const WG_PORT = 51888;
const BASE_HOST = "127.0.0.1";
const PASSWORD = "m2-accept-placeholder";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const results = [];
function check(name, ok, detail) {
  results.push({ name, ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail === undefined ? "" : "  " + JSON.stringify(detail)}`);
}

function freePort(port) {
  return new Promise((resolve) => {
    const s = createServer();
    s.once("error", () => resolve(false));
    s.listen(port, "127.0.0.1", () => s.close(() => resolve(true)));
  });
}

await rm(work, { recursive: true, force: true });
const data = path.join(work, "data");
const clientData = path.join(work, "client-data");
await mkdir(data, { recursive: true });
await mkdir(clientData, { recursive: true });

for (const [name, port] of [["console", CONSOLE_PORT], ["relay", RELAY_PORT], ["wg", WG_PORT]]) {
  if (!(await freePort(port))) throw new Error(`port ${port} (${name}) is not free on 127.0.0.1`);
}

const agent = new https.Agent({ rejectUnauthorized: false, keepAlive: false });
let cookie = "";
let serverLog = "";
let serverProc = null;
let clientLog = "";

function request(method, pathName, body, extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    const headers = { "X-LazyWolf": "1", ...extraHeaders };
    if (cookie) headers.cookie = cookie;
    let payload;
    if (body !== undefined) {
      payload = Buffer.from(JSON.stringify(body), "utf8");
      headers["content-type"] = "application/json";
      headers["content-length"] = String(payload.length);
    }
    const r = https.request({ host: BASE_HOST, port: CONSOLE_PORT, path: pathName, method, headers, agent, rejectUnauthorized: false }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const setCookie = res.headers["set-cookie"];
        if (setCookie && setCookie.length) cookie = setCookie[0].split(";")[0];
        const text = Buffer.concat(chunks).toString("utf8");
        let json;
        try { json = text ? JSON.parse(text) : null; } catch { json = null; }
        resolve({ status: res.statusCode, text, json, headers: res.headers });
      });
    });
    r.on("error", reject);
    if (payload) r.write(payload);
    r.end();
  });
}

function statusOf(pathName) {
  return new Promise((resolve, reject) => {
    const r = https.request({ host: BASE_HOST, port: CONSOLE_PORT, path: pathName, method: "GET", agent, rejectUnauthorized: false, headers: { "X-LazyWolf": "1" } }, (res) => {
      res.resume();
      res.on("end", () => resolve(res.statusCode));
    });
    r.on("error", reject);
    r.end();
  });
}

async function waitReady(label) {
  for (let i = 0; i < 80; i++) {
    try {
      const code = await statusOf("/api/session");
      if (code === 401 || code === 200) return;
    } catch { /* not up */ }
    await sleep(250);
  }
  throw new Error(label + " not ready:\n" + serverLog);
}

function startServer() {
  serverLog = "";
  cookie = "";
  serverProc = spawn(exe, [
    "run", "-data", data,
    "-console", `${BASE_HOST}:${CONSOLE_PORT}`,
    "-allow-lan",
    "-wg-listen", "127.0.0.1",
  ], { stdio: ["ignore", "pipe", "pipe"] });
  serverProc.stdout.on("data", (c) => { serverLog += c.toString("utf8"); });
  serverProc.stderr.on("data", (c) => { serverLog += c.toString("utf8"); });
  return serverProc;
}

async function stopServer() {
  if (!serverProc || serverProc.killed) return;
  const p = serverProc;
  serverProc = null;
  try { p.kill(); } catch {}
  await new Promise((r) => {
    const t = setTimeout(() => { try { p.kill(); } catch {} r(); }, 8000);
    p.on("exit", () => { clearTimeout(t); r(); });
  });
  await sleep(800);
}

function runCapture(args, opts = {}) {
  return new Promise((resolve) => {
    const child = spawn(exe, args, { stdio: ["pipe", "pipe", "pipe"] });
    let out = "", err = "";
    child.stdout.on("data", (c) => { out += c.toString("utf8"); });
    child.stderr.on("data", (c) => { err += c.toString("utf8"); });
    if (opts.stdinText) {
      child.stdin.write(opts.stdinText);
      child.stdin.end();
    } else {
      child.stdin.end();
    }
    const timer = setTimeout(() => { try { child.kill(); } catch {} }, opts.timeoutMs || 60000);
    child.on("exit", (code) => { clearTimeout(timer); resolve({ code, out, err }); });
  });
}

try {
  const pw = await runCapture(["passwd", "-data", data], { stdinText: PASSWORD + "\n" + PASSWORD + "\n" });
  if (pw.code !== 0) throw new Error("passwd failed: " + pw.err);
  check("passwd", true);

  startServer();
  await waitReady("first start");
  let login = await request("POST", "/api/login", { password: PASSWORD });
  check("login first", login.status === 200, login.status);

  const settings0 = await request("GET", "/api/settings");
  const saved = { ...(settings0.json?.saved || {}) };
  saved.endpoint = `${BASE_HOST}:${WG_PORT}`;
  saved.listen_port = WG_PORT;
  saved.relay_mode = "embedded";
  saved.relay_listen = `${BASE_HOST}:${RELAY_PORT}`;
  // Ensure CIDRs stay strings if JSON already expanded them oddly
  if (saved.device_cidr && typeof saved.device_cidr === "object") saved.device_cidr = String(saved.device_cidr);
  if (saved.service_cidr && typeof saved.service_cidr === "object") saved.service_cidr = String(saved.service_cidr);

  const put = await request("PUT", "/api/settings", saved);
  check("put relay settings", put.status === 200, { status: put.status, pending: put.json?.pending_restart, err: put.json });
  if (put.status !== 200) throw new Error("put settings failed: " + put.text);

  await stopServer();
  startServer();
  await waitReady("restart with relay");

  let relayUp = false;
  for (let i = 0; i < 40; i++) {
    if (/relay: embedded TLS on/.test(serverLog)) { relayUp = true; break; }
    await sleep(250);
  }
  check("embedded relay started", relayUp, (serverLog.match(/relay:.*$/gm) || []).slice(-5));
  if (!relayUp) throw new Error("relay did not start:\n" + serverLog);

  login = await request("POST", "/api/login", { password: PASSWORD });
  check("login after restart", login.status === 200, login.status);

  const settings1 = await request("GET", "/api/settings");
  check("running relay_mode embedded", settings1.json?.running?.relay_mode === "embedded" || settings1.json?.saved?.relay_mode === "embedded", settings1.json?.running);
  check("no pending restart", !settings1.json?.pending_restart?.length, settings1.json?.pending_restart);

  const pinProc = await runCapture(["tls", "pin", "-q", "-data", data]);
  const consolePin = (pinProc.out || "").trim().split(/\s+/)[0];
  check("console pin", /^[0-9a-f]{64}$/.test(consolePin), consolePin);
  if (!/^[0-9a-f]{64}$/.test(consolePin)) throw new Error("bad console pin: " + pinProc.out + pinProc.err);

  const device = await request("POST", "/api/devices", { name: "m2-desktop" });
  check("create device", device.status === 201, { status: device.status, body: device.json });
  const deviceId = device.json?.id;
  if (!deviceId) throw new Error("no device id: " + device.text);

  const claim = await request("POST", `/api/devices/${deviceId}/claims`, { kind: "link" });
  check("create claim", claim.status === 201, { status: claim.status, keys: claim.json && Object.keys(claim.json), note: claim.json?.note });
  if (claim.status !== 201) throw new Error("claim failed: " + claim.text);

  let claimLink = null;
  if (Array.isArray(claim.json?.qrs) && claim.json.qrs.length) {
    claimLink = claim.json.qrs[0].uri || claim.json.qrs[0].URI;
  }
  if (!claimLink && Array.isArray(claim.json?.urls) && claim.json.urls.length) {
    claimLink = claim.json.urls[0];
  }
  if (!claimLink && claim.json?.path) {
    claimLink = `https://${BASE_HOST}:${CONSOLE_PORT}${claim.json.path}`;
  }
  check("claim link present", !!claimLink, claimLink);
  if (!claimLink) throw new Error("no claim link: " + claim.text);

  // Prefer lazywolf:// URI if we have console pin separately for https link
  const claimArgs = ["client", "claim", claimLink, "-name", "m2", "-data", clientData];
  if (!claimLink.startsWith("lazywolf://")) {
    claimArgs.push("-tls-spki-sha256", consolePin);
  }
  const claimClient = await runCapture(claimArgs, { timeoutMs: 30000 });
  check("client claim", claimClient.code === 0, { code: claimClient.code, out: claimClient.out.slice(0, 600), err: claimClient.err.slice(0, 600) });
  if (claimClient.code !== 0) throw new Error("client claim failed");

  const profilePath = path.join(clientData, "client", "m2", "profile.json");
  const profile = JSON.parse(await readFile(profilePath, "utf8"));
  check("profile relay_url", profile.relay_url === `${BASE_HOST}:${RELAY_PORT}`, profile.relay_url);
  check("profile relay pin", typeof profile.relay_spki_sha256 === "string" && /^[0-9a-f]{64}$/.test(profile.relay_spki_sha256), profile.relay_spki_sha256);
  let hasDpapi = false;
  try { await readFile(path.join(clientData, "client", "m2", "relay.dpapi")); hasDpapi = true; } catch {}
  check("relay.dpapi exists", hasDpapi);
  if (!hasDpapi) throw new Error("relay.dpapi missing — claim did not save relay secret");

  const clientProc = spawn(exe, [
    "client", "run",
    "-name", "m2",
    "-data", clientData,
    "-path-force=relay-tls",
    "-verbose",
  ], { stdio: ["ignore", "pipe", "pipe"] });
  clientProc.stdout.on("data", (c) => { clientLog += c.toString("utf8"); });
  clientProc.stderr.on("data", (c) => { clientLog += c.toString("utf8"); });

  let handshake = false;
  let lastPeer = null;
  let statusSnap = null;
  for (let i = 0; i < 60; i++) {
    await sleep(500);
    if (clientProc.exitCode !== null) break;
    const st = await request("GET", "/api/status");
    statusSnap = st.json;
    const peers = st.json?.peer_list || st.json?.peers || [];
    const list = Array.isArray(peers) ? peers : [];
    lastPeer = list[0] || null;
    if (list.some((p) => p.last_handshake)) { handshake = true; break; }
    if ((st.json?.peers_handshaked || 0) > 0) { handshake = true; break; }
  }
  check("WireGuard handshake via relay-tls", handshake, {
    peer: lastPeer,
    peers_handshaked: statusSnap?.peers_handshaked,
    clientTail: clientLog.slice(-1000),
    serverRelay: (serverLog.match(/relay:.*$/gm) || []).slice(-8),
  });

  try { clientProc.kill(); } catch {}
  await new Promise((r) => {
    const t = setTimeout(() => { try { clientProc.kill(); } catch {} r(); }, 4000);
    clientProc.on("exit", () => { clearTimeout(t); r(); });
  });

  const failed = results.filter((r) => !r.ok);
  console.log(`\nSUMMARY  ${results.length - failed.length}/${results.length} passed`);
  await writeFile(path.join(work, "results.json"), JSON.stringify({ results, handshake, serverLogTail: serverLog.slice(-3000), clientLogTail: clientLog.slice(-3000), statusSnap }, null, 2));
  if (failed.length) process.exitCode = 1;
} catch (e) {
  console.error("FATAL", e);
  await writeFile(path.join(work, "fatal.txt"), String(e) + "\n\nSERVER\n" + serverLog + "\n\nCLIENT\n" + clientLog).catch(() => {});
  process.exitCode = 1;
} finally {
  await stopServer();
}
