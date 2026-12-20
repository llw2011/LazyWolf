// Live acceptance for the 0.1.18 build against an isolated data directory.
// Starts the real binary, sets a throwaway password, then exercises the D1
// filters/export and the D2 delete rule over the real API. Uses only
// 127.0.0.1 and a temp data dir; never touches a production instance.
//
//   node scripts/livecheck-0118.mjs <path-to-exe> <workdir>
import { spawn } from "node:child_process";
import https from "node:https";
import { mkdir, rm, writeFile, readFile } from "node:fs/promises";
import path from "node:path";

const exe = process.argv[2];
const work = path.resolve(process.argv[3] || ".gotmp/livecheck-0118");
if (!exe) throw new Error("usage: node scripts/livecheck-0118.mjs <exe> <workdir>");

const PORT = 17766;
const BASE = `https://127.0.0.1:${PORT}`;
// Isolated self-signed console certificate; this process never leaves loopback.
const TLS = { rejectUnauthorized: false };
const agent = new https.Agent({ rejectUnauthorized: false, keepAlive: false });
const PASSWORD = "verify-only-placeholder";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const results = [];
function check(name, ok, detail) {
  results.push({ name, ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail === undefined ? "" : "  " + JSON.stringify(detail)}`);
}

await rm(work, { recursive: true, force: true });
const data = path.join(work, "data");
await mkdir(data, { recursive: true });

// passwd reads the new password twice from stdin.
const pw = spawn(exe, ["passwd", "-data", data], { stdio: ["pipe", "pipe", "pipe"] });
pw.stdin.write(PASSWORD + "\n" + PASSWORD + "\n");
pw.stdin.end();
let pwErr = "";
pw.stderr.on("data", (c) => { pwErr += c.toString("utf8"); });
const pwCode = await new Promise((r) => pw.on("exit", r));
if (pwCode !== 0) throw new Error("passwd failed: " + pwErr);

const server = spawn(exe, [
  "run", "-data", data,
  "-console", `127.0.0.1:${PORT}`,
  "-allow-lan",
  "-wg-listen", "127.0.0.1",
], { stdio: ["ignore", "pipe", "pipe"] });
let serverLog = "";
server.stdout.on("data", (c) => { serverLog += c.toString("utf8"); });
server.stderr.on("data", (c) => { serverLog += c.toString("utf8"); });

let cookie = "";

// node:fetch ignores agent/TLS options for self-signed certs, so go through
// https.request with an explicit agent. Loopback only.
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
    const r = https.request({ host: "127.0.0.1", port: PORT, path: pathName, method, headers, agent, rejectUnauthorized: false }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const setCookie = res.headers["set-cookie"];
        if (setCookie && setCookie.length) cookie = setCookie[0].split(";")[0];
        const text = Buffer.concat(chunks).toString("utf8");
        let json;
        try { json = text ? JSON.parse(text) : null; } catch { json = null; }
        resolve({ status: res.statusCode, text, json });
      });
    });
    r.on("error", reject);
    if (payload) r.write(payload);
    r.end();
  });
}

function statusOf(pathName) {
  return new Promise((resolve, reject) => {
    const r = https.request({ host: "127.0.0.1", port: PORT, path: pathName, method: "GET", agent, rejectUnauthorized: false, headers: { "X-LazyWolf": "1" } }, (res) => {
      res.resume();
      res.on("end", () => resolve(res.statusCode));
    });
    r.on("error", reject);
    r.end();
  });
}

try {
  let ready = false;
  for (let i = 0; i < 80; i++) {
    try {
      const code = await statusOf("/api/session");
      if (code === 401) { ready = true; break; }
    } catch { /* not listening yet */ }
    await sleep(250);
  }
  if (!ready) throw new Error("server did not become ready:\n" + serverLog);

  const login = await request("POST", "/api/login", { password: PASSWORD });
  check("login 200", login.status === 200, login.status);

  const plain = await request("GET", "/api/audit/records");
  const pj = plain.json || {};
  check("no-filter keeps the old shape", plain.status === 200 && pj.filter === undefined && Array.isArray(pj.recent),
    { available: pj.available, operations: pj.operations, connections: pj.connections, recent: (pj.recent || []).length, total: pj.total });

  const dev = await request("POST", "/api/devices", { name: "live-phone" });
  check("create device 201", dev.status === 201, dev.status);
  const svc = await request("POST", "/api/services", {
    name: "live-app", virtual_ip: "10.66.67.2", port: 80, proto: "tcp",
    target_host: "127.0.0.1", target_port: 18080,
  });
  check("create service 201", svc.status === 201, svc.status);

  const byKind = await request("GET", "/api/audit/records?kind=connection");
  check("kind=connection filters and echoes", byKind.status === 200 && byKind.json?.filter?.kind === "connection",
    { total: byKind.json?.total, shown: byKind.json?.recent?.length, kinds: [...new Set((byKind.json?.recent || []).map((r) => r.kind))] });

  const byQuery = await request("GET", "/api/audit/records?q=" + encodeURIComponent("live-phone"));
  check("q matches the rendered device name", byQuery.status === 200 && (byQuery.json?.total || 0) > 0,
    { total: byQuery.json?.total, shown: byQuery.json?.recent?.length });

  const byId = await request("GET", "/api/audit/records?q=dev_");
  check("q never matches a raw device id", byId.status === 200 && (byId.json?.total || 0) === 0,
    { total: byId.json?.total });

  const today = new Date().toISOString().slice(0, 10);
  const byDate = await request("GET", `/api/audit/records?from=${today}&to=${today}`);
  check("from/to on the same day includes today", byDate.status === 200 && (byDate.json?.total || 0) > 0,
    { total: byDate.json?.total });

  const future = await request("GET", "/api/audit/records?to=2020-01-02");
  check("to before any record yields an empty filter result", future.status === 200 && (future.json?.total || 0) === 0 && future.json?.available === true,
    { total: future.json?.total, available: future.json?.available });

  for (const bad of ["kind=login", "from=yesterday", "to=2026-13-01", "limit=0", "limit=abc", `from=${today}&to=2020-01-01`]) {
    const r = await request("GET", "/api/audit/records?" + bad);
    check(`invalid "${bad}" -> 400`, r.status === 400, r.status);
  }

  const limited = await request("GET", "/api/audit/records?limit=2");
  check("limit=2 caps the page", limited.status === 200 && (limited.json?.recent || []).length <= 2,
    { shown: limited.json?.recent?.length, total: limited.json?.total });

  const csv = await request("GET", "/api/audit/export?kind=connection", undefined, { accept: "text/csv" });
  const csvLines = csv.text.split(/\r?\n/).filter((l) => l !== "");
  const hasBom = csv.text.charCodeAt(0) === 0xfeff;
  const rawIds = /dev_[0-9a-f]{16}|svc_[0-9a-f]{16}|clm_[0-9a-f]{16}/.test(csv.text);
  check("filtered export keeps BOM + Chinese header", csv.status === 200 && hasBom && csvLines[0].includes("时间"),
    { lines: csvLines.length, header: csvLines[0].replace(/^\uFEFF/, "") });
  check("filtered export leaks no raw ids", !rawIds);

  const devices = await request("GET", "/api/devices");
  const list = devices.json || [];
  const active = list.find((d) => d.status !== "revoked");
  const delActive = await request("DELETE", "/api/devices/" + active.id);
  check("delete an active device -> 409", delActive.status === 409 && delActive.json?.error === "not_revoked",
    { status: delActive.status, error: delActive.json?.error });

  const revoke = await request("POST", `/api/devices/${active.id}/revoke`);
  check("revoke 200", revoke.status === 200, revoke.status);
  const delRevoked = await request("DELETE", "/api/devices/" + active.id);
  check("delete a revoked device -> 204", delRevoked.status === 204, delRevoked.status);
  const after = await request("GET", "/api/devices");
  check("deleted device is gone from the list", !(after.json || []).some((d) => d.id === active.id));

  const savedCookie = cookie;
  cookie = "";
  const unauthedStatus = await statusOf("/api/audit/records?kind=connection");
  cookie = savedCookie;
  check("unauthenticated filtered read -> 401", unauthedStatus === 401, unauthedStatus);
} finally {
  server.kill();
  await sleep(300);
  await writeFile(path.join(work, "server.log"), serverLog);
  const failed = results.filter((r) => !r.ok);
  await writeFile(path.join(work, "report.json"), JSON.stringify({ total: results.length, failed: failed.length, results }, null, 2));
  console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
  if (failed.length) {
    console.log("server log tail:\n" + serverLog.split("\n").slice(-25).join("\n"));
    process.exitCode = 1;
  }
}
