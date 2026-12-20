// Isolated DOM-level checks for the actual warning renderer; no server or VPN.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";
import { createFixtureServer } from "./console-ui-fixture.mjs";

const source = readFileSync(new URL("../internal/console/static/app.js", import.meta.url), "utf8");
const between = (start, end) => {
  const first = source.indexOf(start);
  const last = source.indexOf(end, first);
  assert.ok(first >= 0 && last > first);
  return source.slice(first, last);
};
function node() {
  return {
    hidden: false, open: false, textContent: "", className: "", children: [],
    set innerHTML(_) { throw new Error("HTML insertion is forbidden"); },
    append(child) { this.children.push(child); },
    replaceChildren() { this.children = []; },
  };
}
const nodes = Object.fromEntries(["rateWarnings", "rateWarningLatest", "rateWarningList", "rateWarningHistory"].map((id) => [id, node()]));
const ctx = vm.createContext({ document: { getElementById: (id) => nodes[id], createElement: () => node() } });
vm.runInContext(`const $ = (id) => document.getElementById(id);\n${between("function el(", "function button(")}\n${between("function dateText(", "function deviceState(")}`, ctx);
const render = (status) => { ctx.status = status; vm.runInContext("renderRateWarnings(status)", ctx); };

test("empty and older status hide the panel and clear text", () => {
  render({ rate_warnings: [{ at: "2026-10-26T12:00:00Z", device_name: "设备", service_name: "服务", cooldown_seconds: 300 }] });
  render({});
  assert.equal(nodes.rateWarnings.hidden, true);
  assert.equal(nodes.rateWarningLatest.textContent, "");
  assert.equal(nodes.rateWarningList.children.length, 0);
});

test("events use safe text, show device, service and past cooldown", () => {
  render({ rate_warnings: [
    { at: "2026-10-26T12:00:00Z", device_name: '<img src=x onerror=alert(1)>', service_name: "桌面", cooldown_seconds: 300 },
    { at: "2026-10-26T11:00:00Z", device_name: "手机", service_name: "SSH", cooldown_seconds: 30 },
  ] });
  assert.equal(nodes.rateWarnings.hidden, false);
  assert.equal(nodes.rateWarningHistory.hidden, false);
  assert.match(nodes.rateWarningLatest.textContent, /<img src=x onerror=alert\(1\)> · 桌面：连接频繁，当时限制新连接 5 分钟/);
  assert.match(nodes.rateWarningList.children[0].textContent, /手机 · SSH：连接频繁，当时限制新连接 30 秒/);
  render({ rate_warnings: [{ at: "bad", device_name: "设备", service_name: "服务", cooldown_seconds: 0 }] });
  assert.equal(nodes.rateWarningHistory.hidden, true);
  assert.match(nodes.rateWarningLatest.textContent, /^— · 设备 · 服务：连接频繁，当时限制新连接 一段时间$/);
  assert.equal(nodes.rateWarningList.children.length, 0);
});

test("isolated fixture returns warning scenario only to its authenticated session", async () => {
  const fixture = createFixtureServer({ port: 0 });
  const port = await fixture.listen();
  const url = `http://127.0.0.1:${port}`;
  try {
    const control = await fetch(url + "/__test/control", { method: "POST", headers: { "X-LazyWolf": "1", "Content-Type": "application/json" }, body: JSON.stringify({ reset: true, scenario: "warning" }) });
    assert.equal(control.status, 200);
    assert.equal((await fetch(url + "/api/status")).status, 401);
    const login = await fetch(url + "/api/login", { method: "POST", headers: { "X-LazyWolf": "1", "Content-Type": "application/json" }, body: JSON.stringify({ password: "ui-preview-only" }) });
    assert.equal(login.status, 200);
    const status = await fetch(url + "/api/status", { headers: { Cookie: login.headers.get("set-cookie").split(";")[0] } });
    const payload = await status.json();
    assert.equal(payload.rate_warnings.length, 2);
    assert.equal(payload.rate_warnings[0].device_name, "我的手机");
    assert.equal(payload.rate_warnings[0].cooldown_seconds, 300);
  } finally {
    fixture.server.closeAllConnections();
    await new Promise((resolve, reject) => fixture.server.close((error) => error ? reject(error) : resolve()));
  }
});

test("stream updates only the current session and fails back after reconnect errors", () => {
  const state = node();
  const streams = [];
  class Source {
    static CLOSED = 2;
    constructor(url) { this.url = url; this.listeners = {}; this.closed = false; this.readyState = 1; streams.push(this); }
    addEventListener(name, handler) { this.listeners[name] = handler; }
    close() { this.closed = true; }
  }
  const listeners = {};
  const sandbox = vm.createContext({
    window: { EventSource: Source, addEventListener(name, handler) { listeners[name] = handler; } }, EventSource: Source, $: () => state,
    document: { hidden: false, addEventListener(name, handler) { listeners[name] = handler; } },
    authenticated: true, sessionEpoch: 1, warningStream: null,
    warningRevision: 0, latestWarnings: null, data: { status: {} },
    renderRateWarnings(status) { sandbox.rendered = status.rate_warnings; },
    invalidateSession() { sandbox.invalidated = true; },
  });
  vm.runInContext(between("function stopWarningStream(", "function deviceState("), sandbox);
  vm.runInContext("startWarningStream()", sandbox);
  const first = streams[0];
  first.onopen();
  first.listeners.warnings({ data: JSON.stringify([{ device_name: "test" }]) });
  assert.equal(sandbox.rendered[0].device_name, "test");
  vm.runInContext("sessionEpoch++", sandbox);
  first.listeners.warnings({ data: JSON.stringify([{ device_name: "stale" }]) });
  first.listeners.session({ data: "expired" });
  assert.equal(sandbox.rendered[0].device_name, "test");
  assert.equal(sandbox.invalidated, undefined);
  vm.runInContext("stopWarningStream(); startWarningStream()", sandbox);
  assert.equal(first.closed, true);
  const second = streams[1];
  second.onerror(); second.onerror(); second.onerror();
  assert.equal(second.closed, true);
  assert.match(state.textContent, /自动重连/);
  assert.equal(state.hidden, false);
  listeners.online(); // A real browser event reconnects without a timer.
  assert.equal(streams.length, 3);
  assert.equal(streams[2].closed, false);
  const third = streams[2];
  third.readyState = Source.CLOSED; // e.g. 401 or capacity 503: no native retry
  third.onerror();
  assert.equal(third.closed, true);
  assert.equal(sandbox.invalidated, undefined);
  vm.runInContext("startWarningStream()", sandbox); // user refresh
  assert.equal(streams.length, 4);
  assert.equal(streams[3].closed, false);
  streams[3].listeners.session({ data: "" });
  assert.equal(sandbox.invalidated, undefined);
  streams[3].listeners.session({ data: "expired" });
  assert.equal(sandbox.invalidated, true);
});
