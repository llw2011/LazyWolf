// Exercises the actual service form logic against an isolated fixture only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";
import { createFixtureServer } from "./console-ui-fixture.mjs";

const source = readFileSync(new URL("../internal/console/static/app.js", import.meta.url), "utf8");
const helperStart = source.indexOf("function isBrowserWindow(");
const helperEnd = source.indexOf("function browserSiteTarget(", helperStart);
assert.ok(helperStart >= 0 && helperEnd > helperStart);
const helpers = source.slice(helperStart, helperEnd);
const start = source.indexOf("function openService(id)");
const end = source.indexOf("function clearServiceCreate()", start);
assert.ok(start >= 0 && end > start);
const elements = Object.fromEntries(["serviceName", "serviceAddress", "serviceHttp", "serviceProtection", "serviceProtectionStatus", "serviceError", "serviceDialog"].map((id) => [id, { value: "", textContent: "", checked: false, showModal() {} }]));
const ctx = vm.createContext({ document: { getElementById: (id) => elements[id] }, data: null, busy: false,
  serviceTarget: null, showDialog: (id) => elements[id].showModal() });
vm.runInContext(`const $ = (id) => document.getElementById(id); const formError = () => {};\n${helpers}\n${source.slice(start, end)}`, ctx);
function open(service) {
  ctx.data = { services: [service] };
  ctx.id = service.id;
  vm.runInContext("openService(id)", ctx);
  return elements.serviceProtection.value;
}
function payload(service, mode, http) {
  ctx.service = service; ctx.mode = mode; ctx.http = http;
  return JSON.parse(JSON.stringify(vm.runInContext("serviceSettingsPayload(service, mode, http)", ctx)));
}

test("form opens and round-trips auto/on/off without changing other fields", () => {
  for (const [value, mode] of [[null, "auto"], [true, "on"], [false, "off"]]) {
    const service = { id: "svc_0000000000000001", name: "远程桌面", virtual_ip: "10.66.67.2", port: 3389, proto: "tcp", target_host: "192.0.2.30", target_port: 3389, http_compat: false, login_protect: value, strict_rate_limit: value === true, strict_rate_limit_auto: value === null };
    assert.equal(open(service), mode);
    const next = payload(service, elements.serviceProtection.value, elements.serviceHttp.checked);
    assert.equal(next.login_protect, value);
    for (const field of ["name", "virtual_ip", "port", "proto", "target_host", "target_port", "http_compat"]) assert.equal(next[field], service[field]);
    if (value === null) assert.match(elements.serviceProtectionStatus.textContent, /未开启.*仅本机.*建议开启/);
  }
  assert.throws(() => payload({}, "invalid", false), /invalid protection mode/);
});

test("isolated service updates preserve three states and failures do not mutate", async () => {
  const fixture = createFixtureServer({ port: 0 });
  const port = await fixture.listen();
  const url = `http://127.0.0.1:${port}`;
  const jsonHeaders = { "X-LazyWolf": "1", "Content-Type": "application/json" };
  try {
    const login = await fetch(url + "/api/login", { method: "POST", headers: jsonHeaders, body: JSON.stringify({ password: "ui-preview-only" }) });
    const headers = { ...jsonHeaders, Cookie: login.headers.get("set-cookie").split(";")[0] };
    const created = await fetch(url + "/api/services", { method: "POST", headers, body: JSON.stringify({ name: "远程测试", target_host: "192.0.2.99", target_port: 3389, port: 3389, proto: "tcp" }) });
    assert.equal(created.status, 201);
    let service = await created.json();
    const path = "/api/services/" + service.id;
    assert.equal(service.login_protect, null);
    assert.equal(service.strict_rate_limit, false);
    for (const [mode, expected] of [["auto", null], ["on", true], ["off", false], ["auto", null]]) {
      assert.equal(open(service), service.login_protect === null ? "auto" : service.login_protect ? "on" : "off");
      const response = await fetch(url + path, { method: "PUT", headers, body: JSON.stringify(payload(service, mode, service.http_compat)) });
      assert.equal(response.status, 200);
      const saved = await response.json();
      assert.equal(saved.login_protect, expected);
      assert.equal(saved.strict_rate_limit, expected === true);
      assert.equal(saved.strict_rate_limit_auto, expected === null);
      for (const field of ["name", "virtual_ip", "port", "proto", "target_host", "target_port", "http_compat"]) assert.equal(saved[field], service[field]);
      service = saved;
    }
    // HTTP-only change keeps the explicit false policy, and protection-only
    // change keeps the HTTP choice.
    let response = await fetch(url + path, { method: "PUT", headers, body: JSON.stringify(payload(service, "off", true)) });
    service = await response.json();
    assert.equal(service.login_protect, false); assert.equal(service.http_compat, true);
    response = await fetch(url + path, { method: "PUT", headers, body: JSON.stringify(payload(service, "on", true)) });
    service = await response.json();
    assert.equal(service.login_protect, true); assert.equal(service.http_compat, true);
    await fetch(url + "/__test/control", { method: "POST", headers: jsonHeaders, body: JSON.stringify({ next: { method: "PUT", path, status: 503, error: "internal" } }) });
    response = await fetch(url + path, { method: "PUT", headers, body: JSON.stringify(payload(service, "off", false)) });
    assert.equal(response.status, 503);
    const list = await (await fetch(url + "/api/services", { headers })).json();
    const unchanged = list.find((item) => item.id === service.id);
    assert.equal(unchanged.login_protect, true); assert.equal(unchanged.http_compat, true);
  } finally {
    fixture.server.closeAllConnections();
    await new Promise((resolve, reject) => fixture.server.close((error) => error ? reject(error) : resolve()));
  }
});
