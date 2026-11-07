// Exercise the real UI handlers without accessing a server or opening a client.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const source = readFileSync(new URL("../internal/console/static/app.js", import.meta.url), "utf8");
const html = readFileSync(new URL("../internal/console/static/index.html", import.meta.url), "utf8");
const service = (changes = {}) => ({ id: "service-test", name: "Test service", proto: "tcp",
  virtual_ip: "10.66.67.2", port: 13389, target_host: "192.0.2.30", target_port: 3389,
  http_compat: false, ...changes });

function fixture(services = [service()], clipboard = async () => {}) {
  const nodes = new Map(), documentEvents = new Map(), timers = new Map();
  const copied = [], downloads = [], revoked = [], requests = [];
  let timerId = 0;
  function makeNode(tagName = "div", id = "") {
    const listeners = new Map();
    return {
      tagName, id, textContent: "", value: "", children: [], dataset: {}, hidden: false,
      open: false, disabled: false, classList: { toggle() {} },
      addEventListener(type, fn) { if (!listeners.has(type)) listeners.set(type, []); listeners.get(type).push(fn); },
      async dispatch(type, event = { preventDefault() { this.prevented = true; } }) {
        for (const fn of listeners.get(type) || []) await fn(event);
        return event;
      },
      append(...children) { this.children.push(...children); },
      replaceChildren(...children) { this.children = children; if (this.id === "serviceConnectMethod") this.value = children[0]?.value || ""; },
      removeAttribute(key) { delete this[key]; }, remove() { this.removed = true; },
      showModal() { this.open = true; }, close() { this.open = false; this.dispatch("close"); },
      querySelector() { return { insertAdjacentElement() {} }; },
      focus() { this.focused = true; }, select() { this.selected = true; }, reset() {},
      click() { if (this.tagName === "a") downloads.push({ href: this.href, download: this.download }); else return this.dispatch("click"); }
    };
  }
  const node = (id) => { if (!nodes.has(id)) nodes.set(id, makeNode("div", id)); return nodes.get(id); };
  const dialogIds = [...html.matchAll(/<dialog id="([^"]+)"/g)].map((match) => match[1]);
  const document = {
    getElementById: node, createElement: makeNode, body: makeNode("body"), hidden: false,
    addEventListener(type, fn) { documentEvents.set(type, fn); },
    querySelector(selector) { return selector === ".brand" ? node("brand") : dialogIds.map(node).find((item) => item.open) || null; },
    querySelectorAll(selector) { return selector === "dialog" ? dialogIds.map(node) : selector === "dialog[open]" ? dialogIds.map(node).filter((item) => item.open) : []; }
  };
  const blobs = new Map();
  const context = vm.createContext({ document, window: { addEventListener() {} }, Blob,
    navigator: { clipboard: { async writeText(text) { copied.push(text); return clipboard(text); } } },
    URL: { createObjectURL(blob) { const url = "blob:fixture/" + blobs.size; blobs.set(url, blob); return url; }, revokeObjectURL(url) { revoked.push(url); } },
    setTimeout(fn) { const id = ++timerId; timers.set(id, fn); return id; }, clearTimeout(id) { timers.delete(id); },
    fetch: async (...args) => { requests.push(args); throw new Error("Unexpected network request"); }, console
  });
  vm.runInContext(source, context);
  context.fixtureServices = services;
  vm.runInContext("authenticated = true; data = { services: fixtureServices, devices: [], grants: [], status: {} }; load = async () => true;", context);
  documentEvents.get("DOMContentLoaded")();
  const run = (code) => vm.runInContext(code, context);
  return { node, run, context, copied, downloads, blobs, revoked, requests,
    open() { run('openServiceConnection("service-test")'); },
    async mode(value) { node("serviceConnectMethod").value = value; await node("serviceConnectMethod").dispatch("change"); },
    async username(value) { node("serviceConnectUser").value = value; await node("serviceConnectUser").dispatch("input"); },
    async action() { await node("serviceConnectAction").dispatch("click"); },
    flushTimers() { for (const fn of timers.values()) fn(); timers.clear(); }
  };
}

test("service card opens a non-mutating connection dialog and exports only the VIP target", async () => {
  const f = fixture();
  f.run("renderServices()");
  const action = f.node("services").children[0].children[1].children[0];
  assert.equal(action.textContent, "连接");
  assert.equal(action.dataset.mutation, undefined);
  await action.click();
  assert.equal(f.node("serviceConnectDialog").open, true);
  assert.equal(f.node("serviceConnectMethod").value, "rdp");
  assert.equal(f.node("serviceConnectOutput").value, "10.66.67.2:13389");
  await f.action();
  assert.equal(f.downloads.length, 1);
  const file = f.downloads[0];
  assert.equal(file.download, "lazywolf-10.66.67.2-13389.rdp");
  assert.equal(await f.blobs.get(file.href).text(), "full address:s:10.66.67.2:13389\r\n");
  f.flushTimers();
  assert.deepEqual(f.revoked, [file.href]);
  assert.deepEqual(f.requests, []);
});

test("SSH requires a user-supplied login and custom ports remain usable", async () => {
  const f = fixture([service({ port: 2222, target_port: 22 })]);
  f.open();
  assert.equal(f.node("serviceConnectMethod").value, "ssh");
  assert.equal(f.node("serviceConnectAction").disabled, true);
  assert.equal(f.node("serviceConnectUser").value, "");
  await f.action();
  assert.deepEqual(f.copied, []);
  for (const username of ["test-user", "DOMAIN\\operator", "operator@example.test"]) {
    await f.username(username);
    await f.action();
    assert.equal(f.copied.at(-1), `ssh -l "${username}" -p 2222 10.66.67.2`);
  }
  assert.deepEqual(f.requests, []);
  const custom = fixture([service({ target_port: 5022 })]);
  custom.open();
  assert.equal(custom.node("serviceConnectMethod").value, "address");
  await custom.mode("ssh"); await custom.username("operator"); await custom.action();
  assert.equal(custom.copied[0], 'ssh -l "operator" -p 13389 10.66.67.2');
});

test("web links require explicit HTTP compatibility and UDP only offers an address", async () => {
  const web = fixture([service({ port: 8080, target_port: 7861, http_compat: true })]);
  web.open();
  assert.equal(web.node("serviceConnectMethod").value, "web");
  assert.equal(web.node("serviceOpenWeb").href, "http://10.66.67.2:8080/");
  assert.equal((await web.node("serviceOpenWeb").dispatch("click")).prevented, undefined);
  assert.match(html, /id="serviceOpenWeb"[^>]*target="_blank"[^>]*rel="noopener noreferrer"/);
  assert.match(html, /id="serviceConnectHelp"[^>]*>[^<]*已授权[^<]*VPN[^<]*Windows 桌面版/);
  for (const candidate of [service({ port: 443, target_port: 443 }), service({ proto: "udp", http_compat: true })]) {
    const f = fixture([candidate]); f.open();
    assert.equal(f.node("serviceConnectMethod").children.some((option) => option.value === "web"), false);
    await f.mode("web");
    assert.equal((await f.node("serviceOpenWeb").dispatch("click")).prevented, true);
    assert.equal(f.node("serviceOpenWeb").href, undefined);
    if (candidate.proto === "udp") {
      await f.mode("rdp"); await f.action(); assert.equal(f.downloads.length, 0);
      await f.mode("address"); await f.action(); assert.equal(f.copied[0], "10.66.67.2:13389");
    }
  }
});

test("malformed addresses and login names cannot inject commands or RDP properties", async () => {
  for (const changes of [
    { virtual_ip: "10.66.67.2\r\nalternate shell:s:calc" }, { virtual_ip: "example.test" },
    { virtual_ip: "10.66.67.999" }, { virtual_ip: "010.66.67.2" }, { virtual_ip: "10.66.67.2;calc" },
    { port: "3389\r\nusername:s:someone" }, { port: 0 }, { port: 65536 }, { port: 22.5 }
  ]) {
    const f = fixture([service(changes)]); f.open(); await f.action();
    assert.equal(f.downloads.length, 0); assert.equal(f.copied.length, 0);
    assert.equal(f.node("serviceConnectOutput").value, "");
    assert.match(f.node("serviceConnectError").textContent, /地址无效/);
  }
  const f = fixture([service({ target_port: 22 })]); f.open();
  for (const username of ["-oProxyCommand=calc", "x\"; calc", "$(calc)", "`calc`", "%PATH%", "x\r\ny", "x y", "domain\\\\user", "user\\", "user&calc", "x".repeat(65)]) {
    await f.username(username); await f.action();
    assert.equal(f.copied.length, 0); assert.equal(f.node("serviceConnectOutput").value, "");
    assert.match(f.node("serviceConnectError").textContent, /用户名/);
  }
});

test("failed clipboard access selects the displayed text for manual copying", async () => {
  const f = fixture([service()], async () => { throw new Error("clipboard unavailable"); });
  f.open(); await f.mode("address"); await f.action();
  assert.equal(f.node("serviceConnectOutput").selected, true);
  assert.equal(f.node("serviceConnectOutput").value, "10.66.67.2:13389");
  assert.match(f.node("serviceConnectError").textContent, /手动复制/);
});

test("closing, deletion and session expiry clear transient values and disable stale actions", async () => {
  for (const end of ["close", "delete", "expire"]) {
    let finish;
    const f = fixture([service({ target_port: 22 })], () => new Promise((resolve) => { finish = resolve; }));
    f.open(); await f.username("operator");
    const pending = f.action();
    if (end === "close") f.node("serviceConnectDialog").close();
    if (end === "delete") f.run("data.services = []; refreshServiceConnection()");
    if (end === "expire") f.run("invalidateSession()");
    finish(); await pending;
    assert.equal(f.node("serviceConnectDialog").open, false);
    assert.equal(f.node("serviceConnectUser").value, "");
    assert.equal(f.node("serviceConnectOutput").value, "");
    assert.equal(f.node("serviceOpenWeb").href, undefined);
    assert.equal(f.node("msg").textContent, "");
    await f.action(); assert.equal(f.copied.length, 1);
  }
});

test("an open dialog follows refreshed service addresses and removed web support", async () => {
  const f = fixture([service({ http_compat: true })]); f.open();
  f.run('data.services[0] = { ...data.services[0], virtual_ip: "10.66.67.3", port: 3390, http_compat: false }; refreshServiceConnection()');
  assert.equal(f.node("serviceOpenWeb").href, undefined);
  assert.equal(f.node("serviceConnectMethod").value, "rdp");
  assert.equal(f.node("serviceConnectOutput").value, "10.66.67.3:3390");
  await f.action();
  assert.equal(await f.blobs.get(f.downloads[0].href).text(), "full address:s:10.66.67.3:3390\r\n");
  const original = service({ name: "<img src=x onerror=alert(1)>" });
  const untrustedName = fixture([original]); untrustedName.open();
  assert.equal(untrustedName.node("serviceConnectName").textContent, original.name);
  await untrustedName.action();
  assert.equal(untrustedName.downloads[0].download, "lazywolf-10.66.67.2-13389.rdp");
});
