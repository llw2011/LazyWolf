// Exercise the actual settings handlers and async feedback without any server.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const source = readFileSync(new URL("../internal/console/static/app.js", import.meta.url), "utf8");
const html = readFileSync(new URL("../internal/console/static/index.html", import.meta.url), "utf8");
const saved = () => ({ endpoint: "vpn.example.com:51820", claim_ttl_minutes: 15, mtu: 1412 });
const view = (value) => ({ saved: value, running: value, pending_restart: [] });

function fixture() {
  const nodes = new Map(), documentEvents = new Map();
  const mutations = ["endpoint", "claimTTL", "settingsSave"];
  const node = (id) => {
    if (!nodes.has(id)) {
      const listeners = new Map();
      nodes.set(id, {
        id, value: "", textContent: "", hidden: false, open: false, disabled: false, children: [],
        classList: { toggle() {} },
        addEventListener(event, fn) { listeners.set(event, fn); },
        async dispatch(event) { return listeners.get(event)?.({ preventDefault() {} }); },
        replaceChildren(...children) { this.children = children; }, append(child) { this.children.push(child); },
        removeAttribute() {}, close() { this.open = false; }, reset() {},
        querySelector() { return { insertAdjacentElement() {} }; }, closest() { return null; }
      });
    }
    return nodes.get(id);
  };
  const document = {
    hidden: false, getElementById: node, createElement: () => node("generated-" + nodes.size),
    addEventListener(event, fn) { documentEvents.set(event, fn); },
    querySelector(selector) { return selector === ".brand" ? node("brand") : null; },
    querySelectorAll(selector) { return selector === "[data-mutation]" ? mutations.map(node) : []; },
    body: { append() {} }
  };
  const requests = [];
  let finish;
  const context = vm.createContext({ document, AbortController, console,
    window: { addEventListener() {} }, setTimeout: () => 1, clearTimeout() {},
    fetch: async (path, options) => {
      assert.equal(path, "/api/settings"); assert.equal(options.method, "PUT");
      requests.push(JSON.parse(options.body));
      return new Promise((resolve) => { finish = resolve; });
    }
  });
  vm.runInContext(source, context);
  context.initial = view(saved());
  vm.runInContext("authenticated = true; data = { status: {}, settings: initial }; load = async () => { renderSettings(); return true; };", context);
  documentEvents.get("DOMContentLoaded")();
  return {
    node, requests, run: (code) => vm.runInContext(code, context),
    async edit(id, value) { node(id).value = value; await node(id).dispatch("input"); },
    submit() { return node("claimSettings").dispatch("submit"); },
    finish(status = 200, body = view(requests.at(-1))) {
      finish({ status, ok: status >= 200 && status < 300, json: async () => body });
    }
  };
}

test("unchanged settings cannot be submitted and editing then reverting needs no save", async () => {
  const f = fixture();
  assert.equal(f.node("settingsSave").disabled, true);
  await f.submit(); assert.equal(f.requests.length, 0);
  await f.edit("claimTTL", "30");
  assert.equal(f.node("settingsSave").disabled, false);
  assert.match(f.node("settingsState").textContent, /尚未保存/);
  await f.edit("claimTTL", "15");
  assert.equal(f.node("settingsSave").disabled, true);
  await f.submit(); assert.equal(f.requests.length, 0);
});

test("saving locks existing inputs, shows progress and ignores duplicate submission", async () => {
  const f = fixture(); await f.edit("claimTTL", "30");
  const pending = f.submit();
  assert.equal(f.node("endpoint").disabled, true);
  assert.equal(f.node("claimTTL").disabled, true);
  assert.equal(f.node("settingsSave").disabled, true);
  assert.equal(f.node("settingsSave").textContent, "正在保存…");
  await f.submit(); assert.equal(f.requests.length, 1);
  f.finish(); await pending;
  assert.equal(f.node("claimTTL").disabled, false);
  assert.equal(f.node("claimTTL").value, 30);
  assert.equal(f.node("settingsSave").disabled, true);
  assert.equal(f.node("settingsSave").textContent, "保存设置");
  assert.equal(f.node("msg").textContent, "连接设置已保存。");
  assert.match(html, /id="endpoint"[^>]*data-mutation/);
  assert.match(html, /id="claimTTL"[^>]*data-mutation/);
});

test("a queued edit cannot be overwritten or announced as already saved", async () => {
  const f = fixture(); await f.edit("claimTTL", "30");
  const pending = f.submit();
  // Simulate a queued input/accessibility event even though controls are disabled.
  await f.edit("claimTTL", "45");
  f.finish(); await pending;
  assert.equal(f.node("claimTTL").value, "45");
  assert.equal(f.node("settingsSave").disabled, false);
  assert.match(f.node("settingsState").textContent, /尚未保存/);
  assert.match(f.node("msg").textContent, /仍有修改尚未保存/);
});

test("changing pages and refreshing server data preserves an unfinished edit", async () => {
  const f = fixture(); await f.edit("claimTTL", "45");
  f.run("selectPage('devices'); data.settings.saved.claim_ttl_minutes = 20; renderSettings(); selectPage('settings')");
  assert.equal(f.node("claimTTL").value, "45");
  assert.equal(f.node("settingsSave").disabled, false);
  assert.match(f.node("settingsState").textContent, /尚未保存/);
});

test("rejected save preserves edits and restores controls for correction", async () => {
  const f = fixture(); await f.edit("claimTTL", "30");
  const pending = f.submit(); f.finish(400, { error: "invalid" }); await pending;
  assert.equal(f.node("claimTTL").value, "30");
  assert.equal(f.node("claimTTL").disabled, false);
  assert.equal(f.node("settingsSave").disabled, false);
  assert.match(f.node("settingsState").textContent, /尚未保存/);
  assert.match(f.node("msg").textContent, /填写内容/);
});

test("acknowledged save with failed refresh remains saved and keeps the refresh warning", async () => {
  const f = fixture(); await f.edit("claimTTL", "30");
  f.run("load = async () => false");
  const pending = f.submit(); f.finish(); await pending;
  assert.equal(f.node("claimTTL").value, 30);
  assert.equal(f.node("settingsSave").disabled, true);
  assert.doesNotMatch(f.node("settingsState").textContent, /尚未保存/);
  assert.match(f.node("msg").textContent, /操作已完成.*刷新失败/);
});

test("session expiry discards edits and a late success cannot revive saved feedback", async () => {
  const f = fixture(); await f.edit("claimTTL", "30");
  const pending = f.submit();
  f.run("invalidateSession()");
  f.finish(); await pending;
  assert.equal(f.node("claimTTL").value, "");
  assert.equal(f.node("settingsSave").disabled, true);
  assert.equal(f.node("settingsSave").textContent, "保存设置");
  assert.doesNotMatch(f.node("msg").textContent, /已保存/);
  assert.equal(f.run("data"), null);
});
