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
  const mutations = ["endpoint", "claimTTL", "connectPath", "settingsSave", "relayPair", "relayAddress", "relayCode",
    "relayDisconnect", "relayReplace", "relayCancel", "relayDiscard"];
  const node = (id) => {
    if (!nodes.has(id)) {
      const listeners = new Map();
      nodes.set(id, {
        id, value: "", textContent: "", hidden: false, open: false, disabled: false, children: [],
        classList: { toggle() {}, remove() {} },
        addEventListener(event, fn) { listeners.set(event, fn); },
        async dispatch(event) { return listeners.get(event)?.({ preventDefault() {} }); },
        replaceChildren(...children) { this.children = children; }, append(child) { this.children.push(child); },
        removeAttribute() {}, close() { this.open = false; }, showModal() { this.open = true; }, reset() {},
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
  const context = vm.createContext({ document, location: new URL("https://console.example/"), AbortController, console, atob, btoa,
    window: { addEventListener() {} }, setTimeout: () => 1, clearTimeout() {},
    fetch: async (path, options) => {
      if (path === "/api/settings/relay") {
        assert.equal(options.headers["X-LazyWolf"], "1");
        requests.push({ method: options.method, body: options.body && JSON.parse(options.body) });
      } else {
        assert.equal(path, "/api/settings"); assert.equal(options.method, "PUT");
        requests.push(JSON.parse(options.body));
      }
      return new Promise((resolve) => { finish = resolve; });
    }
  });
  vm.runInContext(source, context);
  context.initial = view(saved());
  vm.runInContext("authenticated = true; data = { status: {}, settings: initial }; load = async () => { renderSettings(); return true; }; openConsole = load;", context);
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

test("connection mode distinguishes a draft, the current mode and an outstanding restart", async () => {
  const f = fixture();
  assert.match(f.node("connectPathHint").textContent, /家庭主机/);
  await f.edit("connectPath", "enhanced");
  assert.match(f.node("connectPathHint").textContent, /多台电脑/);
  assert.match(f.node("settingsState").textContent, /尚未保存.*直连/);
  assert.equal(f.requests.length, 0);
  const pending = f.submit();
  assert.equal(f.node("connectPath").disabled, true);
  f.finish(200, { ...view(f.requests[0]), pending_restart: ["relay_mode"] });
  await pending;
  assert.equal(f.node("connectPath").disabled, false);
  assert.match(f.node("settingsState").textContent, /重启.*邀请/);
  f.run("data.settings.pending_restart = []; renderSettings()");
  assert.match(f.node("settingsState").textContent, /当前.*增强模式/);
});

test("invalid connection settings are blocked during edits and on form submission", async () => {
  const f = fixture();
  for (const input of ["0", "1441", "30.5", ""]) {
    await f.edit("claimTTL", input);
    assert.equal(f.node("settingsSave").disabled, true);
    assert.match(f.node("settingsState").textContent, /1440/);
    await f.submit();
  }
  await f.edit("claimTTL", "30");
  for (const input of ["host", "http://home:443", "bad..name:123", "0.0.0.0:80", "home:65536", "home:0443"]) {
    await f.edit("endpoint", input);
    assert.equal(f.node("settingsSave").disabled, true);
    assert.match(f.node("settingsState").textContent, /地址/);
    await f.submit();
  }
  assert.equal(f.requests.length, 0);
  await f.edit("endpoint","relay-tls://home.example.org:443");
  assert.equal(f.node("settingsSave").disabled,false);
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
  assert.equal(f.node("msg").hidden, false);
  assert.equal(f.node("msgText").textContent, "连接设置已保存。");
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
  assert.match(f.node("msgText").textContent, /仍有修改尚未保存/);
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
  assert.equal(f.node("msg").hidden, false);
  assert.match(f.node("msgText").textContent, /填写内容/);
});

test("acknowledged save with failed refresh remains saved and keeps the refresh warning", async () => {
  const f = fixture(); await f.edit("claimTTL", "30");
  f.run("load = async () => false");
  const pending = f.submit(); f.finish(); await pending;
  assert.equal(f.node("claimTTL").value, 30);
  assert.equal(f.node("settingsSave").disabled, true);
  assert.doesNotMatch(f.node("settingsState").textContent, /尚未保存/);
  assert.match(f.node("msgText").textContent, /操作已完成.*刷新失败/);
});

test("session expiry discards edits and a late success cannot revive saved feedback", async () => {
  const f = fixture(); await f.edit("claimTTL", "30");
  const pending = f.submit();
  f.run("invalidateSession()");
  f.finish(); await pending;
  assert.equal(f.node("claimTTL").value, "");
  assert.equal(f.node("settingsSave").disabled, true);
  assert.equal(f.node("settingsSave").textContent, "保存设置");
  assert.equal(f.node("msg").hidden, true);
  assert.equal(f.node("msgText").textContent, "");
  assert.equal(f.run("data"), null);
});

test("relay setup is opt-in, local-only and hidden outside enhanced mode", async () => {
  const f = fixture();
  assert.equal(f.node("relayFold").hidden, true);
  f.run("data.settings.saved.connect_path = 'enhanced'; renderSettings()");
  assert.equal(f.node("relayFold").hidden, true);
  f.run("data.settings.relay_admin = true; renderSettings()");
  assert.equal(f.node("relayFold").hidden, false);
  await f.edit("relayCode", "sensitive");
  f.run("data.settings.saved.connect_path = 'direct'; renderSettings()");
  assert.equal(f.node("relayCode").value, "");
  assert.equal(f.node("relayFold").hidden, true);
  assert.equal(f.requests.length, 0);
  assert.match(html, /id="relayFold"[^>]*hidden/);
  assert.match(html, /id="relayCode"[^>]*type="password"[^>]*autocomplete="off"/);
});

function openRelay(f) {
  f.run("data.settings.saved.connect_path = 'enhanced'; data.settings.relay_admin = true; renderSettings()");
  f.node("relayFold").open = true;
  return f.node("relayFold").dispatch("toggle");
}

function panelInvite(host = "relay.example") {
  const code = "LW1-" + Buffer.concat([Buffer.alloc(64, 42), Buffer.from(host + ":39743")]).toString("base64url");
  const address = host + ":39744";
  const bundle = "lazywolf://relay/v1?entry=" + encodeURIComponent(address) + "#" + code;
  return { code, address, bundle };
}

test("one relay paste supplies the bound device address without submitting the wrapper", async () => {
  for (const host of ["127.0.0.1", "relay.example", Array(4).fill("d".repeat(60)).join(".")]) {
    const f = fixture(), { code, address, bundle } = panelInvite(host);
    const status = openRelay(f);
    f.finish(200, { address: "", online: false }); await status;
    assert.equal(f.node("relayAddressField").hidden, true);
    assert.ok(bundle.length < Number(html.match(/id="relayCode"[^>]+maxlength="(\d+)"/)[1]));
    await f.edit("relayCode", " " + bundle + " ");
    assert.equal(f.node("relayAddressField").hidden, false);
    assert.equal(f.node("relayAddress").value, address);
    assert.equal(f.node("relayAddress").readOnly, true);
    assert.equal(f.requests.length, 1);
    await f.edit("relayAddress", "different.example:443");
    const pending = f.node("relayForm").dispatch("submit");
    assert.deepEqual(f.requests[1], { method: "POST", body: { action: "pair", address, code } });
    assert.equal(f.node("relayCode").value, "");
    f.finish(200, { address, online: true }); await pending;
    assert.equal(f.node("relayAddress").value, "");
    assert.equal(f.node("relayAddress").readOnly, false);
    assert.equal(f.node("relayState").textContent, "已连接 · " + address);
  }
});

test("malformed bundled invitations never submit or expose the code", async () => {
  const f = fixture(), { bundle, code } = panelInvite();
  const status = openRelay(f);
  f.finish(200, { address: "", online: false }); await status;
  for (const value of [
    bundle.replace("entry=", "extra=1&entry="), bundle.replace("#", "&entry=new.example%3A443#"),
    bundle.replace("%3A", "%253A"), bundle.replace("39744", "39743"), bundle.replace("39744", "65536"),
    bundle.replace("relay.example", "127.1"), bundle.replace("relay.example", "224.0.0.1"),
    bundle.replace("relay.example", "a%40b.example"), bundle.replace("relay.example", "a/b"),
    bundle.replace("relay.example", "a..b"), bundle.replace("relay.example", "a%0Ab"),
    bundle.replace(code, "LW1-short"), bundle + "?more", bundle.replace("v1", "v2")
  ]) {
    await f.edit("relayCode", bundle);
    await f.edit("relayCode", value);
    assert.equal(f.node("relayAddress").value, "");
    await f.node("relayForm").dispatch("submit");
    assert.equal(f.requests.length, 1);
    assert.equal(f.node("relayCode").value, "");
    assert.match(f.node("relayError").textContent, /重新复制/);
    assert.ok(!f.node("relayError").textContent.includes(code));
  }
});

test("Linux code or legacy link still accept a manual address after replacing a bundled invite", async () => {
  const { code, bundle } = panelInvite();
  for (const value of [code, "lazywolf://relay/v1#" + code]) {
    const f = fixture();
    const status = openRelay(f);
    f.finish(200, { address: "", online: false }); await status;
    await f.edit("relayCode", bundle);
    await f.edit("relayCode", value);
    assert.equal(f.node("relayAddressField").hidden, false);
    assert.equal(f.node("relayAddress").readOnly, false);
    assert.equal(f.node("relayAddress").value, "");
    await f.node("relayForm").dispatch("submit");
    assert.equal(f.requests.length, 1);
    await f.edit("relayAddress", "manual.example:443");
    const pending = f.node("relayForm").dispatch("submit");
    assert.deepEqual(f.requests[1].body, { action: "pair", address: "manual.example:443", code: value });
    f.finish(200, { address: "manual.example:443", online: true }); await pending;
  }
});

test("leaving relay replacement clears both the pasted invitation and its derived address", async () => {
  const f = fixture();
  const status = openRelay(f);
  f.finish(200, { address: "saved.example:443", online: true }); await status;
  for (const exit of ["cancel", "logout"]) {
    await f.node("relayReplace").dispatch("click");
    await f.edit("relayCode", panelInvite().bundle);
    if (exit === "cancel") await f.node("relayCancel").dispatch("click");
    else f.run("invalidateSession()");
    assert.equal(f.node("relayCode").value, "");
    assert.equal(f.node("relayAddress").value, "");
    assert.equal(f.node("relayAddressField").hidden, true);
    assert.equal(f.requests.length, 1);
  }
});

test("pairing clears the one-time code, ignores duplicate submits and confirms disconnect", async () => {
  const f = fixture();
  const status = openRelay(f);
  assert.equal(f.requests[0].method, "GET");
  f.finish(200, { address: "", online: false }); await status;
  assert.equal(f.node("relayForm").hidden, false);
  await f.edit("relayAddress", " relay.example:443 ");
  await f.edit("relayCode", " secret ");
  const pending = f.node("relayForm").dispatch("submit");
  assert.equal(f.node("relayCode").value, "");
  assert.equal(f.node("relayPair").disabled, true);
  assert.equal(f.node("relayPair").textContent, "正在连接…");
  await f.node("relayForm").dispatch("submit");
  assert.equal(f.requests.length, 2);
  assert.deepEqual(f.requests[1], { method: "POST", body: { action: "pair", code: "secret", address: "relay.example:443" } });
  f.finish(200, { address: "relay.example:443", online: true }); await pending;
  assert.equal(f.node("relayForm").hidden, true);
  assert.match(f.node("relayState").textContent, /已连接.*relay\.example:443/);
  f.run("data.settings.saved.endpoint = ''");
  assert.equal(f.run("claimBlocked({status:'pending'})"), "");
  assert.match(f.run("claimBlocked({status:'pending'}, true)"), /设备连接地址/);
  await f.node("relayDisconnect").dispatch("click");
  assert.equal(f.node("confirmDialog").open, true);
  assert.equal(f.requests.length, 2);
  const disconnect = f.node("confirmForm").dispatch("submit");
  assert.deepEqual(f.requests[2], { method: "POST", body: { action: "disconnect" } });
  f.finish(200, { address: "", online: false }); await disconnect;
  assert.equal(f.node("confirmDialog").open, false);
  assert.equal(f.node("relayForm").hidden, false);
  assert.equal(f.node("relayDisconnect").hidden, true);
  assert.match(f.run("claimBlocked({status:'pending'})"), /设备连接地址/);
});

test("a relay status response cannot restore cleared state after logout", async () => {
  const f = fixture();
  const status = openRelay(f);
  f.run("invalidateSession()");
  f.finish(200, { address: "relay.example:443", online: true }); await status;
  assert.equal(f.node("relayFold").open, false);
  assert.equal(f.node("relayState").textContent, "");
  assert.equal(f.node("relayDisconnect").hidden, true);
});

test("relay replacement uses the current address and never disconnects on cancel or invalid code", async () => {
  const f = fixture();
  const status = openRelay(f);
  f.finish(200, { address: "home.example:443", online: true }); await status;
  assert.equal(f.node("relayReplace").hidden, false);
  assert.equal(f.node("relayDiscard").hidden, true);
  await f.node("relayReplace").dispatch("click");
  assert.equal(f.node("relayAddress").value, "home.example:443");
  assert.equal(f.node("relayDisconnect").hidden, true);
  await f.edit("relayCode", "discard-me");
  await f.node("relayCancel").dispatch("click");
  assert.equal(f.node("relayCode").value, "");
  assert.equal(f.node("relayForm").hidden, true);
  assert.equal(f.requests.length, 1);
  await f.node("relayReplace").dispatch("click");
  await f.edit("relayCode", "expired");
  const pending = f.node("relayForm").dispatch("submit");
  assert.equal(f.node("relayCancel").disabled, true);
  f.finish(503, { error: "relay_pair_failed" }); await pending;
  assert.equal(f.node("relayCode").value, "");
  assert.equal(f.node("relayPair").textContent, "确认更换");
  assert.match(f.node("relayState").textContent, /已连接.*home\.example/);
  assert.equal(f.node("relayAddress").value, "home.example:443");
  await f.edit("relayCode", "rotated");
  const retry = f.node("relayForm").dispatch("submit");
  f.finish(200, { address: "home.example:443", online: true }); await retry;
  assert.equal(f.node("relayForm").hidden, true);
  assert.equal(f.node("relayReplace").hidden, false);
  assert.deepEqual(f.requests.slice(1).map((r) => r.body.action), ["pair", "pair"]);
});

test("only interrupted pairing offers discard and it leaves the active relay in place", async () => {
  const f = fixture();
  const status = openRelay(f);
  f.finish(200, { address: "home.example:443", online: true, pending: true }); await status;
  assert.equal(f.node("relayDiscard").hidden, false);
  assert.equal(f.node("relayDisconnect").hidden, true);
  assert.equal(f.node("relayReplace").hidden, true);
  assert.equal(f.node("relayForm").hidden, true);
  const discard = f.node("relayDiscard").dispatch("click");
  assert.deepEqual(f.requests[1], { method: "POST", body: { action: "discard" } });
  f.finish(200, { address: "home.example:443", online: true }); await discard;
  assert.equal(f.node("relayDiscard").hidden, true);
  assert.equal(f.node("relayReplace").hidden, false);
  assert.match(f.node("relayState").textContent, /已连接.*home\.example/);
  assert.match(f.node("msgText").textContent, /已取消未完成的配对/);
  await f.node("relayDiscard").dispatch("click");
  assert.equal(f.requests.length, 2);
});
