// Run the shipped session, login and refresh handlers with an isolated fake browser.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const source = readFileSync(new URL("../internal/console/static/app.js", import.meta.url), "utf8");
const html = readFileSync(new URL("../internal/console/static/index.html", import.meta.url), "utf8");
const response = (status, body) => ({ status, ok: status >= 200 && status < 300, json: async () => body });
const flush = () => new Promise((resolve) => setImmediate(resolve));

function fixture(url = "https://console.example/lazywolf/") {
  const nodes = new Map(), events = new Map(), windowEvents = new Map(), requests = [];
  const location = new URL(url);
  function node(id) {
    if (!nodes.has(id)) {
      const listeners = new Map();
      nodes.set(id, {
        id, hidden: false, checked: false, open: false, value: "", textContent: "",
        dataset: {}, classList: { toggle() {} }, replaceChildren() { this.textContent = ""; },
        removeAttribute() {}, reset() { this.wasReset = true; }, close() { this.open = false; },
        scrollIntoView() { this.scrolled = true; },
        addEventListener(event, fn) { listeners.set(event, fn); },
        dispatch(event) { return listeners.get(event)?.({ preventDefault() {} }); }
      });
    }
    return nodes.get(id);
  }
  const document = {
    getElementById: node, addEventListener: (event, fn) => events.set(event, fn),
    querySelector: (selector) => selector === ".brand" ? node("brand") : null,
    querySelectorAll: (selector) => selector === "dialog[open]" ? [...nodes.values()].filter((item) => item.open && item.id.endsWith("Dialog")) : [],
    body: { append() {} }
  };
  const state = { session: () => response(200, { authenticated: true }), login: () => response(204), status: () => response(200, {}) };
  const fetch = async (path, options) => {
    const body = options.body && JSON.parse(options.body);
    requests.push({ method: options.method, path, body });
    const prefix = location.pathname.startsWith("/lazywolf/") ? "/lazywolf/api/" : "/api/";
    assert.ok(path.startsWith(prefix), "API must respect the console mount");
    const name = path.slice(prefix.length);
    if (state[name]) return state[name]();
    if (name === "settings") return response(200, { saved: { endpoint: "", claim_ttl_minutes: 15 }, pending_restart: [] });
    return response(200, []);
  };
  const writes = [];
  const history = Object.fromEntries(["pushState", "replaceState"].map(method => [method, (state, _, hash) => {
    writes.push({ method, state, hash });
    location.hash = hash;
  }]));
  const window = { history, addEventListener: (event, fn) => windowEvents.set(event, fn) };
  const context = vm.createContext({ document, location, window, fetch, AbortController,
    setTimeout: () => 1, clearTimeout() {}, URL, URLSearchParams });
  const run = (expression) => vm.runInContext(expression, context);
  run(source);
  // Data table rendering is covered by the console tests for each view.
  run("renderDevices = renderServices = renderFolderApps = renderClaims = renderSettings = renderTokens = renderAddAppHint = () => {}");
  return { node, requests, state, run, location, writes, boot: () => events.get("DOMContentLoaded")(),
    navigation: (event, persisted) => windowEvents.get(event)({ persisted }) };
}

test("navigation keeps the deployment prefix and persists only the active page or section", async () => {
  for (const base of ["https://console.example/", "https://console.example/lazywolf/"]) {
    const f = fixture(base);
    f.boot(); await flush();
    const count = f.requests.length;
    f.node("endpoint").value = "draft.example:1234";
    f.run('selectPage("services"); selectPage("settings"); selectPage("settings")');
    assert.equal(f.location.href, base + "#/settings");
    assert.deepEqual(f.writes.map(w => w.hash), ["#/services", "#/settings"]);
    assert.equal(f.requests.length, count);
    assert.equal(f.node("page-settings").hidden, false);
    f.location.hash = "#/services/folders";
    f.navigation("hashchange");
    assert.equal(f.node("page-services").hidden, false);
    assert.ok(f.node("folderSection").open && f.node("folderSection").scrolled);
    assert.equal(f.writes.length, 2);
    await f.node("refresh").dispatch("click"); await flush();
    assert.equal(f.run("page"), "services");
    assert.ok(f.node("folderSection").open);
    assert.equal(f.location.href, base + "#/services/folders");
    assert.ok(f.writes.every(w => w.state === null));
  }
});

test("only known routes open after authentication, including on session recovery", async () => {
  for (const [hash, name, fold] of [
    ["#/settings/advanced", "settings", "advancedSettings"], ["#/devices/invites", "devices", "claimHistory"],
    ["#/settings/agents", "settings", "tokenFold"], ["#devices", "devices"], ["#/logs", "logs"],
    ["#/settings/tokenReveal", "settings"], ["#/settings/agents/extra", "settings"], ["#/services/agents", "services"],
    ["#/__proto__/constructor", "devices"], ["#/unknown", "devices"]
  ]) {
    const f = fixture("https://console.example/lazywolf/" + hash);
    f.state.session = () => response(401, { error: "unauthenticated" });
    f.boot(); await flush();
    f.navigation("hashchange");
    assert.equal(f.requests.length, 1);
    assert.ok(f.node("app").hidden);
    if (fold) assert.equal(f.node(fold).open, false);
    f.state.session = () => response(200, { authenticated: true });
    f.node("pw").value = "fixture";
    await f.node("login").dispatch("submit");
    assert.equal(f.run("page"), name);
    assert.equal(f.node("page-" + name).hidden, false);
    assert.equal(f.node("tokenFold").open, fold === "tokenFold");
    assert.ok(!f.node("tokenReveal").open && !f.node("confirmDialog").open);
    if (fold) assert.ok(f.node(fold).open && f.node(fold).scrolled);
    assert.equal(f.requests.filter(r => r.path.includes("/audit/records")).length, name === "logs" ? 1 : 0);
    assert.equal(f.writes.length, 0);
    await f.node("logout").dispatch("click");
    assert.equal(f.writes.at(-1).method, "replaceState");
    assert.equal(f.location.hash, "#/devices");
    assert.ok(f.node("app").hidden);
  }
});

test("initial HTML shows only the opening state and persistence requires opting in", () => {
  for (const id of ["auth", "app", "setup"]) assert.match(html, new RegExp('<(?:div|section) id="' + id + '"[^>]* hidden>'));
  assert.doesNotMatch(html.match(/<section id="opening"[^>]*>/)[0], /hidden/);
  assert.match(html, /id="openingStatus"[^>]*role="status"/);
  assert.doesNotMatch(html.match(/<input id="rememberLogin"[^>]*>/)[0], /\bchecked\b/);
});

test("refresh verifies the session before fetching protected data, without displaying the password field", async () => {
  const f = fixture();
  let finish;
  f.state.session = () => new Promise((resolve) => { finish = resolve; });
  f.boot();
  assert.deepEqual(f.requests.map((r) => r.path), ["/lazywolf/api/session"]);
  assert.equal(f.node("opening").hidden, false);
  assert.equal(f.node("auth").hidden, true);
  finish(response(200, { authenticated: true }));
  await flush();
  assert.equal(f.node("app").hidden, false);
  assert.equal(f.node("auth").hidden, true);
  assert.equal(f.requests.length, 10);
  assert.ok(f.requests.some((r) => r.path === "/lazywolf/api/share-requests"));
});

test("network and server errors leave a retry action, then recover without a password", async () => {
  for (const fail of [() => { throw new Error("offline"); }, () => response(503, { error: "busy" })]) {
    const f = fixture();
    f.state.session = fail;
    f.boot();
    await flush();
    assert.equal(f.node("openRetry").hidden, false);
    assert.equal(f.node("auth").hidden, true);
    assert.equal(f.requests.length, 1);
    f.state.session = () => response(200, { authenticated: true });
    await f.node("openRetry").dispatch("click");
    assert.equal(f.node("app").hidden, false);
    assert.equal(f.node("openRetry").hidden, true);
  }
});

test("session expiry and first-time setup open only their own forms", async () => {
  for (const [status, error, visible] of [[401, "unauthenticated", "auth"], [503, "setup_required", "setup"]]) {
    const f = fixture();
    f.state.session = () => response(status, { error });
    f.boot();
    await flush();
    for (const id of ["auth", "setup", "opening", "app"]) assert.equal(f.node(id).hidden, id !== visible);
    assert.equal(f.requests.length, 1);
  }
});

test("login sends the opt-in on HTTPS or loopback and never requests it on remote HTTP", async () => {
  for (const [url, checked, offered] of [
    ["https://console.example/lazywolf/", true, true], ["https://console.example/", false, true],
    ["http://127.0.0.1/", true, true], ["http://127.0.0.2/", true, true], ["http://[::1]/", true, true],
    ["http://[::ffff:127.1.2.3]/", true, true], ["http://192.0.2.25/", true, false], ["http://127.example/", true, false]
  ]) {
    const f = fixture(url);
    f.state.session = () => response(401, { error: "unauthenticated" });
    f.boot(); await flush();
    assert.equal(f.node("rememberOption").hidden, !offered);
    assert.match(f.node("rememberHint").textContent, offered ? /仅本次/ : /安全连接/);
    f.node("rememberLogin").checked = checked;
    await f.node("rememberLogin").dispatch("change");
    assert.match(f.node("rememberHint").textContent, !offered ? /安全连接/ : checked ? /下次.*自己的设备/ : /仅本次/);
    f.node("pw").value = "fixture";
    f.state.login = () => response(401, { error: "bad_password" });
    await f.node("login").dispatch("submit");
    assert.deepEqual(f.requests.at(-1).body, { password: "fixture", remember: checked && offered });
    assert.match(f.node("loginError").textContent, /密码不对/);
    assert.equal(f.node("rememberLogin").checked, checked);
    assert.equal(f.node("loginSubmit").textContent, "进入控制台");
    f.state.login = () => response(204);
    f.state.session = () => response(200, { authenticated: true });
    f.state.status = () => response(503, { error: "busy" });
    f.node("pw").value = "fixture";
    await f.node("login").dispatch("submit");
    assert.equal(f.node("auth").hidden, true);
    assert.equal(f.node("openRetry").hidden, false);
    f.state.status = () => response(200, {});
    await f.node("openRetry").dispatch("click");
    assert.equal(f.node("app").hidden, false);
  }
});

test("only a manual refresh animates, until completion, failure or session expiry", async () => {
  const f = fixture();
  f.boot(); await flush();
  const button = f.node("refresh");
  let finish;
  f.state.status = () => new Promise(resolve => { finish = resolve; });
  const background = f.run("load()");
  assert.equal(button.ariaBusy, "false");
  finish(response(200, {})); await background;
  for (const result of [response(200, {}), response(502), response(401, {error: "unauthenticated"})]) {
    button.dispatch("click");
    assert.equal(button.ariaBusy, "true");
    assert.equal(button.disabled, true);
    const count = f.requests.length;
    button.dispatch("click");
    assert.equal(f.requests.length, count);
    finish(result); await flush();
    assert.equal(button.ariaBusy, "false");
  }
});

test("an active data refresh preserves unsaved settings on a transient failure and clears them on expiry", async () => {
  const f = fixture();
  f.boot(); await flush();
  f.run("settingsDirty = true");
  f.node("endpoint").value = "draft.example:1234";
  f.state.status = () => response(502);
  assert.equal(await f.run("load()"), false);
  assert.equal(f.node("app").hidden, false);
  assert.equal(f.node("auth").hidden, true);
  assert.equal(f.node("endpoint").value, "draft.example:1234");
  for (const id of ["tokenSecret", "claimCode", "serviceConnectOutput"]) f.node(id).value = "fixture";
  for (const id of ["tokenSkill", "tokenList", "folderProposals", "folderApps"]) f.node(id).textContent = "fixture";
  f.state.status = () => response(401, { error: "unauthenticated" });
  assert.equal(await f.run("load()"), false);
  assert.equal(f.node("auth").hidden, false);
  assert.equal(f.node("endpoint").value, "");
  assert.match(f.node("loginError").textContent, /登录已过期/);
  for (const id of ["tokenSecret", "claimCode", "serviceConnectOutput"]) assert.equal(f.node(id).value, "");
  for (const id of ["tokenSkill", "tokenList", "folderProposals", "folderApps"]) assert.equal(f.node(id).textContent, "");
  assert.equal(f.node("folderForm").wasReset, true);
  assert.equal(f.node("tokenForm").wasReset, true);
});

test("audit shows aggregate authentication failures only when relevant", async () => {
  const f = fixture();
  f.boot(); await flush();
  const protection = { agent_failed: 12, agent_limited: 1, relay_failed: 2 };
  f.state["audit/records"] = () => response(200, { available: true, operations: 2, protection });
  await f.run('page = "logs"; renderLogs()');
  assert.match(f.node("logSummary").textContent, /助手验证失败 12 次、限流 1 次，中继握手失败 2 次/);
  f.state["audit/records"] = () => response(200, { available: true, operations: 2 });
  await f.run("renderLogs()");
  assert.doesNotMatch(f.node("logSummary").textContent, /验证|握手|限流/);
  f.state["audit/records"] = () => response(503, { error: "unavailable", protection });
  await f.run("renderLogs()");
  assert.match(f.node("logSummary").textContent, /助手验证失败 12 次/);
  assert.match(f.node("logError").textContent, /记录/);
});

test("late opening and audit responses cannot replace a newer screen or repopulate expired data", async () => {
  const f = fixture();
  let finishOpening, finishAudit;
  f.state.status = () => new Promise((resolve) => { finishOpening = resolve; });
  f.boot(); await flush();
  f.state.status = () => response(200, {});
  await f.run("openConsole()");
  assert.equal(f.node("app").hidden, false);
  finishOpening(response(502)); await flush();
  assert.equal(f.node("app").hidden, false);
  assert.equal(f.node("msgText").textContent, "");

  f.state["audit/records"] = () => new Promise((resolve) => { finishAudit = resolve; });
  const logs = f.run('page = "logs"; renderLogs()');
  f.run("invalidateSession()");
  finishAudit(response(200, { operations: 1, recent: [] }));
  await logs;
  assert.equal(f.node("auth").hidden, false);
  assert.equal(f.node("logSummary").textContent, "");
});

test("back/forward cache conceals the console and dialogs, then rechecks the session before restoring settings", async () => {
  const f = fixture();
  f.boot(); await flush();
  f.node("endpoint").value = "draft.example:1234";
  f.run("settingsDirty = true");
  f.node("deviceDialog").open = true;
  f.navigation("pagehide", true);
  assert.equal(f.node("app").hidden, true);
  assert.equal(f.node("deviceDialog").open, false);
  assert.equal(f.node("auth").hidden, true);

  let finish;
  f.state.session = () => new Promise((resolve) => { finish = resolve; });
  const restore = f.navigation("pageshow", true);
  assert.equal(f.node("app").hidden, true);
  assert.equal(f.requests.at(-1).path, "/lazywolf/api/session");
  finish(response(200, { authenticated: true }));
  await restore;
  assert.equal(f.node("app").hidden, false);
  assert.equal(f.node("endpoint").value, "draft.example:1234");

  f.navigation("pagehide", true);
  f.state.session = () => response(401, { error: "unauthenticated" });
  await f.navigation("pageshow", true);
  assert.equal(f.node("app").hidden, true);
  assert.equal(f.node("auth").hidden, false);
  assert.equal(f.node("endpoint").value, "");
});

test("failed login and logout give distinct retry guidance and keep the correct form visible", async () => {
  const f = fixture();
  f.state.session = () => response(401, { error: "unauthenticated" });
  f.boot(); await flush();
  f.state.login = () => response(503, { error: "session_unavailable" });
  f.node("pw").value = "fixture";
  await f.node("login").dispatch("submit");
  assert.equal(f.node("auth").hidden, false);
  assert.match(f.node("loginError").textContent, /重新登录/);

  f.state.session = () => response(200, { authenticated: true });
  await f.run("openConsole()");
  f.state.logout = () => response(503, { error: "session_unavailable" });
  await f.node("logout").dispatch("click");
  assert.equal(f.node("app").hidden, false);
  assert.match(f.node("msgText").textContent, /退出登录未完成/);
});
