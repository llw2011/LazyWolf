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
    const element = {
      tagName, id, textContent: "", value: "", children: [], dataset: {}, hidden: false,
      open: false, disabled: false, checked: false, indeterminate: false,
      classList: { add() {}, toggle() {}, remove() {}, contains: (value) => element.className?.split(" ").includes(value) },
      setAttribute(key, value) { this[key] = value; },
      addEventListener(type, fn) { if (!listeners.has(type)) listeners.set(type, []); listeners.get(type).push(fn); },
      async dispatch(type, event = { preventDefault() { this.prevented = true; } }) {
        for (const fn of listeners.get(type) || []) await fn(event);
        return event;
      },
      append(...children) { this.children.push(...children); },
      replaceChild(next, previous) { this.children.splice(this.children.indexOf(previous), 1, next); },
      removeChild(child) { this.children.splice(this.children.indexOf(child), 1); },
      before(label) {
        assert.equal(this.previousElementSibling, undefined, "only one group checkbox per list");
        this.previousElementSibling = label;
        label.remove = () => { delete this.previousElementSibling; };
      },
      querySelectorAll(selector) {
        assert.equal(selector, "input[type=checkbox]");
        return this.children.flatMap((row) => row.children.filter((item) => item.type === "checkbox"));
      },
      replaceChildren(...children) { this.children = children; if (this.id === "serviceConnectMethod") this.value = children[0]?.value || ""; },
      removeAttribute(key) { delete this[key]; }, remove() { this.removed = true; },
      showModal() { this.open = true; }, close() { this.open = false; this.dispatch("close"); },
      querySelector() { return { insertAdjacentElement() {} }; }, closest() { return dialogIds.map(node).find((item) => item.open); },
      focus() { this.focused = true; }, select() { this.selected = true; }, reset() {},
      click() { if (this.tagName === "a") downloads.push({ href: this.href, download: this.download }); else return this.dispatch("click"); }
    };
    return element;
  }
  const node = (id) => { if (!nodes.has(id)) nodes.set(id, makeNode("div", id)); return nodes.get(id); };
  const dialogIds = [...html.matchAll(/<dialog id="([^"]+)"/g)].map((match) => match[1]);
  const document = {
    getElementById: node, createElement: makeNode, body: makeNode("body"), hidden: false,
    addEventListener(type, fn) { documentEvents.set(type, fn); },
    querySelector(selector) { return selector === ".brand" ? node("brand") : dialogIds.map(node).find((item) => item.open) || null; },
    querySelectorAll(selector) {
      const checked = selector.match(/^#(\w+) input\[type=checkbox\]:checked$/);
      if (checked) return node(checked[1]).querySelectorAll("input[type=checkbox]").filter((item) => item.checked);
      if (selector === "#purposeGrants input[type=checkbox]") return node("purposeGrants").querySelectorAll("input[type=checkbox]");
      if (selector === "[data-mutation]") {
        const controls = ["addGrants", "newServiceRecipients", "purposeGrants"].flatMap((id) =>
          [...(node(id).previousElementSibling?.children || []), ...node(id).querySelectorAll("input[type=checkbox]")]);
        return [node("reviewPurpose"), node("rejectPurpose"), node("keepCurrent"), node("serviceSiteCheck"),
          node("serviceSiteEdit"), node("serviceSiteSave"), node("serviceSiteInput"), ...controls.filter((item) => "mutation" in item.dataset)];
      }
      return selector === "dialog" ? dialogIds.map(node) : selector === "dialog[open]" ? dialogIds.map(node).filter((item) => item.open) : [];
    }
  };
  const blobs = new Map();
  const context = vm.createContext({ document, location: new URL("https://console.example/"), window: { addEventListener() {} }, Blob,
    navigator: { clipboard: { async writeText(text) { copied.push(text); return clipboard(text); } } },
    URL: class extends URL {
      static createObjectURL(blob) { const url = "blob:fixture/" + blobs.size; blobs.set(url, blob); return url; }
      static revokeObjectURL(url) { revoked.push(url); }
    },
    setTimeout(fn) { const id = ++timerId; timers.set(id, fn); return id; }, clearTimeout(id) { timers.delete(id); },
    fetch: async (...args) => { requests.push(args); throw new Error("Unexpected network request"); }, console
  });
  vm.runInContext(source, context);
  context.fixtureServices = services;
  vm.runInContext(`authenticated = true; data = {
    services: fixtureServices,
    devices: [{ id: "reader", name: "外出手机", status: "active", tunnel_ip: "10.66.66.8/32" }],
    grants: [{ device_id: "reader", service_id: "service-test" }],
    status: {}, settings: { saved: { connect_path: "direct" } }
  }; load = async () => true; openConsole = load;`, context);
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
  f.run("renderServices()");
  assert.equal(f.node("services").children[0].children[1].children[0].textContent, "获取 SSH 命令");
  f.open();
  assert.equal(f.node("serviceConnectMethod").value, "ssh");
  assert.equal(f.node("serviceConnectMethod").children.some((item) => item.value === "rdp"), false);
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
  assert.equal(custom.node("serviceConnectMethod").children.some((item) => item.value === "rdp"), false);
  await custom.mode("rdp"); await custom.action();
  assert.equal(custom.downloads.length, 0);
  await custom.mode("ssh"); await custom.username("operator"); await custom.action();
  assert.equal(custom.copied[0], 'ssh -l "operator" -p 13389 10.66.67.2');
  await custom.mode("address"); await custom.action();
  assert.equal(custom.copied.at(-1), "10.66.67.2:13389");
});

test("identify the actual home PC and separate desktop from web service state", () => {
  const f = fixture([service({kind:"browser_dynamic", target_host:"127.0.0.1",target_port:8080})]);
  f.run('Object.assign(data.status,{home_host:"Study-PC",home_ipv4:"192.168.20.8",browser_reason:"installation",browser_sites_stopped:["service-test"]})');
  assert.equal(f.run('appSource({target_host:"127.0.0.1"})'), "来自 家庭主机 Study-PC（192.168.20.8）");
  assert.equal(f.run('appSource({target_host:"192.168.20.9"})'), "来自 192.168.20.9");
  assert.equal(f.run('appSource({target_host:"10.66.66.8"})'), "来自 外出手机");
  assert.match(f.run('appSource({kind:"browser", target_host:"192.168.20.9"})'), /运行于 家庭主机 Study-PC/);
  f.run('openService("service-test")');
  assert.match(f.node("serviceProvider").textContent, /Study-PC/);
  assert.match(f.node("serviceHelpText").textContent, /重新运行新版.*127\.0\.0\.1:8080/);
  for (const reason of ["multiple_users","unknown","installation","browser_missing","user_restricted","session_unknown","https_required","unsupported"]) {
    assert.doesNotMatch(f.run('data.status.browser_reason="'+reason+'";servicePaused(data.services[0])'),/等待登录/);
  }
  f.run('data.status.browser_reason="login_required"; renderServiceRecipients()');
  assert.match(f.node("serviceHelpText").textContent, /登录 Windows/);
  f.run('data.status.browser_available=true; renderServiceRecipients()');
  assert.equal(f.run("servicePaused(data.services[0])"), "");
  assert.doesNotMatch(f.node("serviceHelpText").textContent, /登录/);
  assert.match(f.node("serviceHelpText").textContent, /启动/);
  f.run('data.status.browser_sites_stopped=[]; renderServiceRecipients()');
  assert.equal(f.node("serviceHelp").hidden, true);
});

test("live host state changes leave the dashboard draft intact", async () => {
  const f=fixture([]);
  f.run('data.status.home_host="Study-PC";data.status.browser_reason="installation";openServiceCreate()');
  assert.equal(f.node("browserChoice").hidden,false);
  f.node("newServiceType").value="dashboard";
  await f.node("newServiceType").dispatch("change");
  f.node("browserSite").value="127.0.0.1:8080";
  assert.match(f.node("browserSiteHint").textContent,/Study-PC.*修复安装/);
  assert.throws(()=>f.run("newServicePayload()"),/安装检查/);
  f.run('data.status.browser_available=true;data.status.browser_reason="";refreshProviders()');
  assert.equal(f.run("newServicePayload().target_port"),8080);
  assert.doesNotMatch(f.node("browserSiteHint").textContent,/修复安装/);
  f.run('data.status.browser_available=false;data.status.browser_reason="login_required";refreshProviders()');
  assert.equal(f.node("browserSite").value,"127.0.0.1:8080");
  assert.match(f.node("browserSiteHint").textContent,/Study-PC.*登录/);
});

test("a dashboard has no editing, port or raw connect controls and is not a normal website", async () => {
  const f = fixture([]);
  f.run('openServiceCreate()');
  assert.match(html, /<option value="dashboard"[^>]*>看板<\/option>/);
  assert.doesNotMatch(html, /<option value="browser"|id="browserDynamic"/);
  assert.match(f.node("newServiceTypeHint").textContent, /默认浏览器.*登录/);
  assert.equal(f.node("browserChoice").hidden, true);
  f.run('data.status.browser_available=true; openServiceCreate()');
  assert.equal(f.node("browserChoice").hidden, false);
  f.node("newServiceType").value="dashboard";
  await f.node("newServiceType").dispatch("change");
  assert.equal(f.node("browserSiteField").hidden,false);
  assert.match(f.node("newServiceTypeHint").textContent,/监控.*滚动.*登录.*网页/);
  assert.match(f.node("browserSiteHint").textContent,/脚本.*信任/);
  assert.equal(f.node("addServiceAdvanced").hidden,true);
  assert.equal(f.node("newServicePort").required,false);
  assert.equal(f.node("newServiceProvider").required,false);
  assert.equal(f.node("newServiceName").value,"看板");
  for (const value of ["https://example.org/","127.1","http://10.0.0.1/path","10.0.0.1:65536","192.0.2.1","10.00.0.1","10.0.0.1?url=invalid"]) {
    f.node("browserSite").value=value;
    assert.throws(()=>f.run("newServicePayload()"),/地址/);
  }
  f.node("browserSite").value="http://127.0.0.1:8822/";
  const payload=f.run("newServicePayload()");
  assert.deepEqual(JSON.parse(JSON.stringify(payload)),{name:"看板",kind:"dashboard",proto:"tcp",port:80,target_host:"127.0.0.1",target_port:8822,device_ids:[]});
  for (const [url, port] of [["https://127.0.0.1/",443], ["HTTPS://192.168.1.1:8443",8443]]) {
    f.node("browserSite").value = url;
    const payload = f.run("newServicePayload()");
    assert.equal(payload.browser_https, true);
    assert.equal(payload.port, 80);
    assert.equal(payload.target_port, port);
    assert.equal(payload.browser_cert_sha256, undefined);
  }
  f.run('data.devices[0].browser_capability="dashboard"; data.services=[{...newServicePayload(),id:"service-test"}]; renderServices()');
  const row = f.node("services").children[0];
  assert.equal(row.children[0].children[0].textContent, "看板");
  assert.deepEqual(row.children[1].children.map(item=>item.textContent), ["管理"]);
  assert.equal(f.run("serviceConnectionModes(data.services[0]).length"),0);
  assert.throws(()=>f.run("newServicePayload()"),/已/);
  f.node("newServiceType").value="web";await f.node("newServiceType").dispatch("change");
  assert.equal(f.node("browserSiteField").hidden,true);
  assert.equal(f.node("webAddress").required,true);
});

function siteFixture(kind = "browser") {
  const f = fixture([service({ kind, target_host: "127.0.0.1", target_port: 8080, approval_key: "original" })]);
  f.run('data.status.browser_available = true; data.devices[0].browser_capability = "dynamic";' +
    'data.grants.push({ device_id:"legacy", service_id:"service-test" }, { device_id:"other", service_id:"another" });' +
    'openService("service-test")');
  return f;
}
function captureSiteRequests(f) {
  const calls = [];
  f.context.api = async (...args) => {
    calls.push(JSON.parse(JSON.stringify(args)));
    if (f.wait) await new Promise(resolve => { f.resume = resolve; });
    if (f.error) throw { kind: f.error, detail: "do not show server details", certificate: f.cert };
    return args[1].endsWith("/check-site") ? { ok: true } : { id: "service-test", ...args[2] };
  };
  return calls;
}

test("legacy window offers a fresh web draft with only its address, never grants or certificate exceptions", async () => {
  const f = siteFixture("browser_dynamic"), calls = captureSiteRequests(f);
  f.run('Object.assign(data.services[0], {browser_https:true, browser_cert_sha256:"a".repeat(64), browser_allow_expired:true});openService("service-test")');
  assert.equal(f.node("serviceSiteWeb").hidden, false);
  await f.node("serviceSiteWeb").click();
  assert.equal(f.node("serviceDialog").open, false);
  assert.equal(f.node("addServiceDialog").open, true);
  assert.equal(f.node("webAddress").value,"https://127.0.0.1:8080");
  assert.match(f.node("newServiceTypeHint").textContent, /重新选择/);
  const draft = JSON.parse(JSON.stringify(f.run("newServicePayload()")));
  assert.deepEqual(draft.device_ids, []);
  assert.equal(draft.port, 443);
  assert.equal(draft.target_port, 8080);
  assert.equal(draft.check_web, true);
  assert.ok(!Object.keys(draft).some(k => k === "kind" || k.startsWith("browser_")));
  assert.deepEqual(calls, []);
  for (const kind of ["browser", "dashboard"]) {
    const other = siteFixture(kind);
    if (kind === "dashboard") assert.equal(other.node("serviceSiteWeb").hidden, true);
    else other.run('data.services[0].approval_key = "replaced"');
    await other.node("serviceSiteWeb").click();
    assert.equal(other.node("serviceDialog").open, true);
    assert.ok(!other.node("addServiceDialog").open);
  }
});

test("editing or deleting a dashboard warns about active snapshot grants only", async () => {
  for (const status of ["active", "revoked"]) {
    const f = siteFixture("dashboard");
    f.run(`data.tokens = [{ status:"${status}", dashboard_checks:["service-test/original"] }]`);
    await f.node("serviceSiteEdit").click();
    f.node("serviceSiteInput").value = "127.0.0.1:8989";
    await f.node("serviceSiteInput").dispatch("input");
    await f.node("serviceSiteForm").dispatch("submit");
    assert.equal(f.node("confirmDialog").open, true);
    assert.equal(f.node("confirmDescription").textContent.includes("重新授权读取快照"), status === "active");
    f.node("confirmDialog").close();
    f.run('openService("service-test")');
    await f.node("serviceDelete").click();
    assert.equal(f.node("confirmDialog").open, true);
    assert.equal(f.node("confirmDescription").textContent.includes("无法再读取这块看板"), status === "active");
  }
});

test("dashboards and legacy windows review the new origin and keep all device grants, including hidden ones", async () => {
  for (const kind of ["browser", "browser_dynamic", "dashboard"]) {
    const f = siteFixture(kind), calls = captureSiteRequests(f);
    assert.equal(f.node("serviceSite").hidden, false);
    assert.match(f.node("serviceSiteAddress").textContent, /http:\/\/127\.0\.0\.1:8080/);
    assert.equal(f.node("serviceAdvanced").hidden, true);
    await f.node("serviceSiteEdit").click();
    const input = f.node("serviceSiteInput");
    assert.equal(input.value, "127.0.0.1:8080");
    assert.equal(f.node("serviceSiteScheme").value, "http");
    assert.equal(f.node("serviceSiteSave").disabled, false);
    assert.equal(f.node("serviceSiteSave").textContent, "检查网页");
    for (const invalid of ["https://127.0.0.1/elsewhere", "http://192.168.1.1/page", "192.0.2.1", "10.0.0.1:65536", "127.1",
      "https://172.32.1.1:8080/", "192.168.1.1?cmd=test", "http://admin@192.168.1.1"]) {
      input.value = invalid;
      await input.dispatch("input");
      await f.node("serviceSiteForm").dispatch("submit");
      assert.equal(f.node("serviceSiteSave").disabled, true);
      assert.equal(f.node("confirmDialog").open, false);
    }
    input.value = "http://10.0.0.8:8888/";
    await input.dispatch("input");
    assert.equal(f.node("serviceSiteSave").disabled, false);
    await f.node("serviceSiteForm").dispatch("submit");
    assert.match(f.node("confirmDescription").textContent, /127\.0\.0\.1:8080.*10\.0\.0\.8:8888.*外出手机.*授权保留.*关闭.*重新打开/);
    assert.doesNotMatch(f.node("confirmDescription").textContent, /2 台|legacy/);
    assert.deepEqual(calls, []);
    f.node("confirmDialog").close();
    await f.node("confirmForm").dispatch("submit");
    assert.equal(f.node("serviceSiteForm").hidden, false);
    assert.equal(input.value, "http://10.0.0.8:8888/");
    assert.deepEqual(calls, []);
    await f.node("serviceSiteForm").dispatch("submit");
    f.wait = true;
    const saving = f.node("confirmForm").dispatch("submit");
    assert.match(f.node("confirmSiteProgress").textContent, /家庭主机正在检查网页/);
    assert.equal((await f.node("confirmDialog").dispatch("cancel")).prevented, true);
    await f.node("confirmForm").dispatch("submit");
    assert.deepEqual(calls, [["PUT", "/api/services/service-test/browser-site", {
      target_host: "10.0.0.8", target_port: 8888, approval_key: "original", device_ids: ["legacy", "reader"]
    }]]);
    f.resume();
    await saving;
    assert.equal(f.node("serviceDialog").open, false);
    assert.equal(f.node("confirmDialog").open, false);
    assert.equal(f.node("serviceSiteInput").value, "");
    assert.match(f.node("msgText").textContent, /授权.*保留/);
  }
  const tcp = fixture();
  tcp.run('openService("service-test")');
  assert.equal(tcp.node("serviceSite").hidden, true);
  assert.equal(tcp.node("serviceAdvanced").hidden, false);
});

test("address review rejects replaced services, changed grants, changed drafts and cancelled edits", async () => {
  for (const change of ['data.services[0].approval_key = "replaced"', 'data.services[0].target_port = 4000',
    'data.grants.pop(); data.grants.shift()', '$("serviceSiteInput").value = "10.0.0.9"', 'closeDialog("serviceDialog")']) {
    const f = siteFixture(), calls = captureSiteRequests(f);
    await f.node("serviceSiteEdit").click();
    f.node("serviceSiteInput").value = "10.0.0.2";
    await f.node("serviceSiteForm").dispatch("submit");
    assert.equal(f.node("confirmDialog").open, true);
    f.run(change + ";confirmReady()");
    assert.equal(f.node("confirmSubmit").disabled, true);
    await f.node("confirmForm").dispatch("submit");
    assert.deepEqual(calls, []);
  }
});

test("site checking is independent of saving and never reports a stale result", async () => {
  const f = siteFixture(), calls = captureSiteRequests(f);
  f.wait = true;
  const checking = f.node("serviceSiteCheck").click();
  assert.match(f.node("serviceSiteStatus").textContent, /家庭主机正在检查网页/);
  assert.equal(f.node("serviceSiteCheck").disabled, true);
  await f.node("serviceSiteCheck").click();
  await f.node("serviceSiteEdit").click();
  assert.equal(f.node("serviceSiteForm").hidden, true);
  f.resume();
  await checking;
  assert.equal(f.node("serviceSiteCheck").disabled, false);
  assert.deepEqual(calls, [["POST", "/api/services/service-test/check-site", { approval_key:"original" }]]);
  assert.match(f.node("serviceSiteStatus").textContent, /访问首页.*窗口中确认/);
  const stale = f.node("serviceSiteCheck").click();
  f.run('data.services[0].target_host = "10.0.0.4"; renderServiceRecipients()');
  f.resume();
  await stale;
  assert.equal(f.node("serviceSiteStatus").hidden, true);
  assert.match(f.node("serviceSiteError").textContent, /已变化/);
});

test("site errors stay with the draft, and only the origin check goes to the server", async () => {
  const f = siteFixture(), calls = captureSiteRequests(f);
  f.error = "browser_site_https";
  await f.node("serviceSiteCheck").click();
  const error = f.node("serviceSiteError").textContent;
  assert.match(error, /跳转.*HTTPS 首页/);
  await f.node("serviceSiteEdit").click();
  f.node("serviceSiteInput").value = "10.0.0.2";
  await f.node("serviceSiteForm").dispatch("submit");
  await f.node("confirmForm").dispatch("submit");
  assert.equal(f.node("confirmDialog").open, false);
  assert.equal(f.node("serviceDialog").open, true);
  assert.equal(f.node("serviceSiteInput").value, "10.0.0.2");
  assert.equal(f.node("serviceSiteError").textContent, error);
  await f.node("serviceSiteCancel").click();
  assert.equal(f.node("serviceSiteForm").hidden, true);
  assert.equal(f.node("serviceSiteInput").value, "");
  assert.equal(calls.length, 2);
  f.node("serviceDialog").close();
  f.run('openServiceCreate()');
  f.node("newServiceType").value = "dashboard";
  await f.node("newServiceType").dispatch("change");
  f.node("browserSite").value = "10.0.0.3";
  f.wait = true;
  const saving = f.node("addServiceForm").dispatch("submit");
  assert.match(f.node("addSiteProgress").textContent, /家庭主机正在检查网页/);
  await f.node("addServiceForm").dispatch("submit");
  f.resume();
  await saving;
  assert.equal(calls.length, 3);
  assert.deepEqual(calls.at(-1).slice(0, 2), ["POST", "/api/services"]);
  assert.equal(calls.at(-1)[2].check_web, undefined);
  assert.equal(f.node("addServiceDialog").open, true);
  assert.equal(f.node("addServiceError").textContent, error);
  assert.equal(f.node("browserSite").value, "10.0.0.3");
  assert.equal(f.node("skipWebCheckOption").hidden, true);
  assert.equal(f.node("addSiteProgress").hidden, true);
});

const deviceCert = { host:"127.0.0.1", port:443, sha256:"abcd".repeat(16), valid_until:"2035-12-01" };
function trustControls(card) {
  return card.children.filter(item => item.tagName === "label").map(item => item.children[0]);
}

test("dashboard IPs default to HTTPS, preserve custom ports and round-trip explicit protocols", async () => {
  for (const [raw, scheme, port, compact] of [
    ["10.0.0.7", "https", 443, "10.0.0.7"],
    ["10.0.0.7:443", "https", 443, "10.0.0.7"],
    ["HTTPS://10.0.0.7:443/", "https", 443, "10.0.0.7"],
    ["10.0.0.7:8989", "https", 8989, "10.0.0.7:8989"],
    ["https://10.0.0.7:8989/", "https", 8989, "10.0.0.7:8989"],
    ["10.0.0.7:80", "http", 80, "10.0.0.7"],
    ["http://10.0.0.7:80/", "http", 80, "10.0.0.7"],
    ["http://10.0.0.7:8080/", "http", 8080, "10.0.0.7:8080"],
    ["https://10.0.0.7:80/", "https", 80, "10.0.0.7:80"],
    ["http://10.0.0.7:443/", "http", 443, "10.0.0.7:443"]
  ]) {
    const f = fixture([]), calls = captureSiteRequests(f);
    f.run('data.status.browser_available=true; openServiceCreate()');
    f.node("newServiceType").value = "dashboard";
    await f.node("newServiceType").dispatch("change");
    const field = f.node("browserSite");
    field.value = raw;
    await field.dispatch("input", {inputType:"insertFromPaste"});
    await field.dispatch("blur");
    assert.equal(field.value, compact, raw);
    assert.equal(f.node("browserSiteScheme").value, scheme, raw);
    const next = f.run("newServicePayload()");
    assert.equal(next.target_host, "10.0.0.7");
    assert.equal(next.target_port, port);
    assert.equal(!!next.browser_https, scheme === "https");
    assert.deepEqual(calls, []);
  }
});

test("replacing an address forgets inferred protocols but honors a deliberate protocol selection", async () => {
  const f = fixture([]);
  f.run('data.status.browser_available=true; openServiceCreate()');
  f.node("newServiceType").value = "dashboard";
  await f.node("newServiceType").dispatch("change");
  const field = f.node("browserSite"), scheme = f.node("browserSiteScheme");
  async function paste(raw, expected, port) {
    field.value = raw;
    await field.dispatch("input", {inputType:"insertFromPaste"});
    assert.equal(scheme.value, expected);
    assert.equal(f.run("newServicePayload().target_port"), port);
  }
  await paste("10.0.0.7:80", "http", 80);
  await paste("10.0.0.8", "https", 443);
  await paste("http://10.0.0.8:80", "http", 80);
  await paste("10.0.0.8:8989", "https", 8989);
  scheme.value = "http";
  await scheme.dispatch("change");
  await paste("10.0.0.7:8989", "http", 8989);
  await paste("https://10.0.0.7:443", "https", 443);
});

test("a custom HTTPS port never loses digits or carries a pin across protocol changes", async () => {
  const f = fixture([]), calls = captureSiteRequests(f);
  f.run('data.status.browser_available=true; openServiceCreate()');
  f.node("newServiceType").value = "dashboard";
  await f.node("newServiceType").dispatch("change");
  const field = f.node("browserSite"), scheme = f.node("browserSiteScheme");
  for (const port of ["4","44","443","4430","8989"]) {
    field.value = "127.0.0.1:" + port;
    await field.dispatch("input");
    assert.equal(field.value, "127.0.0.1:" + port);
  }
  f.error = "browser_cert_required";
  f.cert = { ...deviceCert, port:8989, expired:true, valid_until:"2023-01-01" };
  await f.node("addServiceForm").dispatch("submit");
  assert.equal(calls[0][2].target_port, 8989);
  assert.equal(calls[0][2].browser_https, true);
  assert.equal(field.value, "127.0.0.1:8989");
  const card = f.node("browserSiteCertificate");
  assert.match(card.children.at(-1).children[1].textContent, /仅为此看板.*过期/);
  await f.node("addServiceForm").dispatch("submit");
  assert.equal(calls.length, 1);
  await check(trustControls(card)[0], true);
  assert.equal(f.run("newServicePayload().browser_allow_expired"), true);
  scheme.value = "http";
  await scheme.dispatch("change");
  assert.equal(card.hidden, true);
  const next = f.run("newServicePayload()");
  assert.equal(next.target_port, 8989);
  assert.ok(!next.browser_https && !next.browser_allow_expired && !next.browser_cert_sha256);
  assert.equal(calls.length, 1);
});

test("only an existing pin at the exact origin can be described as matching after expiry", async () => {
  const f = siteFixture("dashboard");
  captureSiteRequests(f);
  f.run('Object.assign(data.services[0],{target_port:443,browser_https:true,browser_cert_sha256:"abcd".repeat(16)}); openService("service-test")');
  f.error = "browser_cert_required";
  f.cert = { ...deviceCert, expired:true };
  await f.node("serviceSiteCheck").click();
  const card = f.node("serviceSiteCertificate");
  assert.match(card.children[1].textContent, /上次信任的证书一致/);
  assert.equal(f.node("serviceSiteSave").disabled, true);
  const field = f.node("serviceSiteInput");
  field.value = "127.0.0.1:8989";
  await field.dispatch("input");
  f.cert = { ...f.cert, port:8989 };
  await f.node("serviceSiteForm").dispatch("submit");
  await f.node("confirmForm").dispatch("submit");
  assert.equal(card.hidden, false);
  assert.doesNotMatch(card.children[1].textContent, /上次信任的证书一致/);
  assert.equal(f.node("serviceSiteSave").disabled, true);
});

test("checking the same address shows an automatic HTTPS upgrade without modifying the service", async () => {
  const f = siteFixture(), calls = [];
  f.context.api = async (method, path) => {
    calls.push([method, path]);
    return { ok:true, browser_https:true, target_port:8080 };
  };
  await f.node("serviceSiteEdit").click();
  await f.node("serviceSiteForm").dispatch("submit");
  assert.deepEqual(calls, [["POST", "/api/services/service-test/check-site"]]);
  assert.equal(f.node("serviceSiteForm").hidden, true);
  assert.match(f.node("serviceSiteStatus").textContent, /自动跳转到 HTTPS/);
  assert.equal(f.node("confirmDialog").open, false);
});

test("an expired device certificate needs scoped expired consent and a separate edit review", async () => {
  const f = siteFixture("browser_dynamic"), calls = captureSiteRequests(f);
  f.run('data.services[0].target_port = 80; openService("service-test")');
  f.error = "browser_cert_required";
  f.cert = { ...deviceCert, expired:true, valid_until:"2023-02-15" };
  await f.node("serviceSiteCheck").click();
  assert.deepEqual(calls, [["POST", "/api/services/service-test/check-site", { approval_key:"original" }]]);
  const card = f.node("serviceSiteCertificate"), [trust] = trustControls(card);
  assert.equal(card.hidden, false);
  assert.match(card.children[1].textContent, /跳转.*https:\/\/127\.0\.0\.1$/);
  assert.match(card.children[2].textContent, /2023-02-15.*过期/);
  assert.equal(trustControls(card).length, 1);
  assert.match(card.children.at(-1).children[1].textContent, /仅为此窗口.*过期/);
  assert.equal(card.children.find(c => c.tagName === "details").open, false);
  assert.equal(f.node("serviceSiteInput").value, "127.0.0.1");
  assert.equal(f.node("serviceSiteScheme").value, "https");
  assert.equal(f.node("serviceSiteSave").disabled, true);
  await f.node("serviceSiteForm").dispatch("submit");
  assert.equal(f.node("serviceSiteSave").disabled, true);
  assert.equal(f.node("confirmDialog").open, false);
  await check(trust, true);
  assert.equal(f.node("serviceSiteSave").disabled, false);
  await f.node("serviceSiteForm").dispatch("submit");
  assert.match(f.node("confirmDescription").textContent, /https:.*过期.*外出手机.*授权保留/);
  assert.equal(calls.length, 1);
  f.error = "";
  await f.node("confirmForm").dispatch("submit");
  assert.deepEqual(calls[1], ["PUT", "/api/services/service-test/browser-site", {
    target_host:deviceCert.host, target_port:443, browser_https:true, browser_cert_sha256:deviceCert.sha256,
    browser_allow_expired:true, approval_key:"original", device_ids:["legacy","reader"]
  }]);
  assert.equal(card.hidden, true);
});

test("an unchanged HTTPS address can be checked and changing the certificate requires fresh review", async () => {
  const f = siteFixture(), calls = captureSiteRequests(f);
  f.run('Object.assign(data.services[0],{target_port:443,browser_https:true}); openService("service-test")');
  assert.match(f.node("serviceSiteAddress").textContent, /https:\/\/127\.0\.0\.1$/);
  await f.node("serviceSiteEdit").click();
  f.error = "browser_cert_changed";
  f.cert = deviceCert;
  await f.node("serviceSiteForm").dispatch("submit");
  assert.equal(calls[0][1], "/api/services/service-test/check-site");
  const card = f.node("serviceSiteCertificate");
  assert.match(card.children[0].textContent, /证书已更换/);
  assert.equal(card.children.find(c => c.tagName === "details").open, true);
  assert.equal(trustControls(card).length, 1);
  await check(trustControls(card)[0], true);
  assert.equal(f.node("serviceSiteSave").textContent, "保存证书");
  await f.node("serviceSiteForm").dispatch("submit");
  assert.match(f.node("confirmTitle").textContent, /证书/);
  f.cert = { ...deviceCert, sha256:"a".repeat(64) };
  await f.node("confirmForm").dispatch("submit");
  assert.equal(calls[1][2].browser_cert_sha256, deviceCert.sha256);
  assert.equal(calls[1][2].browser_allow_expired, undefined);
  assert.equal(f.node("confirmDialog").open, false);
  assert.equal(trustControls(card)[0].checked, false);
  assert.equal(f.node("serviceSiteSave").disabled, true);
  await check(trustControls(card)[0], true);
  await f.node("serviceSiteForm").dispatch("submit");
  f.run("data.grants.shift(); confirmReady()");
  await f.node("confirmForm").dispatch("submit");
  assert.equal(calls.length, 2);
  f.node("confirmDialog").close();
  await f.node("serviceSiteCancel").click();
  await f.node("serviceSiteEdit").click();
  assert.equal(card.hidden, true);
  assert.equal(f.node("serviceSiteSave").textContent, "检查网页");
});

test("a new dashboard validates a redirected HTTPS endpoint and forgets trust on changing or reopening the draft", async () => {
  const f = fixture([]);
  f.context.AbortController = AbortController;
  const calls = [];
  f.context.fetch = async (url, req) => {
    calls.push(JSON.parse(req.body));
    return { status:422, ok:false, json:async () => ({error:"browser_cert_required",certificate:deviceCert}) };
  };
  f.run('data.status.browser_available=true; openServiceCreate()');
  f.node("newServiceType").value = "dashboard";
  await f.node("newServiceType").dispatch("change");
  const input = f.node("browserSite"), card = f.node("browserSiteCertificate");
  input.value = "http://127.0.0.1/";
  await f.node("addServiceForm").dispatch("submit");
  assert.equal(calls.length, 1);
  assert.equal(calls[0].target_port, 80);
  assert.equal(card.hidden, false);
  assert.equal(input.value, "127.0.0.1");
  assert.equal(f.node("browserSiteScheme").value, "https");
  assert.equal(f.node("newServiceSubmit").disabled, true);
  await check(trustControls(card)[0], true);
  assert.equal(f.run("newServicePayload().browser_cert_sha256"), deviceCert.sha256);
  input.value = "https://127.0.0.1:8443";
  await input.dispatch("input");
  assert.equal(card.hidden, true);
  assert.equal(f.run("newServicePayload().browser_cert_sha256"), undefined);
  input.value = "https://127.0.0.1:443";
  await f.node("addServiceForm").dispatch("submit");
  await check(trustControls(card)[0], true);
  await f.node("addServiceForm").dispatch("submit");
  assert.equal(calls[2].browser_cert_sha256, deviceCert.sha256);
  assert.equal(calls[2].browser_https, true);
  assert.equal(calls[2].kind, "dashboard");
  f.node("addServiceDialog").open = false;
  await f.node("addServiceDialog").dispatch("close");
  assert.equal(card.hidden, true);
  assert.equal(card.children.length, 0);
});

test("unrelated, malformed or not-yet-valid certificate challenges do not offer trust", async () => {
  const f = siteFixture(), calls = captureSiteRequests(f);
  f.error = "browser_cert_required";
  const card = f.node("serviceSiteCertificate");
  for (const cert of [deviceCert, { ...deviceCert, port:8080, host:"10.2.0.3" }, { ...deviceCert, port:8080, sha256:"invalid" }]) {
    f.cert = cert;
    await f.node("serviceSiteCheck").click();
    assert.equal(card.hidden, true);
    assert.equal(f.node("serviceSiteForm").hidden, true);
  }
  f.cert = { ...deviceCert, port:8080, not_yet_valid:true };
  await f.node("serviceSiteCheck").click();
  assert.equal(trustControls(card).length, 0);
  assert.equal(f.node("serviceSiteSave").disabled, true);
  await f.node("serviceSiteForm").dispatch("submit");
  assert.equal(calls.length, 4);
});

test("only an unsupported ordinary origin permits an explicit one-address opt-out", async () => {
  const f = fixture([]), calls = captureSiteRequests(f);
  f.run("openServiceCreate()");
  const address = f.node("webAddress"), skip = f.node("skipWebCheck");
  address.value = "https://album.home/";
  await address.dispatch("input");
  for (const [kind, text] of [["web_site_tls", /证书/], ["web_site_https", /HTTPS 首页/],
    ["browser_site_http", /错误状态/], ["browser_site_unreachable", /端口/], ["browser_site_busy", /稍后/]]) {
    f.error = kind;
    skip.checked = true;
    await f.node("addServiceForm").dispatch("submit");
    assert.equal(calls.at(-1)[2].check_web, true);
    assert.match(f.node("addServiceError").textContent, text);
    assert.equal(f.node("skipWebCheckOption").hidden, true);
  }
  f.error = "web_check_unsupported";
  await f.node("addServiceForm").dispatch("submit");
  assert.equal(f.node("skipWebCheckOption").hidden, false);
  assert.equal(skip.checked, false);
  assert.equal(f.run("newServicePayload().check_web"), true);
  await check(skip, true);
  assert.equal(f.run("newServicePayload().check_web"), undefined);
  address.value = "https://different.home/";
  await address.dispatch("input");
  assert.equal(f.node("skipWebCheckOption").hidden, true);
  assert.equal(skip.checked, false);
  await f.node("addServiceForm").dispatch("submit");
  assert.equal(calls.at(-1)[2].check_web, true);
  await check(skip, true);
  f.error = null;
  await f.node("addServiceForm").dispatch("submit");
  assert.equal(calls.at(-1)[2].target_host, "different.home");
  assert.equal("check_web" in calls.at(-1)[2], false);
  assert.equal(f.node("addServiceDialog").open, false);
  assert.equal(skip.checked, false);
});

test("skipping the origin check still requires fresh confirmation of pending purpose requests", async () => {
  const f = purposeFixture(), calls = captureSiteRequests(f);
  f.run('data.devices[0].purpose_request = {id:"request", target:"office"}; openServiceCreate()');
  f.node("newServiceProvider").value = "server";
  await f.node("newServiceProvider").dispatch("change");
  f.node("webAddress").value = "album.home";
  await check(f.node("newServiceRecipients").children[0].children[1], true);
  f.error = "web_check_unsupported";
  await f.node("addServiceForm").dispatch("submit");
  assert.equal(calls.length, 0);
  await f.node("confirmForm").dispatch("submit");
  assert.equal(calls[0][2].check_web, true);
  assert.deepEqual(calls[0][2].purpose_requests, { reader: "request" });
  assert.equal(f.node("confirmDialog").open, false);
  assert.equal(f.node("skipWebCheckOption").hidden, false);
  await check(f.node("skipWebCheck"), true);
  f.error = null;
  await f.node("addServiceForm").dispatch("submit");
  assert.match(f.node("confirmDescription").textContent, /取消.*用途申请/);
  assert.equal(calls.length, 1);
  await f.node("confirmForm").dispatch("submit");
  assert.equal(calls.length, 2);
  assert.equal("check_web" in calls[1][2], false);
  assert.deepEqual(calls[1][2].device_ids, ["reader"]);
});

test("enhanced publication sends a provider ID and only explicit recipients in one operation", async () => {
  const f = fixture();
  f.run(`data.settings.saved.connect_path = "enhanced";
    data.devices.push(
      {id:"host", name:"书房电脑", status:"active", can_publish:true, tunnel_ip:"10.66.66.4/32"},
      {id:"future", name:"新电脑", status:"pending"},
      {id:"cancelled", name:"已停用", status:"revoked"},
      {id:"broken", name:"异常", status:"active", can_publish:true, inconsistent:true});
    page = "services"; renderServices();`);
  assert.equal(f.node("pageTitle").textContent, "共享的应用");
  assert.equal(f.node("desktopMigration").hidden, false);
  await f.node("publishDesktop").click();
  assert.equal(f.node("newServiceType").value, "rdp");
  assert.equal(f.node("newServicePort").value, "3389");
  const providers = f.node("newServiceProvider");
  assert.deepEqual(providers.children.map((o) => o.value), ["", "server", "host", "custom"]);
  assert.throws(() => f.run("newServicePayload()"), /请选择/);
  providers.value = "host"; await providers.dispatch("change");
  assert.equal(f.node("newServiceName").value, "书房电脑 · 远程桌面");
  const recipients = f.node("newServiceRecipients").children.map((row) => row.children[1]);
  assert.deepEqual(recipients.map((n) => n.dataset.id), ["reader", "future"]);
  assert.ok(recipients.every((n) => !n.checked));
  assert.equal(f.node("newServiceSubmit").textContent, "仅添加");
  assert.equal(recipients[0].role, undefined);
  recipients[0].checked = true; await recipients[0].dispatch("change");
  assert.match(f.node("newServiceSelection").textContent, /已选 1 台.*添加时共享/);
  assert.equal(f.node("newServiceSubmit").textContent, "添加并共享");
  f.run("globalThis.calls = []; api = async (...args) => { calls.push(args); return {}; }");
  await f.node("addServiceForm").dispatch("submit");
  assert.deepEqual(JSON.parse(JSON.stringify(f.context.calls)), [["POST", "/api/services", {
    name: "书房电脑 · 远程桌面", target_port: 3389, port: 3389, proto: "tcp", device_ids: ["reader"], provider_device_id: "host"
  }]]);
  assert.match(f.node("msgText").textContent, /外出手机/);
  assert.equal(f.node("addServiceDialog").open, false);
});

test("direct mode has no peer providers, custom names survive and duplicate targets do not submit", async () => {
  const f = fixture();
  f.run('page = "services"; renderServices(); openServiceCreate()');
  assert.equal(f.node("appsNavLabel").textContent, "家里的应用");
  assert.equal(f.node("desktopMigration").hidden, true);
  const providers = f.node("newServiceProvider");
  assert.deepEqual(providers.children.map((o) => o.value), ["server", "custom"]);
  assert.throws(() => f.run("newServicePayload()"), /网址/);
  f.node("webAddress").value = "http://127.0.0.1:8080/";
  assert.equal(f.run("newServicePayload().target_host"), "127.0.0.1");
  f.node("newServiceName").value = "自定义名字";
  f.node("newServiceType").value = "rdp"; await f.node("newServiceType").dispatch("change");
  providers.value = "custom"; await providers.dispatch("change");
  assert.equal(f.node("newServiceHostField").hidden, false);
  f.node("newServiceHost").value = "192.0.2.30";
  assert.equal(f.node("newServiceName").value, "自定义名字");
  await f.node("addServiceForm").dispatch("submit");
  assert.match(f.node("addServiceError").textContent, /该应用已添加/);
  assert.equal(f.requests.length, 0);
});

test("a pasted web origin sets the launch scheme and destination without a silent port fallback", async () => {
  const f = fixture([]);
  f.run('data.devices=[]; data.grants=[]; openServiceCreate()');
  assert.equal(f.node("newServiceProviderField").hidden,true);
  assert.equal(f.node("newServiceSharing").hidden,true);
  for (const raw of ["", "file://test", "https://user@example.test", "http://test:0", "host:99999",
      "http://host/login", "http://host/?secret", "http://host/#top", "127.1", "http://127.0.0.1:8 0", "http://127.0.0.1:80@host"]) {
    f.node("webAddress").value=raw;
    await f.node("webAddress").dispatch("input");
    assert.equal(f.node("webTryOpen").disabled, true);
    assert.throws(()=>f.run("newServicePayload()"));
  }
  for (const [raw,host,target,entry] of [["http://127.0.0.1:8080/","127.0.0.1",8080,80],
    ["album.home:5300","album.home",5300,80], ["https://NAS:9443/","nas",9443,443],
    ["https://[::1]/","::1",443,443], ["example.test:8443","example.test",8443,443]]) {
    f.node("webAddress").value=raw;
    await f.node("webAddress").dispatch("input");
    const p = f.run("newServicePayload()");
    assert.deepEqual([p.target_host,p.target_port,p.port,p.proto,p.device_ids.length], [host,target,entry,"tcp",0]);
  }
  assert.equal(f.requests.length, 0);
  f.run("window.open=(...args)=>{globalThis.opened=args}");
  await f.node("webTryOpen").click();
  assert.deepEqual([...f.context.opened],["https://example.test:8443/","_blank","noopener,noreferrer"]);
});

test("peer web pages keep the actual target and open without a protocol prompt on either client", async () => {
  const f = purposeFixture();
  f.run("openServiceCreate()");
  f.node("newServiceProvider").value = "study";
  await f.node("newServiceProvider").dispatch("change");
  assert.match(f.node("newServicePortHint").textContent, /80.*8080.*443.*8443/);
  const port = f.node("newServicePort");
  for (const [target, entry] of [[80, 80], [443, 443], [8080, 80], [8443, 443]]) {
    port.value = String(target);
    await port.dispatch("input");
    const next = f.run("newServicePayload()");
    assert.equal(next.provider_device_id, "study");
    assert.equal(next.target_port, target);
    assert.equal(next.port, entry);
    assert.equal(next.http_compat, undefined);
    assert.equal(next.kind, undefined);
    assert.equal(f.node("newServiceHttp").disabled, entry === 443);
  }
  for (const target of [22, 3389, 5900, 5985, 5986, 8081]) {
    port.value = String(target);
    assert.throws(() => f.run("newServicePayload()"), /网页仅支持/);
  }
  assert.deepEqual(f.requests, []);
});

test("web compatibility previews the change and explains why encrypted addresses disable it", async () => {
  const f = fixture([]);
  f.run("openServiceCreate()");
  const address = f.node("webAddress"), box = f.node("newServiceHttp");
  address.value = "http://album.home/";
  await address.dispatch("input");
  box.checked = true;
  await box.dispatch("change");
  assert.match(f.node("newServiceHttpHint").textContent, /添加后/);
  assert.equal(f.run("newServicePayload().http_compat"), true);
  address.value = "https://album.home/";
  await address.dispatch("input");
  assert.equal(box.checked, false);
  assert.equal(box.disabled, true);
  assert.equal(box.dataset.blocked, "true");
  assert.match(f.node("newServiceHttpHint").textContent, /加密/);
  assert.equal(f.run("newServicePayload().http_compat"), undefined);
  address.value = "http://album.home/";
  await address.dispatch("input");
  assert.equal(box.disabled, false);
  assert.equal(box.checked, false);
  assert.equal(f.requests.length, 0);
});

test("advanced options remain drafts on a failed save and undo clears the unsaved label", async () => {
  const f = fixture([service({ port: 80, target_port: 8080, login_protect: null })]);
  f.run('openService("service-test")');
  const http = f.node("serviceHttp"), protection = f.node("serviceProtection");
  http.checked = true;
  await http.dispatch("change");
  assert.match(f.node("serviceHttpHint").textContent, /保存后/);
  assert.match(f.node("serviceDraftState").textContent, /尚未保存/);
  assert.match(f.node("serviceDone").textContent, /放弃/);
  protection.value = "on";
  await protection.dispatch("change");
  assert.match(f.node("serviceProtectionStatus").textContent, /保存后.*限制/);
  assert.equal(f.requests.length, 0);
  f.run('api = async () => { throw {kind: "not_found"} }');
  await f.node("serviceForm").dispatch("submit");
  assert.match(f.node("serviceError").textContent, /刷新/);
  assert.equal(http.checked, true);
  assert.equal(protection.value, "on");
  assert.equal(f.node("serviceSave").textContent, "保存高级设置");
  assert.equal(f.run("serviceTarget.http_compat"), false);
  protection.value = "auto"; await protection.dispatch("change");
  http.checked = false; await http.dispatch("change");
  assert.equal(f.node("serviceDraftState").textContent, "");
  assert.equal(f.node("serviceDone").textContent, "完成");
});

test("custom SSH and desktop destinations preserve their launch type and use only the published entry port", async () => {
  for (const [kind, target, entry] of [["ssh", 2222, 22], ["rdp", 3399, 3389], ["custom", 5001, 5001]]) {
    const f = fixture();
    f.run("openServiceCreate()");
    f.node("newServiceType").value = kind;
    await f.node("newServiceType").dispatch("change");
    f.node("newServiceName").value = "Custom";
    f.node("newServicePort").value = String(target);
    const payload = f.run("newServicePayload()");
    assert.equal(payload.target_port, target);
    assert.equal(payload.port, entry);
    f.context.fixtureServices[0] = service(payload);
    f.open();
    assert.equal(f.node("serviceConnectMethod").value, kind === "custom" ? "address" : kind);
    if (kind === "ssh") await f.username("operator");
    const output = f.node("serviceConnectOutput").value;
    assert.equal(output, kind === "ssh" ? 'ssh -l "operator" -p 22 10.66.67.2' : "10.66.67.2:" + entry);
  }
});

test("a live mode change never substitutes the management host for a selected provider", async () => {
  const f = fixture();
  f.run(`data.settings.saved.connect_path = "enhanced";
    data.devices.push({id:"provider", name:"工作电脑", status:"active", can_publish:true, tunnel_ip:"10.66.66.9/32"});
    openServiceCreate("rdp");`);
  const select = f.node("newServiceProvider");
  select.value = "provider";
  await select.dispatch("change");
  const recipient = f.node("newServiceRecipients").children[0].children[1];
  recipient.checked = true;
  await recipient.dispatch("change");
  f.run('renderDevices = renderFolderApps = renderClaims = renderSettings = renderTokens = renderAddAppHint = () => {}; applyLiveSync({type:"sync", connect_path:"direct"})');
  assert.equal(select.value, "");
  assert.equal(select.children.some((opt) => opt.value === "provider"), false);
  assert.equal(f.node("newServiceRecipients").children[0].children[1].checked, true);
  assert.match(f.node("addServiceError").textContent, /变化/);
  assert.throws(() => f.run("newServicePayload()"), /请选择/);
});

test("unassigned applications open recipient controls, with rollback on failed grants", async () => {
  const f = fixture();
  f.run("data.grants = []; renderServices()");
  const action = f.node("services").children[0].children[1].children[0];
  assert.equal(action.textContent, "选择设备");
  await action.click();
  assert.equal(f.node("serviceDialog").open, true);
  assert.equal(f.node("serviceConnectDialog").open, false);
  const control = f.node("serviceRecipients").children[0].children[1];
  const note = f.node("serviceRecipients").children[0].children[0].children[0];
  const original = note.textContent;
  assert.equal(control.role, "switch");
  assert.match(f.node("serviceGrantState").textContent, /立即生效/);
  assert.equal(control.checked, false);
  f.run('api = () => new Promise((_, reject) => { globalThis.rejectGrant = reject; })');
  control.checked = true;
  const pending = control.dispatch("change");
  assert.equal(control["aria-busy"], "true");
  assert.match(note.textContent, /正在授权/);
  f.context.rejectGrant({kind: "not_found"});
  await pending;
  assert.equal(control["aria-busy"], undefined);
  assert.equal(note.textContent, original);
  assert.equal(control.checked, false);
  assert.match(f.node("serviceGrantError").textContent, /刷新/);
  f.run("globalThis.calls = []; api = async (...args) => calls.push(args)");
  control.checked = true; await control.dispatch("change");
  control.checked = false; await control.dispatch("change");
  assert.deepEqual(JSON.parse(JSON.stringify(f.context.calls)), [
    ["PUT", "/api/grants/reader/service-test"], ["DELETE", "/api/grants/reader/service-test"]
  ]);
});

test("switching to direct mode pauses a peer provider and closes stale launch actions without discarding grants", () => {
  const f = fixture([service({target_host:"10.66.66.9", target_port:22})]);
  f.run(`data.devices.push({id:"host", name:"书房电脑", status:"active", can_publish:true, tunnel_ip:"10.66.66.9/32"});
    data.settings.saved.connect_path = "enhanced"; renderServices();`);
  f.open();
  assert.equal(f.node("serviceConnectDialog").open, true);
  f.run('data.settings.saved.connect_path = "direct"; renderServices(); refreshServiceConnection()');
  assert.equal(f.node("serviceConnectDialog").open, false);
  assert.equal(f.run("data.grants.length"), 1);
  assert.match(f.run("servicePaused(data.services[0])"), /已暂停/);
  f.run('data.settings.saved.connect_path = "enhanced"; renderServices()');
  f.open();
  assert.equal(f.node("serviceConnectMethod").value, "ssh");
  f.run('delete data.devices[1].can_publish; renderServices(); refreshServiceConnection()');
  assert.equal(f.node("serviceConnectDialog").open, false);
  assert.equal(f.run("servicePaused(data.services[0])"), "提供设备未就绪");
  assert.equal(f.run("data.grants.length"), 1);
});

test("kept grant switches follow newer snapshots, even if an earlier request fails", async () => {
  for (const byDevice of [false, true]) {
    const f = fixture();
    const render = byDevice ? "renderDeviceDetail()" : "renderServiceRecipients()";
    f.run(byDevice ? 'openDevice("reader")' : 'openService("service-test")');
    const box = f.node(byDevice ? "grants" : "serviceRecipients");
    const input = box.children[0].children[1];
    f.run('api = () => new Promise((_, reject) => { globalThis.rejectGrant = reject; })');
    const saving = check(input, false);
    assert.equal(input["aria-busy"], "true");
    f.run('data.grants = []; data.devices[0] = {...data.devices[0], purpose_request:{id:"new",target:"office"}}; ' + render);
    assert.equal(box.children[0].children[1], input);
    f.context.rejectGrant({ kind: "network" });
    await saving;
    assert.equal(input.checked, false);
    assert.equal(input["aria-busy"], undefined);
    assert.equal(box.children[0].children[0].children[0].role, undefined);
    f.run('api = () => { throw Error("must ask before cancelling a pending request"); }');
    await check(input, true);
    assert.equal(f.node("confirmDialog").open, true);
    assert.equal(input.checked, false);
    f.run('data.services[0] = {...data.services[0], approval_key:"another-target"}; ' + render);
    assert.notEqual(box.children[0].children[1], input);
  }
});

test("invitations start with no grants unless explicitly opened for one app", () => {
  const f = fixture([service(),service({id:"another",name:"Another"})]);
  f.run("renderAddGrants()");
  assert.deepEqual(f.node("addGrants").children.map((row) => row.children[1].checked), [false, false]);
  f.run('renderAddGrants("another")');
  assert.deepEqual(f.node("addGrants").children.map((row) => row.children[1].checked), [false, true]);
  assert.match(f.node("inviteSelection").textContent, /已选 1 个.*邀请/);
  assert.equal(f.node("addGrants").children[0].children[1].role, undefined);
});

function grantMaster(box) {
  const label = box.previousElementSibling;
  assert.equal(label.className, "group-check");
  const [master, text] = label.children;
  assert.equal(master.type, "checkbox");
  assert.equal(master["aria-controls"], box.id);
  assert.match(text.textContent, /全选/);
  return master;
}

async function check(input, checked) {
  input.checked = checked;
  await input.dispatch("change");
}

test("invitation select-all reflects preselection, individual edits and a changed app roster", async () => {
  const f = fixture([service(), service({id:"another", name:"Another"})]);
  f.run('openAddDevice("another")');
  const box = f.node("addGrants");
  const master = grantMaster(box);
  const [first, second] = box.querySelectorAll("input[type=checkbox]");
  assert.equal(master.indeterminate, true);
  await check(first, true);
  assert.deepEqual([master.checked, master.indeterminate], [true, false]);
  await check(master, false);
  assert.deepEqual([first.checked, second.checked, master.indeterminate], [false, false, false]);
  assert.equal(f.node("inviteSelection").textContent, "可稍后分配");
  await check(second, true);
  assert.deepEqual([master.checked, master.indeterminate], [false, true]);
  await check(master, true);
  assert.match(f.node("inviteSelection").textContent, /已选 2 个/);
  f.run("renderServices()");
  assert.equal(grantMaster(box).checked, true);
  f.run('data.services.push({...data.services[0], id:"late"}); renderServices()');
  assert.equal(grantMaster(box).checked, false);
  assert.ok(box.querySelectorAll("input[type=checkbox]").every((input) => !input.checked));
  assert.match(f.node("nameError").textContent, /重新选择/);
  f.run("data.services.length = 1; renderServices()");
  assert.equal(box.previousElementSibling, undefined);
  f.run("data.services = []; renderServices()");
  assert.equal(box.previousElementSibling, undefined);
  assert.deepEqual(f.requests, []);
});

function purposeFixture() {
  const f = fixture([service({ name: "家庭网页", approval_key: "home-app" }), service({
    id: "peer", name: "书房桌面", provider_ip: "10.66.66.9", target_host: "10.66.66.9", approval_key: "peer-app"
  }), service({ id: "private", kind: "folder" })]);
  f.run(`data.settings.saved.connect_path = "enhanced";
    data.devices[0].purpose = "home";
    data.devices.push({ id: "study", name: "书房电脑", purpose: "office", status: "active",
      tunnel_ip: "10.66.66.9/32", can_publish: true });
    globalThis.calls = [];
    api = async (...args) => { calls.push(args); return {id:"created", ...args[2]}; };`);
  return f;
}

function sharesFixture() {
  const f = purposeFixture();
  f.run(`data.share_requests = [{id:"request", device_id:"study", name:"测试", kind:"web", port:8080}];
    data.devices.push(...["a","b"].map(id => ({id,name:id,purpose:"office",status:"active"})),
      {id:"pending",purpose:"office",status:"active",purpose_request:{id:"pending",target:"home"}},
      {id:"invited",purpose:"office",status:"pending"},
      {id:"broken",purpose:"home",status:"active",inconsistent:true},
      {id:"revoked",purpose:"home",status:"revoked"});
    renderServices();`);
  return f;
}

test("device shares require explicit eligible recipients, never the provider or pending transfers", async () => {
  const f = sharesFixture();
  assert.equal(f.node("shareNotice").hidden, false);
  const review = f.node("shareRequests").children[0].children[1].children[0];
  await review.click();
  const box = f.node("shareRecipients"), submit = f.node("confirmSubmit");
  assert.equal(submit.disabled, true);
  const inputs = box.querySelectorAll("input[type=checkbox]");
  assert.deepEqual(inputs.map(i => i.dataset.id), ["reader","a","b"]);
  assert.match(box.children[0].children[0].children[0].textContent, /连回家里/);
  assert.equal(inputs.some(i => i.checked), false);
  grantMaster(box).checked = true;
  await grantMaster(box).dispatch("change");
  assert.equal(submit.disabled, false);
  inputs[1].checked = false;
  await inputs[1].dispatch("change");
  assert.equal(grantMaster(box).indeterminate, true);
  await f.node("confirmForm").dispatch("submit");
  assert.deepEqual(JSON.parse(JSON.stringify(f.context.calls)), [
    ["POST","/api/share-requests/request/decision",{decision:"approve",device_ids:["reader","b"]}]]);
});

test("a phone on home can receive a shared webpage without changing its purpose", async () => {
  const f = sharesFixture();
  f.run('data.devices = data.devices.slice(0,2); reviewShare(data.share_requests[0], true)');
  const inputs = f.node("shareRecipients").querySelectorAll("input[type=checkbox]");
  assert.deepEqual(inputs.map(i => i.dataset.id), ["reader"]);
  assert.equal(f.node("confirmSubmit").disabled, true);
  await check(inputs[0], true);
  assert.equal(f.node("confirmSubmit").disabled, false);
  await f.node("confirmForm").dispatch("submit");
  assert.deepEqual(JSON.parse(JSON.stringify(f.context.calls)), [
    ["POST","/api/share-requests/request/decision",{decision:"approve",device_ids:["reader"]}]]);
  assert.equal(f.run("data.devices[0].purpose"), "home");
});

test("a provider that loses sharing rights cannot share even with a selected home device", async () => {
  for (const [change, hint] of [
    ['data.devices[1].purpose = "home"', /提供.*访问与共享.*接收设备无需切换/],
    ['data.settings.saved.connect_path = "direct"', /开启增强模式/],
    ['data.devices[1].purpose_request = {id:"r",target:"home"}', /提供方的用途申请/],
    ['data.devices[1].can_publish = false', /书房电脑.*连上懒狼/]
  ]) {
    const f = sharesFixture();
    f.run('reviewShare(data.share_requests[0], true)');
    await check(f.node("shareRecipients").querySelectorAll("input[type=checkbox]")[0], true);
    f.run(change);
    await f.node("confirmForm").dispatch("submit");
    assert.equal(f.node("confirmSubmit").disabled, true);
    assert.match(f.node("confirmError").textContent, hint);
    assert.equal(f.context.calls.length, 0);
  }
});

test("no recipients prompts inviting a device or resolving an existing request, never changing the phone purpose", () => {
  for (const [devices, hint] of [['["study"]', /邀请另一台设备/], ['["study","pending"]', /处理接收设备的用途申请/]]) {
    const f = sharesFixture();
    f.run(`data.devices = data.devices.filter(d => ${devices}.includes(d.id)); reviewShare(data.share_requests[0], true)`);
    assert.equal(f.node("confirmSubmit").disabled, true);
    assert.match(f.node("confirmError").textContent, hint);
    assert.equal(f.context.calls.length, 0);
  }
});

test("recipient changes and withdrawn shares invalidate open approvals, folder decisions cannot inherit devices", async () => {
  const f = sharesFixture();
  f.run("reviewShare(data.share_requests[0], true)");
  const input = f.node("shareRecipients").querySelectorAll("input[type=checkbox]")[0];
  input.checked = true;
  await input.dispatch("change");
  f.run('data.devices.find(d => d.id === "a").purpose = "home"');
  await f.node("confirmForm").dispatch("submit");
  assert.equal(f.node("confirmSubmit").disabled, true);
  f.run("data.share_requests = []; renderServices()");
  await f.node("confirmForm").dispatch("submit");
  assert.equal(f.node("shareNotice").hidden, true);
  assert.equal(f.context.calls.length, 0);
  f.node("confirmDialog").close();
  f.run('data.share_requests = [{id:"folder",name:"私人文件",device_id:"study",kind:"folder",root:"D:/Shared"}];reviewShare(data.share_requests[0], true)');
  assert.equal(f.node("shareReview").hidden, true);
  assert.match(f.node("confirmDescription").textContent, /D:.*Shared.*\n.*助手.*删除/);
  await f.node("confirmForm").dispatch("submit");
  assert.deepEqual(JSON.parse(JSON.stringify(f.context.calls[0][2])), {decision:"approve",device_ids:[]});
  f.run("reviewShare(data.share_requests[0], false)");
  await f.node("confirmForm").dispatch("submit");
  assert.deepEqual(JSON.parse(JSON.stringify(f.context.calls[1][2])), {decision:"reject",device_ids:[]});
});

test("sharing selects only current eligible recipients and rechecks pending requests before saving", async () => {
  const f = purposeFixture();
  f.run(`data.devices[0].purpose_request = {id:"req", target:"office"};
    data.devices.push({id:"broken", name:"异常", status:"active", inconsistent:true});
    openServiceCreate()`);
  f.node("newServiceProvider").value = "server";
  await f.node("newServiceProvider").dispatch("change");
  f.node("webAddress").value = "http://127.0.0.1:8080";
  const box = f.node("newServiceRecipients");
  const master = grantMaster(box);
  f.run("setBusy(true)");
  assert.equal(master.disabled, true);
  f.run("data.status.storage_uncertain = true; setBusy(false)");
  assert.equal(master.disabled, true);
  f.run("data.status.storage_uncertain = false; setBusy(false)");
  assert.equal(master.disabled, false);
  await check(master, true);
  assert.match(f.node("newServiceSelection").textContent, /已选 2 台.*需确认/);
  assert.equal(f.node("newServiceSubmit").textContent, "添加并共享");
  f.run('data.devices.push({id:"late", name:"后来加入", status:"active"}); refreshProviders()');
  assert.equal(grantMaster(box).indeterminate, true);
  assert.deepEqual([...f.run("newServicePayload().device_ids")], ["reader", "study"]);
  await f.node("addServiceForm").dispatch("submit");
  assert.equal(f.context.calls.length, 0);
  assert.match(f.node("confirmDescription").textContent, /外出手机.*用途申请/);
  f.run('data.devices[0].purpose_request.id = "replacement"');
  await f.node("confirmForm").dispatch("submit");
  assert.match(f.node("confirmError").textContent, /已变化/);
  assert.equal(f.context.calls.length, 0);
});

test("invitations bind the chosen purpose before assigning explicitly selected apps", async () => {
  for (const purpose of ["home", "office"]) {
    const f = purposeFixture();
    f.run('openAddDevice()');
    const picker = f.node("invitePurpose");
    assert.equal(f.node("purposeField").hidden, false);
    assert.equal(picker.value, "home");
    assert.equal(f.node("addGrants").children.length, 2);
    assert.match(f.node("addDeviceHint").textContent, /其他电脑/);
    await check(f.node("addGrants").children[1].children[1], true);
    picker.value = "office";
    await picker.dispatch("change");
    assert.equal(f.node("addGrants").children.length, 2);
    assert.match(f.node("addDeviceHint").textContent, /申请分享/);
    if (purpose === "home") {
      picker.value = "home";
      await picker.dispatch("change");
      assert.equal(f.node("addGrants").children.length, 2);
    }
    assert.deepEqual([...f.run('checkedLimitIDs("addGrants")')], ["peer"]);
    f.node("devName").value = "手机";
    await f.node("nameForm").dispatch("submit");
    assert.deepEqual(JSON.parse(JSON.stringify(f.context.calls)), [
      ["POST", "/api/devices", { name: "手机", purpose }],
      ["PUT", "/api/grants/created/peer"],
      ["POST", "/api/devices/created/claims", { kind: "link" }]
    ]);
    assert.match(f.node("claimEyebrow").textContent, purpose === "home" ? /连回家里/ : /访问与共享/);
  }
});

test("leaving a pending invitation or rename cannot reopen a dialog on another page", async () => {
  for (const stage of ["create", "claim", "rename"]) {
    const f = purposeFixture();
    f.run(stage === "rename" ? "openName(data.devices[0])" : "openAddDevice()");
    f.node("devName").value = "测试电脑";
    f.context.stage = stage;
    f.run(`
      const original = api;
      api = async (...args) => {
        const reply = await original(...args);
        if ((stage === "claim") === args[1].endsWith("/claims")) {
          await new Promise(resolve => globalThis.resume = resolve);
        }
        return reply;
      };
    `);
    const request = f.node("nameForm").dispatch("submit");
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(typeof f.context.resume, "function");
    f.node("nameDialog").close();
    f.run('selectPage("services")');
    f.context.resume();
    await request;
    assert.equal(f.run("page"), "services");
    assert.equal(f.node("claimDialog").open, false);
    assert.equal(f.node("deviceDialog").open, false);
    assert.equal(f.run("wizardCreated"), null);
    assert.equal(f.context.calls.some(([, path]) => path.endsWith("/claims")), stage === "claim");
  }
});

test("direct mode stops office invitations including pending devices without changing purpose or grants", async () => {
  const f = purposeFixture();
  f.run('openAddDevice("peer")');
  assert.equal(f.node("invitePurpose").value, "home");
  assert.equal(f.node("addGrants").children[1].children[1].checked, true);
  f.node("invitePurpose").value = "office";
  await f.node("invitePurpose").dispatch("change");
  f.node("connectPath").value = "direct";
  f.run("updateSettingsFeedback()");
  assert.match(f.node("directImpact").textContent, /暂停.*书房桌面.*访问与共享/);
  f.run('data.settings.saved.connect_path = "direct"; renderServices()');
  f.node("devName").value = "新手机";
  await f.node("nameForm").dispatch("submit");
  assert.equal(f.context.calls.length, 0);
  f.node("nameDialog").close();
  f.run('openAddDevice()');
  assert.equal(f.node("purposeField").hidden, true);
  assert.equal(f.node("invitePurpose").value, "home");
  assert.deepEqual(f.node("addGrants").children.map((row) => row.children[1].dataset.id), ["service-test"]);
  f.node("nameDialog").close();
  f.run('data.devices[1].status = "pending"; openDevice("study"); generateLink(currentDevice())');
  assert.equal(f.node("deviceWireGuardBlock").hidden, true);
  assert.equal(f.node("deviceClaimActions").hidden, true);
  assert.equal(f.node("pausedInvite").hidden, false);
  assert.equal(f.run("currentDevice().purpose"), "office");
  assert.equal(f.run("data.grants.length"), 1);
  assert.equal(f.context.calls.length, 0);
});

test("home devices can receive peer apps but cannot publish, legacy devices remain distinguishable", async () => {
  const f = purposeFixture();
  f.run(`data.devices[0].can_publish = true;
    data.devices.push({id:"legacy", name:"旧电脑", status:"active", can_publish:true});
    openDevice("reader");`);
  assert.deepEqual(f.node("grants").children.map((row) => row.children[1].checked), [true, false]);
  assert.equal(f.node("purposeRequest").hidden, true);
  f.node("deviceDialog").close();
  f.run('openDevice("legacy")');
  assert.match(f.node("devicePurpose").textContent, /原有连接/);
  assert.equal(f.node("grants").children.length, 2);
  f.node("deviceDialog").close();
  f.run('openServiceCreate("rdp")');
  const provider = f.node("newServiceProvider");
  assert.deepEqual(provider.children.map((o) => o.value), ["", "server", "study", "legacy", "custom"]);
  provider.value = "study";
  await provider.dispatch("change");
  assert.deepEqual(f.node("newServiceRecipients").children.map((row) => row.children[1].dataset.id), ["reader", "legacy"]);
  f.node("addServiceDialog").close();
  f.run('openService("peer")');
  assert.deepEqual(f.node("serviceRecipients").children.map((row) => row.children[1].dataset.id), ["reader", "legacy"]);
  assert.equal(f.context.calls.length, 0);
});

function openRequest(f) {
  f.run(`data.devices[0].purpose_request = {id:"req", target:"office", expires_at:"2100-01-02T00:00:00Z"};
    renderDevices(); openDevice("reader");`);
  assert.equal(f.node("purposeRequest").hidden, false);
  assert.match(f.node("requestTitle").textContent, /访问与共享/);
  assert.match(f.node("devicePurpose").textContent, /连回家里/);
}

test("approval preserves eligible grants by default, lists changes, and only sends checked IDs", async () => {
  const f = purposeFixture();
  openRequest(f);
  await f.node("reviewPurpose").click();
  assert.equal(f.node("confirmDialog").open, true);
  assert.equal(f.node("purposeReview").hidden, false);
  assert.deepEqual(f.node("purposeGrants").children.map((row) => row.children[1].checked), [true, false]);
  assert.equal(f.node("purposeChanges").children[0].textContent, "将保留 · 家庭网页");
  await check(f.node("purposeGrants").children[0].children[1], false);
  assert.match(f.node("confirmSubmit").textContent, /不分配应用/);
  const peer = f.node("purposeGrants").children[1].children[1];
  peer.checked = true;
  await peer.dispatch("change");
  assert.deepEqual(f.node("purposeChanges").children.map((child) => child.textContent), ["将失去 · 家庭网页", "将新增 · 书房桌面"]);
  assert.equal(f.context.calls.length, 0);
  await f.node("confirmForm").dispatch("submit");
  assert.deepEqual(JSON.parse(JSON.stringify(f.context.calls)), [
    ["POST", "/api/devices/reader/purpose-decision", { request_id: "req", decision: "approve", service_ids: ["peer"], service_keys: ["peer-app"] }]
  ]);
  assert.equal(f.node("purposeReview").hidden, true);
  assert.equal(f.node("purposeGrants").children.length, 0);
});

test("returning to home retains incoming peer access while stopping only this PC's publications", async () => {
  const f = purposeFixture();
  f.run(`data.devices[1].purpose_request = {id:"q", target:"home"};
    data.devices.push({id:"other", name:"另一台电脑", purpose:"office", status:"active",
      tunnel_ip:"10.66.66.10/32", can_publish:true});
    data.services.push({...data.services[1], id:"incoming", name:"另一台电脑的网页",
      provider_ip:"10.66.66.10", target_host:"10.66.66.10", approval_key:"incoming-key"});
    data.grants.push({device_id:"study", service_id:"incoming"});
    openDevice("study")`);
  await f.node("reviewPurpose").click();
  assert.equal(f.node("outgoingApps").children.length, 1);
  assert.equal(f.node("outgoingApps").children[0].children[0].textContent, "书房桌面");
  assert.deepEqual([...f.run('checkedLimitIDs("purposeGrants")')], ["incoming"]);
  assert.equal(f.node("purposeChanges").children[0].textContent, "将保留 · 另一台电脑的网页");
  await f.node("confirmForm").dispatch("submit");
  assert.deepEqual(JSON.parse(JSON.stringify(f.context.calls)), [["POST", "/api/devices/study/purpose-decision", {
    request_id:"q", decision:"approve", service_ids:["incoming"], service_keys:["incoming-key"],
    stop_sharing:[{service_id:"peer", approval_key:"peer-app", recipients:{}}]
  }]]);
});

test("home approval keeps an existing paused peer grant without newly assigning other paused apps", async () => {
  for (const [mode, reason] of [["direct", /已暂停.*增强模式/], ["enhanced", /未就绪/]]) {
    const f = purposeFixture();
    f.run(`data.settings.saved.connect_path = "${mode}";
      data.devices[0].purpose = "office";
      data.devices[0].purpose_request = {id:"q",target:"home"};
      data.devices[1].can_publish = false;
      data.services.push({...data.services[1], id:"other", name:"书房网页", target_port:80});
      data.grants = [{device_id:"reader", service_id:"peer"}];
      openDevice("reader")`);
    await f.node("reviewPurpose").click();
    const choices = f.node("purposeGrants").children;
    assert.deepEqual(choices.map(row => row.children[1].dataset.id), ["service-test", "peer"]);
    assert.deepEqual(choices.map(row => row.children[1].checked), [false, true]);
    assert.match(choices[1].children[0].children[0].textContent, reason);
    assert.deepEqual([...f.run("availableApps().map(s => s.id)")], ["service-test"]);
    await f.node("confirmForm").dispatch("submit");
    assert.deepEqual(JSON.parse(JSON.stringify(f.context.calls)), [["POST", "/api/devices/reader/purpose-decision", {
      request_id:"q", decision:"approve", service_ids:["peer"], service_keys:["peer-app"]
    }]]);
  }
});

test("selected service IDs remain paired with the reviewed keys and incomplete snapshots fail closed", async () => {
  for (const missing of [false, true]) {
    const f = purposeFixture();
    if (missing) f.run("delete data.services[1].approval_key");
    openRequest(f);
    await f.node("reviewPurpose").click();
    for (const row of f.node("purposeGrants").children.slice().reverse()) {
      const input = row.children[1];
      input.checked = true;
      await input.dispatch("change");
    }
    await f.node("confirmForm").dispatch("submit");
    if (missing) {
      assert.equal(f.context.calls.length, 0);
      assert.match(f.node("confirmError").textContent, /无法确认/);
    } else {
      const body = f.context.calls[0][2];
      assert.deepEqual([...body.service_ids], ["service-test", "peer"]);
      assert.deepEqual([...body.service_keys], ["home-app", "peer-app"]);
    }
  }
});

test("the next request expiry uses server time and removes pending actions without fetching", async () => {
  const f = fixture();
  let elapsed = 100;
  f.context.AbortController = AbortController;
  f.context.performance = { now: () => elapsed };
  f.context.fetch = async () => ({
    ok: true, status: 200, headers: { get: () => "Fri, 01 Jan 2016 00:00:00 GMT" }, json: async () => []
  });
  await f.run('api("GET", "/api/devices")');
  f.run(`data.settings.saved.connect_path = "enhanced";
    data.devices[0].purpose_request = {id:"older", target:"office", expires_at:"2016-01-01T00:00:01Z"};
    renderDevices(); openDevice("reader");`);
  assert.equal(f.node("purposeRequest").hidden, false);
  assert.equal(f.node("devices").children[0].children[1].children[0].textContent, "用途待审批");
  f.context.fetch = async () => { assert.fail("expiry must not fetch"); };
  elapsed += 1001;
  // No timer: the next render checks the pending request against server time.
  f.run(`renderDevices(); openDevice("reader");`);
  assert.equal(f.node("purposeRequest").hidden, true);
  assert.equal(f.node("devices").children[0].children[1].children[0].textContent, "管理");
  assert.equal(f.run("data.grants.length"), 1);
});

test("empty approval and rejection both require confirmation and cannot inherit old selections", async () => {
  for (const decision of ["approve", "reject"]) {
    const f = purposeFixture();
    f.run("data.grants = []");
    openRequest(f);
    await f.node("reviewPurpose").click();
    f.node("purposeGrants").children[0].children[1].checked = true;
    f.node("confirmDialog").close();
    f.run('openDevice("reader")');
    await f.node(decision === "approve" ? "reviewPurpose" : "rejectPurpose").click();
    assert.equal(f.node("purposeReview").hidden, decision === "reject");
    assert.equal(f.context.calls.length, 0);
    await f.node("confirmForm").dispatch("submit");
    assert.deepEqual(JSON.parse(JSON.stringify(f.context.calls)), [
      ["POST", "/api/devices/reader/purpose-decision", { request_id: "req", decision, service_ids: [] }]
    ]);
  }
});

test("stale approvals and changes that would orphan a published app are blocked", async () => {
  for (const change of [
      'devices: [{ ...data.devices[0], purpose_request: {id: "new", target: "office"} }, data.devices[1]]',
      'devices: [{ ...data.devices[0], purpose_request: null }, data.devices[1]]',
      'devices: [{ ...data.devices[0], status: "revoked" }, data.devices[1]]',
      'services: data.services.map((s) => ({ ...s, approval_key: "changed" }))',
      'grants: []', 'connect_path: "direct"', 'services: data.services.slice(0, 1)']) {
    const f = purposeFixture();
    openRequest(f);
    await f.node("reviewPurpose").click();
    f.run(`renderFolderApps = renderClaims = renderSettings = renderTokens = renderAddAppHint = () => {};
      applyLiveSync({ type: "sync", revision: 3, ${change} });`);
    await f.node("confirmForm").dispatch("submit");
    assert.equal(f.context.calls.length, 0);
    assert.match(f.node("confirmError").textContent, /已变化/);
  }
  const f = purposeFixture();
  f.run('data.devices[1].purpose_request = {id:"q", target:"home"}; openDevice("study")');
  f.run("setBusy(true); setBusy(false)");
  assert.equal(f.node("reviewPurpose").hidden, false);
  assert.equal(f.node("reviewPurpose").disabled, false);
  assert.match(f.node("requestDetail").textContent, /批准后才会停止.*共享/);
  assert.equal(f.node("purposeProviders").children[0].children[0].textContent, "书房桌面");
  await f.node("reviewPurpose").click();
  assert.equal(f.node("outgoingReview").hidden, false);
  assert.equal(f.context.calls.length, 0);
  f.node("confirmDialog").close();
  await f.node("rejectPurpose").click();
  assert.equal(f.node("confirmDialog").open, true);
});

test("home review confirms every publication and recipient before a single admin decision", async () => {
  const f = purposeFixture();
  f.run(`data.devices[1].purpose_request = {id:"q", target:"home"};
    data.services.push({...data.services[1], id:"second", name:"本机网页"});
    openDevice("study")`);
  assert.equal(f.node("purposeProviders").children.length, 2);
  await f.node("reviewPurpose").click();
  assert.equal(f.node("outgoingApps").children.length, 2);
  assert.match(f.node("confirmSubmit").textContent, /停止共享并批准/);
  assert.equal(f.context.calls.length, 0);
  f.run('data.grants.push({device_id:"reader",service_id:"peer"})');
  await f.node("confirmForm").dispatch("submit");
  assert.match(f.node("confirmError").textContent, /已变化/);
  assert.equal(f.context.calls.length, 0);
  f.node("confirmDialog").close();
  assert.equal(f.node("deviceDialog").open, true);
  f.run('renderDeviceDetail()');
  await f.node("reviewPurpose").click();
  assert.match(f.node("outgoingApps").children[0].children[1].textContent, /外出手机/);
  await f.node("confirmForm").dispatch("submit");
  assert.deepEqual(JSON.parse(JSON.stringify(f.context.calls)), [["POST", "/api/devices/study/purpose-decision", {
    request_id:"q",decision:"approve", service_ids:[],stop_sharing:[
      {service_id:"peer",approval_key:"peer-app",recipients:{reader:{name:"外出手机",status:"active",request_id:""}}},
      {service_id:"second",approval_key:"peer-app",recipients:{}}
    ]
  }]]);
});

test("window support comes from the viewer, never names, connection state, or invitation purpose", async () => {
  for (const kind of ["browser", "browser_dynamic", "dashboard"]) {
    const f = purposeFixture();
    f.run(`data.status.browser_available = true;
      Object.assign(data.devices[0], {name:"Office PC", online:false, browser_capability:"dashboard"});
      data.services.push({...data.services[0],kind:"${kind}",id:"window",name:"书架",approval_key:"window-key"});
      data.grants.push({device_id:"reader",service_id:"window"})`);
    openRequest(f);
    const summary = () => f.node("devices").children[0].children[0].children[1].children[1].textContent;
    assert.match(summary(), /已授权 2 个应用/);
    assert.doesNotMatch(summary(), /安卓|旧授权/);
    await f.node("reviewPurpose").click();
    const rows = f.node("purposeGrants").children;
    const label = { browser: /静态网页/, browser_dynamic: /动态网页/, dashboard: /只读看板/ };
    assert.match(rows.at(-1).children[0].children[0].textContent, label[kind]);
    assert.doesNotMatch(rows[0].children[0].children[0].textContent, /安卓/);
    f.node("keepCurrent").onclick();
    assert.equal(f.node("purposeSelection").textContent, "已选 2 个应用");
    assert.equal(f.context.calls.length, 0);
    f.run('data.grants = data.grants.filter(g => g.service_id === "window"); renderDevices()');
    assert.match(summary(), /已授权 1 个应用/);
  }
});

test("legacy window grants allow removal only, with the same reason on device and application screens", async () => {
  for (const byDevice of [true, false]) {
    const f = purposeFixture();
    f.run(`data.status.browser_available = true;
      data.devices[0].browser_capability = "unsupported";
      data.services.push({...data.services[0], id:"window", name:"书架", kind:"browser_dynamic"});
      data.grants.push({device_id:"reader",service_id:"window"});
      renderDevices(); renderServices();`);
    const summary = f.node("devices").children[0].children[0].children[1].children[1].textContent;
    assert.match(summary, /已授权 1 个应用.*旧授权/);
    const row = f.node("services").children.at(-1);
    const labels = row.children[0].children[1].children[1].children.map((item) => item.textContent).join(" ");
    assert.match(labels, /1 个旧授权/);
    assert.doesNotMatch(labels, /已共享|安卓/);
    assert.deepEqual(row.children[1].children.map((b) => b.textContent), ["管理"]);
    f.run(byDevice ? 'openDevice("reader")' : 'openService("window")');
    const list = f.node(byDevice ? "grants" : "serviceRecipients");
    assert.equal(list.querySelectorAll("input[type=checkbox]").length, byDevice ? 2 : 0);
    const legacy = list.children.find((r) => r.children[1]?.textContent === "收回授权");
    assert.match(legacy.children[0].children[0].textContent, /旧授权.*不支持/);
    assert.equal(f.context.calls.length, 0);
    await legacy.children[1].click();
    assert.deepEqual(JSON.parse(JSON.stringify(f.context.calls)), [["DELETE", "/api/grants/reader/window"]]);
  }
});

test("only explicit dashboard support permits a board, and newer viewers still open legacy windows", () => {
  const f = fixture([]);
  for (const [level, allowed] of [
    ["static", ["browser"]], ["dynamic", ["browser", "browser_dynamic"]],
    ["dashboard", ["browser", "browser_dynamic", "dashboard"]],
    ["unsupported", []], ["unknown", []], ["future", []]
  ]) {
    for (const kind of ["browser", "browser_dynamic", "dashboard"]) {
      const reason = f.run(`browserRestriction({status:"active", browser_capability:"${level}"}, {kind:"${kind}"})`);
      assert.equal(!reason, allowed.includes(kind), level + " with " + kind);
      if (kind === "dashboard" && ["static", "dynamic"].includes(level)) assert.match(reason, /看板.*更新/);
    }
  }
  assert.match(f.run('failureText({kind:"dashboard_required"})'), /更新.*看板/);
});

test("dashboard drafts select only supported viewers and recheck changing capabilities", async () => {
  const f = purposeFixture();
  f.run(`data.status.browser_available = true;
    data.devices[0].browser_capability = "dashboard";
    data.devices[1].browser_capability = "dashboard";
    data.devices.push({id:"old",name:"手机",status:"active"},
      {id:"pending", name:"待领取", status:"pending", browser_capability:"dashboard"},
      {id:"legacy", name:"旧版", status:"active", browser_capability:"dynamic"},
      {id:"unsupported", name:"安卓", status:"active", browser_capability:"unsupported"});
    openServiceCreate();`);
  f.node("newServiceType").value = "dashboard";
  await f.node("newServiceType").dispatch("change");
  f.node("browserSite").value = "127.0.0.1:2099";
  const list = f.node("newServiceRecipients");
  const ids = () => list.querySelectorAll("input[type=checkbox]").map((input) => input.dataset.id);
  assert.deepEqual(ids(), ["reader","study"]);
  await check(grantMaster(list), true);
  assert.deepEqual([...f.run("newServicePayload().device_ids")], ["reader","study"]);
  f.run('data.devices[0].browser_capability = "dynamic"; refreshProviders()');
  assert.equal(list.previousElementSibling, undefined);
  assert.deepEqual(ids(), ["study"]);
  assert.match(f.node("windowRecipientsHint").textContent, /取消勾选/);
  assert.deepEqual([...f.run("newServicePayload().device_ids")], ["study"]);
  f.run('data.devices[1].browser_capability = "unknown"');
  assert.throws(() => f.run("newServicePayload()"), /核对/);
  f.run("refreshProviders()");
  assert.deepEqual(ids(), []);
  assert.equal(f.node("newServiceSharing").hidden, true);
  assert.equal(f.node("windowRecipientsHint").hidden, false);
  assert.deepEqual([...f.run("newServicePayload().device_ids")], []);
  f.run('data.devices[2].browser_capability = "dashboard"; refreshProviders()');
  assert.deepEqual(ids(), ["old"]);
  assert.equal(list.children[0].children[1].checked, false);
  assert.deepEqual(f.requests, []);
});

test("switching between read-only and interactive grants requires a fresh selection", async () => {
  const f = fixture([]);
  f.run('data.status.browser_available=true; data.devices[0].browser_capability="dashboard"; openServiceCreate()');
  const type = f.node("newServiceType"), box = f.node("newServiceRecipients");
  f.node("webAddress").value = "http://127.0.0.1:8080/";
  await check(box.children[0].children[1], true);
  type.value = "dashboard";
  await type.dispatch("change");
  f.node("browserSite").value = "127.0.0.1:8080";
  assert.deepEqual([...f.run("newServicePayload().device_ids")], []);
  await check(box.children[0].children[1], true);
  assert.deepEqual([...f.run("newServicePayload().device_ids")], ["reader"]);
  type.value = "web";
  await type.dispatch("change");
  assert.deepEqual([...f.run("newServicePayload().device_ids")], []);
  assert.equal(f.run("newServicePayload().kind"), undefined);
  assert.equal(f.node("newServiceSubmit").textContent, "仅添加");
});

test("a pending invite never preselects a window or dashboard and ordinary websites stay available", async () => {
  const f = fixture([service({kind:"browser", name:"书架"}), service({id:"site", port:80, name:"网页"}),
    service({id:"board", kind:"dashboard", name:"看板"}),
    service({id:"other", name:"办公室"})]);
  f.run('data.status.browser_available = true; openAddDevice("service-test")');
  const list = f.node("addGrants");
  assert.equal(f.node("addGrantEmpty").hidden, false);
  assert.match(f.node("addGrantEmpty").textContent, /加入.*应用列表/);
  assert.equal(grantMaster(list).indeterminate, false);
  await check(grantMaster(list), true);
  assert.deepEqual([...f.run('checkedLimitIDs("addGrants")')], ["site","other"]);
  assert.deepEqual(f.requests, []);
});

test("pending, unknown, and static-only devices cannot be given a dynamic window", async () => {
  const f = purposeFixture();
  f.run(`data.status.browser_available = true;
    Object.assign(data.devices[1], {status:"pending",browser_capability:"dynamic"});
    data.devices.push({id:"simple",name:"外出设备",status:"active",browser_capability:"static"});
    data.services.push({...data.services[0],id:"window",name:"书架",kind:"browser_dynamic"});
    openService("window");`);
  const list = f.node("serviceRecipients");
  assert.equal(list.querySelectorAll("input[type=checkbox]").length, 0);
  const hints = list.children.map((r) => r.children[0].children[0].textContent);
  assert.match(hints[0], /尚未确认.*应用列表/);
  assert.match(hints[1], /接受邀请/);
  assert.match(hints[2], /仅支持静态/);
  f.run('data.devices[0].browser_capability = "dynamic"; renderServices()');
  const toggle = list.children[0].children[1];
  assert.equal(toggle.role, "switch");
  f.run('data.devices[0].browser_capability = "unsupported"');
  await check(toggle, true);
  assert.equal(toggle.checked, false);
  assert.match(f.node("serviceGrantError").textContent, /不支持/);
  assert.equal(f.context.calls.length, 0);
});

test("purpose approval excludes incompatible legacy windows and shows what will be removed", async () => {
  const f = purposeFixture();
  f.run(`data.status.browser_available = true;
    data.devices[0].browser_capability = "static";
    data.services.push({...data.services[0],id:"window",name:"书架",kind:"browser_dynamic",approval_key:"dynamic-key"});
    data.grants.push({device_id:"reader",service_id:"window"})`);
  openRequest(f);
  await f.node("reviewPurpose").click();
  await check(grantMaster(f.node("purposeGrants")), true);
  assert.deepEqual([...f.run('checkedLimitIDs("purposeGrants")')], ["service-test","peer"]);
  assert.match(f.node("purposeChanges").children[0].textContent, /将失去.*书架/);
  f.run('data.devices[0].browser_capability = "dynamic"; confirmReady()');
  assert.equal(f.node("confirmSubmit").disabled, true);
  assert.equal(f.context.calls.length, 0);
});

test("review keeps only existing eligible apps and lets the admin undo bulk changes", async () => {
  const f = purposeFixture();
  f.run('data.services.push({...data.services[0],id:"album", name:"相册"}); data.grants.push({device_id:"reader",service_id:"album"})');
  openRequest(f);
  await f.node("reviewPurpose").click();
  assert.equal(f.node("purposeSelection").textContent, "已选 2 个应用");
  const master = grantMaster(f.node("purposeGrants"));
  assert.deepEqual([master.checked, master.indeterminate], [false, true]);
  assert.equal(f.node("keepCurrent").hidden, false);
  await check(master, false);
  assert.match(f.node("purposeSelection").textContent, /勾选/);
  f.run("setBusy(true)");
  assert.equal(f.node("keepCurrent").disabled, true);
  f.run("setBusy(false)");
  f.node("keepCurrent").onclick();
  assert.equal(master.indeterminate, true);
  assert.equal(f.node("purposeSelection").textContent, "已选 2 个应用");
  assert.equal(f.node("keepCurrent").disabled, true);
  await check(master, true);
  assert.equal(f.node("purposeSelection").textContent, "已选 3 个应用");
  assert.match(f.node("purposeChanges").children[0].textContent, /将新增.*书房桌面/);
  await check(master, false);
  assert.match(f.node("confirmSubmit").textContent, /不分配应用/);
  assert.equal(f.node("keepCurrent").disabled, false);
  f.node("keepCurrent").onclick();
  const first = f.node("purposeGrants").children[0].children[1];
  first.checked = false; await first.dispatch("change");
  assert.equal(f.node("purposeSelection").textContent, "已选 1 个应用");
  assert.equal(f.node("keepCurrent").disabled, false);
  assert.equal(f.context.calls.length, 0);
});

test("immediately saved grants have no bulk action on either side", () => {
  const f = purposeFixture();
  f.run('data.devices[0].purpose = "office"; openDevice("reader")');
  assert.equal(f.node("grants").children.length, 2);
  assert.equal(f.node("grants").previousElementSibling, undefined);
  f.node("deviceDialog").close();
  f.run('openService("service-test")');
  assert.equal(f.node("serviceRecipients").children.length, 2);
  assert.equal(f.node("serviceRecipients").previousElementSibling, undefined);
  assert.equal(f.context.calls.length, 0);
});

test("pending purpose grant edits require confirmation on both device and app screens", async () => {
  for (const fromDevice of [true, false]) {
    const f = purposeFixture();
    openRequest(f);
    if (fromDevice) {
      assert.equal(f.node("grants").hidden, true);
      await f.node("editCurrentGrants").click();
      assert.equal(f.node("grants").hidden, false);
      assert.equal(f.node("editGrantWarning").hidden, false);
    } else {
      f.node("deviceDialog").close();
      f.run('data.grants = []; openService("service-test")');
    }
    const toggle = f.node(fromDevice ? "grants" : "serviceRecipients").children[0].children[1];
    assert.match(f.node(fromDevice ? "deviceGrantState" : "serviceGrantState").textContent, /确认/);
    const change = async () => { toggle.checked = !fromDevice; await toggle.dispatch("change"); };
    await change();
    assert.equal(toggle.checked, fromDevice);
    assert.equal(f.node("confirmDialog").open, true);
    assert.match(f.node("confirmTitle").textContent, /取消用途申请/);
    assert.match(f.node("confirmDescription").textContent, /外出手机.*家庭网页.*重新申请.*访问与共享/);
    f.node("confirmDialog").close();
    assert.equal(f.node(fromDevice ? "deviceDialog" : "serviceDialog").open, true);
    assert.equal(f.context.calls.length, 0);
    await change();
    await f.node("confirmForm").dispatch("submit");
    assert.deepEqual(JSON.parse(JSON.stringify(f.context.calls)), [
      [fromDevice ? "DELETE" : "PUT", "/api/grants/reader/service-test"]
    ]);
    assert.equal(f.node("confirmDialog").open, false);
    assert.match(f.node("msgText").textContent, /用途申请已取消/);
  }
});

test("a grant confirmation cannot silently cancel a replacement purpose request", async () => {
  const f = purposeFixture();
  openRequest(f);
  const toggle = f.node("grants").children[0].children[1];
  toggle.checked = false;
  await toggle.dispatch("change");
  f.run('data.devices[0].purpose_request = {id:"replacement", target:"office"}');
  f.run("confirmReady()");
  assert.equal(f.node("confirmSubmit").disabled,true);
  await f.node("confirmForm").dispatch("submit");
  assert.match(f.node("confirmError").textContent, /已变化/);
  assert.equal(f.context.calls.length, 0);
});

test("adding and sharing an app warns only for the selected recipients with a pending request", async () => {
  const f = purposeFixture();
  f.run(`data.devices[0].purpose_request = {id:"q", target:"office"};
    data.devices[1].purpose_request = {id:"other", target:"home"};
    openServiceCreate()`);
  f.node("newServiceProvider").value = "server";
  await f.node("newServiceProvider").dispatch("change");
  f.node("webAddress").value = "http://127.0.0.1:8080";
  const recipient = f.node("newServiceRecipients").children[0].children[1];
  recipient.checked = true;
  await recipient.dispatch("change");
  assert.match(f.node("newServiceSelection").textContent, /需确认/);
  f.run("data.devices[0].purpose_request = null; refreshProviders()");
  assert.match(f.node("newServiceSelection").textContent, /已选 1 台.*添加时共享/);
  f.run('data.devices[0].purpose_request = {id:"new", target:"office"}; refreshProviders()');
  assert.match(f.node("newServiceSelection").textContent, /需确认/);
  assert.equal(f.node("newServiceProvider").value, "server");
  assert.equal(f.node("newServiceRecipients").children[0].children[1].checked, true);
  await f.node("addServiceForm").dispatch("submit");
  assert.equal(f.context.calls.length, 0);
  assert.match(f.node("confirmDescription").textContent, /取消.*外出手机.*用途申请/);
  assert.doesNotMatch(f.node("confirmDescription").textContent, /书房电脑/);
  await f.node("confirmForm").dispatch("submit");
  assert.equal(f.context.calls.length, 1);
  assert.equal(f.context.calls[0][1], "/api/services");
  assert.deepEqual([...f.context.calls[0][2].device_ids], ["reader"]);
  assert.equal(f.node("addServiceDialog").open, false);
});

test("removing an app distinguishes provider and recipient purpose requests and rechecks the impact", async () => {
  const f = purposeFixture();
  f.run(`data.devices[1].purpose_request = {id:"q", target:"home"};
    data.devices[0].purpose = "office";
    data.grants = [{device_id:"reader", service_id:"peer"}];
    openService("peer")`);
  await f.node("serviceDelete").click();
  assert.doesNotMatch(f.node("confirmDescription").textContent, /用途申请/);
  f.run('data.devices[0].purpose_request = {id:"new", target:"home"}');
  f.run("confirmReady()");
  assert.equal(f.node("confirmSubmit").disabled,true);
  await f.node("confirmForm").dispatch("submit");
  assert.equal(f.context.calls.length, 0);
  assert.match(f.node("confirmError").textContent, /已变化/);
  f.node("confirmDialog").close();
  f.run('openService("peer")');
  await f.node("serviceDelete").click();
  assert.match(f.node("confirmDescription").textContent, /取消.*外出手机.*用途申请/);
  assert.doesNotMatch(f.node("confirmDescription").textContent, /书房电脑/);
  await f.node("confirmForm").dispatch("submit");
  assert.deepEqual(JSON.parse(JSON.stringify(f.context.calls)), [["DELETE", "/api/services/peer"]]);
});

test("a removed provider cannot turn an old desktop share into an ordinary LAN app", async () => {
  const f = fixture([service({target_host:"[::ffff:10.66.66.9]", provider_ip:"10.66.66.9"})]);
  f.run(`data.settings.saved.connect_path = "enhanced";
    data.devices.push({id:"provider", name:"工作电脑", status:"active", can_publish:true, tunnel_ip:"10.66.66.9/32"});
    renderServices();`);
  f.open();
  assert.equal(f.node("serviceConnectMethod").value, "rdp");
  f.run("data.devices.pop(); renderServices(); refreshServiceConnection(); renderAddGrants()");
  assert.equal(f.node("serviceConnectDialog").open, false);
  assert.equal(f.node("serviceConnectOutput").value, "");
  assert.equal(f.node("addGrants").children.length, 0);
  assert.equal(f.node("services").children[0].children[1].children[0].textContent, "管理");
  assert.equal(f.run("data.grants.length"), 1);
  await f.action();
  assert.equal(f.downloads.length, 0);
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

test("closing, deletion, revocation and session expiry clear transient values and disable stale actions", async () => {
  for (const end of ["close", "delete", "revoke", "expire"]) {
    let finish;
    const f = fixture([service({ target_port: 22 })], () => new Promise((resolve) => { finish = resolve; }));
    f.open(); await f.username("operator");
    const pending = f.action();
    if (end === "close") f.node("serviceConnectDialog").close();
    if (end === "delete") f.run("data.services = []; refreshServiceConnection()");
    if (end === "revoke") f.run("data.grants = []; refreshServiceConnection()");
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

test("service description is saved for new apps and edited in the service dialog", async () => {
  const f = fixture([service({ description: "旧介绍" })]);
  f.run('page = "services"; renderServices(); openServiceCreate()');
  f.node("webAddress").value = "http://127.0.0.1:8080/";
  f.node("newServiceName").value = "相册";
  f.node("newServiceDescription").value = "家庭照片和视频备份";
  assert.equal(f.run("newServicePayload().description"), "家庭照片和视频备份");
  f.node("newServiceDescription").value = "";
  assert.equal("description" in f.run("newServicePayload()"), false);
  f.node("newServiceDescription").value = "家庭照片和视频备份";

  f.run('globalThis.calls = []; api = async (...args) => { calls.push(args); return {}; }');
  f.run('openService("service-test")');
  assert.equal(f.node("serviceDescription").value, "旧介绍");
  f.node("serviceDescription").value = "新介绍";
  f.run("serviceFeedback()");
  assert.match(f.node("serviceDraftState").textContent, /尚未保存/);
  await f.node("serviceForm").dispatch("submit");
  assert.deepEqual(JSON.parse(JSON.stringify(f.context.calls)), [["PUT", "/api/services/service-test", {
    name: "Test service", description: "新介绍", virtual_ip: "10.66.67.2", port: 13389, proto: "tcp",
    target_host: "192.0.2.30", target_port: 3389, login_protect: null, http_compat: false
  }]]);

  const window = fixture([service({ kind: "browser", description: "旧书架" })]);
  window.run('globalThis.calls = []; api = async (...args) => { calls.push(args); return {}; }');
  window.run('openService("service-test")');
  assert.equal(window.node("serviceSave").textContent, "保存介绍");
  window.node("serviceDescription").value = "新书架";
  window.run("serviceFeedback()");
  await window.node("serviceForm").dispatch("submit");
  assert.deepEqual(JSON.parse(JSON.stringify(window.context.calls)), [["PUT", "/api/services/service-test/description", { description: "新书架" }]]);
});
