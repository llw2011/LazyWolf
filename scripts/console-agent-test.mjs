import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";

const app = readFileSync(new URL("../internal/console/static/app.js", import.meta.url), "utf8");

function fixture(href = "https://console.example/lazywolf/") {
  const nodes = new Map(), revoked = [];
  const element = () => ({
    dataset: {}, listeners: {}, children: [], checked: false, indeterminate: false,
    reset() {}, focus() {}, click() {}, setAttribute() {},
    showModal() { this.open = true; },
    close() { this.open = false; this.listeners.close?.(); },
    replaceChildren() { this.children = []; },
    append(...items) { this.children.push(...items); },
    addEventListener(event, handler) { this.listeners[event] = handler; }
  });
  const node = (id) => {
    if (!nodes.has(id)) nodes.set(id, { ...element(), id });
    return nodes.get(id);
  };
  let ready;
  const document = {
    getElementById: node, createElement: element, body: element(),
    addEventListener(event, fn) { if (event === "DOMContentLoaded") ready = fn; },
    querySelector: (selector) => selector === ".brand" ? node("brand") : null,
    querySelectorAll(selector) {
      const match = /^#(\w+) input\[type=checkbox\]:checked$/.exec(selector);
      return match ? node(match[1]).children.map(row => row.children[0]).filter(input => input.checked) : [];
    }
  };
  class LocalURL extends URL {
    static createObjectURL() { return "blob:fixture"; }
    static revokeObjectURL(url) { revoked.push(url); }
  }
  const ctx = vm.createContext({ location: new URL(href), document, Blob, URL: LocalURL,
    window: { addEventListener() {} }, AbortController, setTimeout() {}, clearTimeout() {} });
  const run = (src) => vm.runInContext(src, ctx);
  run(app);
  run("message = () => {}; formError = (id, text) => $(id).textContent = text;");
  return { ctx, node, run, revoked, boot: () => ready() };
}

test("a saved Skill contains only the trusted API root and a live discovery bootstrap", () => {
  const { ctx } = fixture();
  const template = ctx.agentSkillMarkdown();
  const doc = ctx.agentSkillMarkdown("fixture-value");
  assert.equal(doc, template.replace("PASTE_TOKEN_HERE", "fixture-value"));
  assert.equal(doc.split("fixture-value").length, 2);
  assert.match(doc, /GET https:\/\/console\.example\/lazywolf\/api\/agent\/interfaces/);
  assert.doesNotMatch(doc, /\/devices|folder-apps|service-checks|dashboard|audit\/records|\/grants|\/events|\/lazywolf\/api\/lazywolf\/api/);
  assert.match(doc, /不使用缓存.*不沿用上次/);
  assert.match(doc, /403.*404.*不自动重试写操作/);
  assert.match(doc, /不跟随重定向/);
});

test("folder checks distinguish actual access from a visible grant and ignore stale replies", async () => {
  const { ctx, run } = fixture();
  run('authenticated=true; page="services"; $("folderSection").open=true;');
  const check = { online: true, status: {}, button: {} };
  ctx.entry = check;
  run('folderChecks.set("demo", entry)');
  let success, count = 0;
  ctx.api = async (method, path) => {
    assert.equal(method, "GET");
    assert.equal(path, "/api/folder-apps/demo/status");
    count++;
    return new Promise(resolve => { success = resolve; });
  };
  const job = ctx.checkFolder("demo", check);
  ctx.checkVisibleFolders();
  assert.equal(count, 1);
  assert.equal(check.button.disabled, true);
  success({ status: "readable" });
  await job;
  assert.equal(check.status.textContent, "可浏览");
  ctx.checkVisibleFolders();
  assert.equal(count, 1);
  for (const [kind, text] of [["helper_unavailable", "未连通"], ["device_offline", "离线"],
    ["folder_missing", "找不到"], ["folder_denied", "权限"]]) {
    ctx.api = async () => { throw { kind }; };
    await ctx.checkFolder("demo", check);
    assert.ok(check.status.textContent.includes(text));
    assert.equal(check.button.disabled, false);
  }
  ctx.api = async () => new Promise(resolve => { success = resolve; });
  const last = ctx.checkFolder("demo", check);
  run('folderChecks.clear()');
  success({ status: "readable" });
  await last;
  assert.notEqual(check.status.textContent, "可浏览");
});

test("assistant identity and resource selections never enter the saved instructions", () => {
  const { ctx, run } = fixture();
  ctx.showTokenSecret("fixture-value", "untrusted-name", "dev_private");
  assert.equal(run("tokenSkillText"), ctx.agentSkillMarkdown("fixture-value"));
  assert.doesNotMatch(run("tokenSkillText"), /untrusted-name|dev_private|仅设备|仅应用|仅文件夹/);
});

test("one-time instructions start folded, warn for local URLs and clear all copies and download URLs", () => {
  const { ctx, node, run, revoked } = fixture("http://127.0.0.1:7660/");
  node("tokenReveal").open = true;
  ctx.showTokenSecret("fixture-value", "fixture", "a");
  assert.equal(node("tokenReveal").open, false);
  assert.equal(node("tokenAddressHint").hidden, false);
  assert.match(node("tokenSkill").textContent, /你的控制台 HTTPS 地址/);
  assert.equal(node("tokenCreateOpen").hidden, true);
  ctx.downloadTokenSkill();
  ctx.clearTokenSecret();
  assert.deepEqual(revoked, ["blob:fixture"]);
  assert.equal(node("tokenSecret").value, "");
  assert.equal(node("tokenSkill").textContent, "");
  assert.equal(run("tokenSkillText + tokenSecretID + tokenSkillURL"), "");
  assert.equal(node("tokenCreateOpen").hidden, false);
  ctx.showTokenSecret("fixture-value", "fixture", "a");
  run("data = { tokens: [] }; renderTokens()");
  assert.equal(node("tokenSecret").value, "fixture-value");
  ctx.reconcileTokenSecret([{ id: "a", status: "active" }]);
  assert.equal(node("tokenSecretBox").hidden, false);
  ctx.reconcileTokenSecret([{ id: "a", status: "revoked" }]);
  assert.equal(node("tokenSecretBox").hidden, true);
  assert.equal(node("tokenSecret").value, "");
});

test("a device removed during editing cannot silently grant control of every device", () => {
  const { node, run, change, submit } = newAgentFixture();
  change("tokenScopeControl", true);
  run("data.devices = []; syncTokenLimitSection()");
  assert.equal(submit(), null);
  assert.match(node("tokenError").textContent, /重新添加助手/);
  change("tokenScopeControl", false);
  assert.equal(node("tokenReadHint").hidden, false);
  assert.equal(submit(), null);
  assert.match(node("tokenError").textContent, /重新添加助手/);
});

function tokenControls(node) {
  const notify = (group, target) => {
    const parent = { Folders:"tokenFolderScope", Checks:"tokenStatusScope", Dashboards:"tokenDashboardScope" }[group] || "tokenLimitSection";
    node(parent).listeners.change({ target });
  };
  const change = (id, value) => {
    const input = node(id);
    input[typeof value === "boolean" ? "checked" : "value"] = value;
    input.indeterminate = false;
    const group = /^token(?:All|Future|No)(Devices|Services|Folders|Checks)$/.exec(id)?.[1];
    if (group) notify(group, input);
    else if (id === "tokenCheckDevice") notify("Checks", input);
    else input.listeners.change({ target: input });
  };
  const boxes = group => node("tokenLimit" + group).children.map(row => row.children[0]);
  const choose = (group, id, checked = true) => {
    const input = boxes(group).find(box => box.dataset.id === id);
    assert.ok(input, "missing checkbox: " + id);
    assert.notEqual(input.checked, checked, group + " checkbox must actually change: " + id);
    input.checked = checked;
    notify(group, input);
  };
  const checked = group => boxes(group).filter(input => input.checked).map(input => input.dataset.id);
  return { change, choose, checked };
}

function assertRange(ui, group, state, future = false) {
  const all = ui.node("tokenAll" + group);
  assert.equal(all.checked, state === "all", group + " checked");
  assert.equal(all.indeterminate, state === "some", group + " indeterminate");
  if (group !== "Checks") assert.equal(ui.node("tokenFuture" + group).checked, future, group + " future access");
}

function newAgentFixture({ noApps = false, noDevices = false, services = [] } = {}) {
  const fixtureUI = fixture();
  const { boot, node, run } = fixtureUI;
  run(`
    openConsole = () => {}; authenticated = true;
    data = { status:{},
      devices: [{id:"pc", name:"电脑", status:"active"}, {id:"phone", name:"手机", status:"pending"}],
      services: [{id:"web", name:"相册"}, {id:"folder", name:"资料", kind:"folder", folder_device_id:"pc"}]
    };
    let submitted;
    mutate = (action) => action();
    api = (method, path, payload) => { submitted = payload; };
  `);
  boot();
  if (noApps) run("data.services.shift()");
  if (noDevices) run("data.devices = []");
  run("data.services.push(..." + JSON.stringify(services) + ")");
  node("tokenCreateOpen").listeners.click();
  node("tokenName").value = "fixture";
  node("tokenTTL").value = "90";
  node("tokenName").listeners.input();
  const submit = () => {
    run("submitted = null");
    node("tokenForm").listeners.submit({ preventDefault() {} });
    return JSON.parse(run("JSON.stringify(submitted)"));
  };
  const confirm = () => {
    node("confirmForm").listeners.submit({ preventDefault() {} });
    return JSON.parse(run("JSON.stringify(submitted)"));
  };
  return { ...fixtureUI, ...tokenControls(node), submit, confirm };
}

test("viewing devices does not grant audit or file access, and limits survive scope changes", () => {
  const ui = newAgentFixture();
  const { change, choose, node, submit } = ui;
  assertRange(ui, "Devices", "all");
  assertRange(ui, "Services", "all");
  assertRange(ui, "Folders", "none");
  assert.deepEqual(submit(), { name: "fixture", ttl_days: 90, scopes: ["read"], device_ids:["pc","phone"],
    app_access: "selected", service_ids:["web"] });
  choose("Devices", "phone", false);
  change("tokenScopeControl", true);
  assert.equal(node("tokenTTL").value, "7");
  change("tokenScopeControl", false);
  assert.deepEqual(submit(), { name: "fixture", ttl_days: 90, scopes: ["read"], device_ids: ["pc"], app_access: "selected", service_ids: ["web"] });
  change("tokenScopeRead", false);
  assert.equal(submit(), null);
  change("tokenScopeAudit", true);
  assert.deepEqual(submit(), { name: "fixture", ttl_days: 90, scopes: ["audit"], device_ids: ["pc"], app_access: "selected", service_ids: ["web"] });
});

test("a new assistant with no current applications never gains a newly added one by default", () => {
  const ui = newAgentFixture({ noApps: true });
  assertRange(ui, "Services", "none");
  assert.equal(ui.node("tokenAllServices").disabled, true);
  assert.equal(ui.node("tokenNoServices").checked, true);
  ui.run('data.services.push({id:"album"}); syncTokenLimitSection()');
  assert.deepEqual(ui.checked("Services"), []);
  assert.deepEqual(ui.submit(), { name:"fixture", ttl_days:90, scopes:["read"], device_ids:["pc","phone"], app_access:"none" });
});

test("no devices available cannot implicitly turn a new assistant into a wildcard", () => {
  const ui = newAgentFixture({ noDevices: true });
  assertRange(ui, "Devices", "none");
  assert.equal(ui.node("tokenAllDevices").disabled, true);
  assert.equal(ui.submit(), null);
  assert.match(ui.node("tokenError").textContent, /选择设备/);
  ui.change("tokenFutureDevices", true);
  assertRange(ui, "Devices", "none", true);
  assert.deepEqual(ui.submit(), { name:"fixture", ttl_days:90, scopes:["read"], app_access:"selected", service_ids:["web"] });
});

test("file access never silently drops incompatible device or app restrictions", () => {
  const { change, choose, node, submit } = newAgentFixture();
  change("tokenScopeFiles", "files_read");
  assert.equal(submit(), null);
  assert.match(node("tokenError").textContent, /共享文件夹/);
  choose("Devices", "pc", false);
  choose("Folders", "folder");
  assert.equal(submit(), null);
  assert.match(node("tokenError").textContent, /提供共享文件夹/);
  node("tokenIncludeHosts").listeners.click();
  choose("Devices", "phone", false);
  change("tokenNoServices", true);
  change("tokenScopeRead", false);
  assert.deepEqual(submit(), { name: "fixture", ttl_days: 90, scopes: ["files_read"], device_ids: ["pc"], app_access: "none", folder_ids: ["folder"] });
  change("tokenScopeFiles", "files_write");
  assert.deepEqual(submit(), { name: "fixture", ttl_days: 7, scopes: ["files_write"], device_ids: ["pc"], app_access: "none", folder_ids: ["folder"] });
  node("tokenTTL").value = "30";
  node("tokenTTL").listeners.change();
  change("tokenScopeFiles", "files_read");
  assert.equal(submit().ttl_days, 30);
  change("tokenFutureFolders", true);
  assert.match(node("tokenFolderHint").textContent, /当前可访问 1 个文件夹.*以后新增/);
});

test("closing folder access never silently turns an old selection into all applications", () => {
  const ui = permissionsFixture({scopes:["read","files_read"],service_ids:["folder"]});
  assert.equal(ui.node("tokenNoServices").checked,true);
  ui.change("tokenScopeFiles","");
  ui.change("tokenScopeAudit",true);
  ui.submit();
  ui.confirm();
  assert.deepEqual(ui.requests()[0].payload, {scopes:["read","audit"],app_access:"none",
    device_ids:[],service_ids:[],folder_ids:[],permission_key:"r1"});
});

test("new invitations need explicit future device access and omit inactive application choices", () => {
  const ui = newAgentFixture();
  const { change, choose, node, submit } = ui;
  change("tokenScopeInvite", true);
  assert.match(node("tokenReadHint").textContent, /不能新增/);
  choose("Devices", "phone", false);
  assert.equal(submit(), null);
  assert.match(node("tokenError").textContent, /待扫码/);
  choose("Devices", "phone");
  choose("Devices", "pc", false);
  change("tokenScopeRead", false);
  assert.equal(node("tokenLimitApps").hidden, true);
  assert.deepEqual(submit(), { name: "fixture", ttl_days: 7, scopes: ["invite"], device_ids: ["phone"], app_access:"none" });
  change("tokenFutureDevices", true);
  assert.match(node("tokenReadHint").textContent, /仍可邀请新设备/);
  assert.deepEqual(submit(), { name:"fixture", ttl_days:7, scopes:["invite"], app_access:"none" });
  change("tokenScopeRead", true);
  assert.deepEqual(ui.checked("Services"), ["web"]);
  assert.deepEqual(submit().service_ids, ["web"]);
});

test("only pending devices are chosen for invitation-only drafts and hidden apps cannot block submission", () => {
  const ui = newAgentFixture();
  ui.change("tokenScopeInvite", true);
  ui.change("tokenScopeRead", false);
  assert.deepEqual(ui.checked("Devices"), ["phone"]);
  assertRange(ui, "Devices", "all");
  ui.run('data.services.shift(); syncTokenLimitSection()');
  assert.equal(ui.node("tokenCreate").disabled, false);
  assert.deepEqual(ui.submit(), { name:"fixture", ttl_days:7, scopes:["invite"], device_ids:["phone"], app_access:"none" });
});

test("editing an existing assistant to invite-only rejects leftover application choices", () => {
  const ui = permissionsFixture({ scopes:["read","invite"], service_ids:["web"] });
  ui.change("tokenScopeRead", false);
  ui.submit();
  assert.match(ui.node("tokenError").textContent, /已选的应用/);
  assert.deepEqual(ui.requests(), []);
});

function permissionsFixture(overrides = {}, services = []) {
  const ui = fixture();
  const { boot, run, node, ctx } = ui;
  ctx.item = { id: "fixture", name: "助手", status: "active", permission_key: "r1",
    expires_at: "2030-01-01T00:00:00Z", scopes: ["read", "control"], ...overrides };
  run(`
    openConsole = () => {}; authenticated = true;
    data = {status:{}, tokens:[item], devices:[{id:"pc", name:"主机", status:"active", can_check_services:true}, {id:"work", name:"办公室", status:"active", can_check_services:true}],
      services: [{id:"web",name:"网页"}, {id:"folder", name:"资料", kind:"folder", folder_device_id:"pc"},
                 {id:"other",name:"相册",kind:"folder",folder_device_id:"pc"}]};
    let requests = [];
    api = (method, path, payload) => path.endsWith('/service-statuses') ? {states:{}} : requests.push({method, path, payload});
    mutate = (action, options) => { action(); options.done(); };
    showTokenSecret = () => { throw Error("unexpected credential"); };
  `);
  boot();
  run("data.services.push(..." + JSON.stringify(services) + ")");
  run("renderTokens()");
  const actions = node("tokenList").children[0].children[0].children[1]?.children || [];
  const edit = actions.find(button => button.textContent === "编辑权限");
  edit?.listeners.click();
  const submit = () => node("tokenForm").listeners.submit({ preventDefault() {} });
  const confirm = () => node("confirmForm").listeners.submit({ preventDefault() {} });
  const requests = () => JSON.parse(run("JSON.stringify(requests)"));
  return { ...ui, edit, ...tokenControls(node), submit, confirm, requests };
}

test("edit adds read-only access to one folder without losing inventory, changing expiry or replacing the credential", () => {
  const { node, change, choose, submit, confirm, requests, run } = permissionsFixture();
  assert.equal(node("tokenBasics").hidden, true);
  assert.match(node("tokenEditInfo").textContent, /助手.*2030.*原凭证不变/);
  assert.equal(node("tokenScopeControl").checked, true);
  change("tokenScopeFiles", "files_read");
  assert.equal(node("tokenFolderScope").hidden, false);
  assert.doesNotMatch(node("tokenReadHint").textContent, /全部共享文件夹/);
  submit();
  assert.match(node("tokenError").textContent, /勾选.*共享文件夹/);
  choose("Folders", "folder");
  run("syncTokenLimitSection()");
  submit();
  assert.match(node("confirmDescription").textContent, /文件只读.*资料.*全部普通应用/);
  assert.deepEqual(requests(), []);
  node("confirmDialog").close();
  assert.equal(node("tokenDialog").open, true);
  submit();
  confirm();
  assert.deepEqual(requests(), [{ method:"PUT", path:"/api/tokens/fixture/permissions",
    payload: { scopes:["read","control","files_read"], device_ids:[], app_access:"all", service_ids:[], folder_ids:["folder"], permission_key:"r1" } }]);
  assert.equal(node("tokenDialog").open, false);
});

test("app-only legacy filters never claim all folders; include only the selected host on explicit request", () => {
  const ui = permissionsFixture({ scopes:["read","files_write"], device_ids:["pc","work"], service_ids:["web"] });
  assert.equal(ui.node("tokenAllFolders").checked, false);
  assert.ok(!ui.node("tokenAllFoldersOption").hidden);
  assert.match(ui.node("tokenFolderHint").textContent, /勾选.*共享文件夹/);
  ui.submit();
  assert.deepEqual(ui.requests(), []);
  ui.choose("Folders","folder");
  ui.choose("Devices","pc",false);
  assert.match(ui.node("tokenFolderHint").textContent, /主机.*未选中/);
  assert.equal(ui.node("tokenIncludeHosts").hidden, false);
  ui.submit();
  assert.deepEqual(ui.requests(), []);
  assert.equal(ui.run('tokenSelection().devices.join()'), "work");
  ui.node("tokenIncludeHosts").listeners.click();
  assert.equal(ui.node("tokenIncludeHosts").hidden, true);
  assert.match(ui.node("tokenFolderHint").textContent, /开放 1 个.*另选/);
  ui.submit();
  assert.match(ui.node("confirmDescription").textContent, /主机、办公室.*资料/);
  ui.confirm();
  assert.deepEqual(ui.requests()[0].payload, { scopes:["read","files_write"], device_ids:["pc","work"],
    app_access:"selected", service_ids:["web"], folder_ids:["folder"], permission_key:"r1" });
});

test("legacy per-app folders are selected only once and can be replaced without widening access", () => {
  const ui = permissionsFixture({ scopes:["read","files_read"], service_ids:["web","folder"], device_ids:["pc"] });
  assert.equal(ui.node("tokenLimitServices").children.length, 1);
  assert.equal(ui.node("tokenUnchanged").hidden, false);
  assert.equal(ui.run('tokenSelection().folders.join()'), "folder");
  ui.choose("Folders", "folder", false);
  ui.choose("Folders", "other");
  ui.submit();
  assert.match(ui.node("confirmDescription").textContent, /仅应用：网页 · 仅文件夹：相册/);
  ui.confirm();
  assert.deepEqual(ui.requests()[0].payload.service_ids, ["web"]);
  assert.deepEqual(ui.requests()[0].payload.folder_ids, ["other"]);
});

test("a wildcard survives app limits; an explicit snapshot excludes other hosts and future folders", () => {
  const ui = permissionsFixture({scopes:["read","files_read"], device_ids:["pc"]});
  assertRange(ui, "Folders", "all", true);
  ui.change("tokenFutureServices", false);
  assertRange(ui, "Services", "all");
  assertRange(ui, "Folders", "all", true);
  ui.change("tokenAllFolders",false);
  ui.run('data.services.push({id:"private",name:"其他",kind:"folder",folder_device_id:"work"});syncTokenLimitSection()');
  ui.change("tokenAllFolders", true);
  assertRange(ui, "Folders", "all");
  assert.deepEqual(ui.checked("Folders"), ["folder","other"]);
  ui.run('data.services.push({id:"future",name:"未来",kind:"folder",folder_device_id:"pc"});syncTokenLimitSection()');
  assertRange(ui, "Folders", "some");
  assert.equal(ui.run('tokenSelection().folders.join()'), "folder,other");
  ui.choose("Devices", "pc", false);
  ui.submit();
  assert.match(ui.node("tokenError").textContent, /选择设备/);
  ui.node("tokenIncludeHosts").listeners.click();
  ui.submit();
  ui.confirm();
  assert.deepEqual(ui.requests()[0].payload.service_ids, ["web"]);
  assert.deepEqual(ui.requests()[0].payload.folder_ids, ["folder","other"]);
});

test("all folders survive repeated ordinary app changes, save and reopen without becoming all apps", () => {
  const ui = permissionsFixture({ scopes:["read","files_write"], device_ids:["pc"], app_access:"selected",service_ids:["web"] });
  for (const id of ["tokenNoServices","tokenAllServices","tokenNoServices","tokenFutureServices","tokenNoServices"]) {
    ui.change(id,true);
    ui.run("syncTokenLimitSection()");
    assert.equal(ui.node("tokenNoServices").checked, id === "tokenNoServices");
    assertRange(ui, "Services", id === "tokenNoServices" ? "none" : "all", id === "tokenFutureServices");
    assert.deepEqual(ui.checked("Services"), id === "tokenNoServices" ? [] : ["web"]);
    assertRange(ui, "Folders", "all", true);
    assert.deepEqual(ui.checked("Folders"), ["folder", "other"]);
    assert.match(ui.node("tokenRangeText").textContent,/全部文件夹/);
  }
  ui.change("tokenScopeControl",true);
  assert.equal(ui.node("tokenCreate").disabled,true);
  assert.match(ui.node("tokenReadHint").textContent,/管理应用授权/);
  ui.change("tokenScopeControl",false);
  ui.submit();
  assert.match(ui.node("confirmDescription").textContent,/不含普通应用.*全部共享文件夹.*新增/);
  ui.confirm();
  const saved = ui.requests()[0].payload;
  assert.deepEqual(saved,{scopes:["read","files_write"],device_ids:["pc"],app_access:"none",
    service_ids:[],folder_ids:[],permission_key:"r1"});
  const opened = permissionsFixture(saved);
  assert.equal(opened.node("tokenUnchanged").hidden,false);
  assert.equal(opened.node("tokenNoServices").checked,true);
  opened.choose("Services","web");
  assert.equal(opened.node("tokenNoServices").checked,false);
  assertRange(opened, "Services", "all");
  assertRange(opened, "Folders", "all", true);
  opened.submit();
  opened.confirm();
  assert.deepEqual(opened.requests()[0].payload,{...saved,app_access:"selected",service_ids:["web"]});
});

test("legacy empty intersection only becomes all folders after explicit selection", () => {
  const ui = permissionsFixture({scopes:["read","files_read"],service_ids:["web"]});
  assert.equal(ui.node("tokenCreate").disabled,true);
  ui.change("tokenFutureFolders",true);
  assert.equal(ui.node("tokenCreate").disabled,false);
  ui.submit();
  ui.confirm();
  assert.deepEqual(ui.requests()[0].payload,{scopes:["read","files_read"],device_ids:[],app_access:"selected",
    service_ids:["web"],folder_ids:[],permission_key:"r1"});
});

test("save stays blocked while an empty provider selection is invalid, including refresh and final confirmation", () => {
  const ui = permissionsFixture({ scopes:["read","files_read"], device_ids:["pc","work"] });
  const save = ui.node("tokenCreate");
  assert.equal(save.disabled, true, "unchanged");
  ui.choose("Devices", "pc", false);
  ui.choose("Devices", "work", false);
  assert.equal(save.disabled, true);
  assert.match(ui.node("tokenFolderHint").textContent, /主机/);
  ui.run("setBusy(true); syncTokenLimitSection(); setBusy(false)");
  assert.equal(save.disabled, true);
  ui.submit();
  assert.deepEqual(ui.requests(), []);
  ui.node("tokenIncludeHosts").listeners.click();
  assert.equal(save.disabled, false);
  ui.submit();
  assert.equal(ui.node("confirmSubmit").disabled, false);
  ui.run('data.tokens = [{...item,permission_key:"r2"}]; syncTokenLimitSection(); setBusy(false)');
  assert.equal(ui.node("confirmSubmit").disabled, true);
  ui.confirm();
  assert.deepEqual(ui.requests(), []);
});

test("switching to file access alone cannot acquire share proposals through an invisible app wildcard", () => {
  const ui = permissionsFixture({scopes:["read"], app_access:"all"});
  ui.change("tokenScopeFiles", "files_write");
  ui.change("tokenFutureFolders", true);
  assert.match(ui.node("tokenFolderHint").textContent, /提议新增共享/);
  ui.change("tokenScopeRead", false);
  assert.equal(ui.node("tokenLimitApps").hidden, true);
  assert.doesNotMatch(ui.node("tokenFolderHint").textContent, /提议新增共享/);
  ui.submit();
  ui.confirm();
  assert.equal(ui.requests()[0].payload.app_access, "none");
  const existing = permissionsFixture({scopes:["files_write"], app_access:"all"});
  assert.match(existing.node("tokenFolderHint").textContent, /提议新增共享/);
  assert.equal(existing.node("tokenUnchanged").hidden, false);
  existing.choose("Devices", "work", false);
  existing.submit();
  assert.match(existing.node("confirmDescription").textContent, /提议新增共享/);
  existing.confirm();
  assert.equal(existing.requests()[0].payload.app_access, "all");
});

test("status-only users can turn future devices on and off without losing the scope controls", () => {
  const ui = permissionsFixture({ scopes:["service_status"], service_checks:["work/TermService"], device_ids:["work"], app_access:"none" });
  ui.change("tokenFutureDevices", true);
  ui.run("syncTokenLimitSection()");
  assert.equal(ui.node("tokenLimitSection").hidden, false);
  assertRange(ui, "Devices", "all", true);
  ui.change("tokenFutureDevices", false);
  assertRange(ui, "Devices", "all");
  assert.deepEqual(ui.checked("Checks"), ["work/TermService"]);
  ui.choose("Devices", "pc", false);
  assert.equal(ui.node("tokenUnchanged").hidden, false);
});

const boards = [
  { id:"energy", name:"用电", kind:"dashboard", approval_key:"a".repeat(64), target_host:"127.0.0.1", target_port:8080 },
  { id:"water", name:"用水", kind:"dashboard", approval_key:"b".repeat(64) }
];
const [energy, water] = boards.map((b) => b.id + "/" + b.approval_key);

test("snapshot access is independent of ordinary grants, all-device switches and future additions", () => {
  const ui = newAgentFixture({ services: [...boards, { id:"window", kind:"browser_dynamic", approval_key:"other" },
    { id:"missing_key", kind:"dashboard" }, { id:"retired", kind:"dashboard", approval_key:"0".repeat(64) }] });
  assert.equal(ui.node("tokenScopeDashboard").checked, false);
  assert.equal(ui.node("tokenDashboardScope").hidden, true);
  assert.equal(ui.node("tokenDashboardHint").textContent, "");
  ui.change("tokenFutureDevices", true);
  ui.change("tokenFutureServices", true);
  ui.change("tokenScopeControl", true);
  assert.equal(ui.submit().dashboard_checks, undefined);
  ui.change("tokenScopeDashboard", true);
  assert.deepEqual(ui.checked("Dashboards"), []);
  assert.equal(ui.node("tokenLimitDashboards").children.length, 2);
  assert.equal(ui.node("tokenCreate").disabled, true);
  assert.equal(ui.node("tokenFixIssue").dataset.target, "tokenDashboardScope");
  ui.choose("Dashboards", energy);
  ui.run('data.services.push({id:"later", kind:"dashboard", approval_key:"new"});syncTokenLimitSection()');
  assert.deepEqual(ui.checked("Dashboards"), [energy]);
  ui.change("tokenScopeControl", false);
  ui.change("tokenScopeRead", false);
  assert.equal(ui.node("tokenLimitSection").hidden, true);
  assert.equal(ui.node("tokenCreate").disabled, false);
  assert.equal(ui.submit(), null);
  assert.match(ui.node("confirmDescription").textContent, /读取看板快照.*用电.*127\.0\.0\.1:8080.*隐私.*无法收回/);
  assert.doesNotMatch(ui.node("confirmDescription").textContent, /全部设备|全部普通应用|用水|aaaa/);
  assert.deepEqual(ui.confirm(), { name:"fixture", ttl_days:90, scopes:["dashboard_snapshot"], app_access:"none", dashboard_checks:[energy] });
});

test("creating a snapshot-only grant needs no devices and rechecks the selection before confirmation", () => {
  const ui = newAgentFixture({ noDevices:true });
  ui.change("tokenScopeRead", false);
  ui.change("tokenScopeDashboard", true);
  assert.equal(ui.node("tokenCreate").disabled, true);
  assert.match(ui.node("tokenDashboardHint").textContent, /暂无可授权的看板/);
  ui.run("data.services.push(..." + JSON.stringify(boards) + ");syncTokenLimitSection()");
  ui.choose("Dashboards", water);
  assert.equal(ui.submit(), null);
  assert.equal(ui.node("confirmSubmit").disabled, false);
  ui.run('data.services.at(-1).approval_key = "changed";syncTokenLimitSection();setBusy(false)');
  assert.equal(ui.node("confirmSubmit").disabled, true);
  assert.equal(ui.confirm(), null);
  ui.node("confirmDialog").close();
  assert.equal(ui.node("tokenCreate").disabled, true);
  assert.deepEqual(ui.checked("Dashboards"), [water]);
  ui.run('data.services.at(-1).approval_key = "b".repeat(64);syncTokenLimitSection()');
  assert.equal(ui.node("tokenCreate").disabled, true, "returning site cannot revive a stale check");
  ui.choose("Dashboards", water, false);
  assert.deepEqual(ui.checked("Dashboards"), []);
  ui.choose("Dashboards", water);
  ui.submit();
  assert.deepEqual(ui.confirm(), { name:"fixture", ttl_days:90, scopes:["dashboard_snapshot"], app_access:"none", dashboard_checks:[water] });
  assert.match(ui.ctx.failureText({ kind:"invalid", detail:"invalid: dashboard selection changed" }), /失效.*重新选择看板/);
});

test("expired and removed dashboard approvals must be cleared and replaced explicitly", () => {
  const stale = "energy/" + "0".repeat(64), gone = "old/" + "c".repeat(64);
  const ui = permissionsFixture({ scopes:["dashboard_snapshot"], app_access:"none", dashboard_checks:[stale,gone] }, boards);
  const rows = ui.node("tokenLimitDashboards").children;
  const labels = rows.map((row) => row.children[1].textContent).join(" ");
  assert.match(labels, /用电.*已失效.*请取消勾选/);
  assert.match(labels, /old.*已移除.*请取消勾选/);
  assert.doesNotMatch(labels, /00000000|cccccccc/);
  assert.match(ui.node("tokenDashboardHint").textContent, /地址或证书变更.*重新选择/);
  assert.match(ui.run("tokenLimitSummary(item)"), /已失效.*已移除.*重新选择/);
  assert.deepEqual(ui.checked("Dashboards"), [stale, gone]);
  ui.choose("Dashboards", energy);
  ui.choose("Dashboards", stale, false);
  assert.equal(ui.node("tokenCreate").disabled, true);
  ui.submit();
  assert.deepEqual(ui.requests(), []);
  ui.choose("Dashboards", gone, false);
  ui.submit();
  ui.confirm();
  assert.deepEqual(ui.requests()[0].payload, { scopes:["dashboard_snapshot"], device_ids:[], app_access:"none",
    service_ids:[], folder_ids:[], dashboard_checks:[energy], permission_key:"r1" });
});

test("editing dashboard grants supports unchanged, separate app limits, explicit revocation and narrowing", () => {
  const current = { scopes:["read","dashboard_snapshot"], app_access:"selected", device_ids:["pc"], service_ids:["web"], dashboard_checks:[water] };
  const edit = permissionsFixture(current, boards);
  assert.equal(edit.node("tokenUnchanged").hidden, false);
  edit.choose("Dashboards", energy);
  edit.submit();
  assert.match(edit.node("confirmDescription").textContent, /仅设备：主机.*仅应用：网页.*仅看板：用电.*用水.*隐私/);
  edit.confirm();
  assert.deepEqual(edit.requests()[0].payload, { ...current, folder_ids:[], dashboard_checks:[energy,water], permission_key:"r1" });
  const revoke = permissionsFixture(current, boards);
  revoke.change("tokenScopeDashboard", false);
  revoke.submit();
  revoke.confirm();
  assert.deepEqual(revoke.requests()[0].payload, { ...current, scopes:["read"], folder_ids:[], dashboard_checks:[], permission_key:"r1" });
  const narrow = permissionsFixture(current, boards);
  narrow.change("tokenScopeRead", false);
  narrow.submit();
  narrow.confirm();
  assert.deepEqual(narrow.requests()[0].payload, { scopes:["dashboard_snapshot"], device_ids:[], app_access:"none",
    service_ids:[], folder_ids:[], dashboard_checks:[water], permission_key:"r1" });
  const expand = permissionsFixture(narrow.requests()[0].payload, boards);
  expand.change("tokenScopeRead", true);
  assert.equal(expand.node("tokenCreate").disabled, true);
  assert.equal(expand.node("tokenFutureDevices").checked, false);
  expand.choose("Devices", "pc");
  expand.submit();
  expand.run('data.tokens = [{...item,permission_key:"r2"}];syncTokenLimitSection();setBusy(false)');
  expand.confirm();
  assert.deepEqual(expand.requests(), []);
});

test("service checks are opt-in, limited by host and never added as ordinary applications", () => {
  const ui = permissionsFixture({scopes:["read"],device_ids:["work"]});
  ui.change("tokenScopeStatus", true);
  assert.equal(ui.node("tokenCheckDevice").value,"work");
  assert.equal(ui.node("tokenCreate").disabled,true);
  ui.change("tokenCheckDevice","pc");
  ui.choose("Checks","pc/TermService");
  assert.match(ui.node("tokenCheckHint").textContent,/主机/);
  ui.submit();
  assert.deepEqual(ui.requests(),[]);
  ui.choose("Checks","pc/TermService",false);
  ui.change("tokenCheckDevice","work");
  ui.choose("Checks","work/TermService");
  ui.run('syncTokenLimitSection()');
  assert.equal(ui.node("tokenCreate").disabled,false);
  ui.submit();
  assert.match(ui.node("confirmDescription").textContent,/办公室 · 远程桌面/);
  ui.confirm();
  assert.deepEqual(ui.requests()[0].payload,{scopes:["read","service_status"],device_ids:["work"],app_access:"all",service_ids:[],folder_ids:[],service_checks:["work/TermService"],permission_key:"r1"});
  const old=permissionsFixture({scopes:["read","service_status"],service_checks:["work/TermService"]});
  assert.equal(old.node("tokenCheckDevice").value,"work");
  old.change("tokenScopeStatus",false);
  old.submit();
  old.confirm();
  assert.deepEqual(old.requests()[0].payload.service_checks,[]);
});

test("select all service checks affects only the current computer and saves explicit IDs", () => {
  const ui = permissionsFixture({ scopes:["read","service_status"], service_checks:["pc/sshd"] });
  const keys = ["TermService", "sshd", "LazyWolfClient", "LazyWolf", "LazyWolfRelay"];
  const work = keys.map(key => "work/" + key);
  assertRange(ui, "Checks", "some");
  ui.change("tokenCheckDevice", "work");
  assertRange(ui, "Checks", "none");
  ui.change("tokenAllChecks", true);
  assertRange(ui, "Checks", "all");
  assert.deepEqual(ui.checked("Checks"), ["pc/sshd", ...work]);
  assert.match(ui.node("tokenCheckHint").textContent, /主机 1 项、办公室 5 项.*同一台电脑.*单独或一起.*已选服务.*不能启停/);
  ui.change("tokenCheckDevice", "pc");
  assertRange(ui, "Checks", "some");
  for (const key of keys) if (key !== "sshd") ui.choose("Checks", "pc/" + key);
  assertRange(ui, "Checks", "all");
  ui.change("tokenAllChecks", false);
  assertRange(ui, "Checks", "none");
  assert.deepEqual(ui.checked("Checks"), work);
  ui.change("tokenCheckDevice", "work");
  assertRange(ui, "Checks", "all");
  ui.choose("Checks", "work/sshd", false);
  assertRange(ui, "Checks", "some");
  ui.submit();
  ui.confirm();
  assert.deepEqual(ui.requests()[0].payload.service_checks, work.filter(id => id !== "work/sshd"));
});

test("one link repairs a missing computer for both files and checks without granting ordinary apps", () => {
  const ui = permissionsFixture({scopes:["read","files_write"],device_ids:["pc","work"],
    service_ids:["web","folder"],folder_ids:["folder"]});
  ui.change("tokenScopeStatus",true);
  ui.choose("Checks","pc/LazyWolfClient");
  ui.choose("Services","web",false);
  ui.change("tokenNoServices",true);
  ui.choose("Folders","folder",false);
  assert.doesNotMatch(ui.node("tokenFolderHint").textContent,/已指定应用/);
  assert.doesNotMatch(ui.node("tokenRangeText").textContent,/请选择应用/);
  assert.equal(ui.node("tokenFixIssue").dataset.target,"tokenLimitFolders");
  assert.equal(ui.node("tokenCreate").disabled,true);
  ui.choose("Folders","other");
  ui.choose("Devices","pc",false);
  assert.equal(ui.node("tokenIncludeHosts").hidden,true);
  assert.equal(ui.node("tokenIncludeCheckHosts").hidden,false);
  assert.equal(ui.node("tokenFixIssue").dataset.target,"tokenIncludeCheckHosts");
  assert.equal(ui.node("tokenCreate").disabled,true);
  ui.node("tokenIncludeCheckHosts").listeners.click();
  assert.equal(ui.node("tokenFixIssue").hidden,true);
  assert.equal(ui.node("tokenCreate").disabled,false);
  assert.equal(ui.node("tokenAllServices").checked,false);
  ui.submit();
  ui.confirm();
  assert.deepEqual(ui.requests()[0].payload,{scopes:["read","files_write","service_status"],
    device_ids:["pc","work"],app_access:"none",service_ids:[],folder_ids:["other"],
    service_checks:["pc/LazyWolfClient"],permission_key:"r1"});
});

test("selecting all captures only the current eligible resources, even when the device range grows", () => {
  const scopes = ["read", "files_read"];
  const ui = permissionsFixture({ scopes, device_ids:["pc"], app_access:"none", folder_ids:["folder"] });
  ui.run(`
    data.services.push({id:"office", kind:"folder", folder_device_id:"work"});
    syncTokenLimitSection();
  `);
  assertRange(ui, "Folders", "some");
  ui.change("tokenAllFolders", true);
  assertRange(ui, "Folders", "all");
  assert.deepEqual(ui.checked("Folders"), ["folder", "other"]);
  ui.change("tokenAllDevices", true);
  ui.change("tokenAllServices", true);
  assertRange(ui, "Devices", "all");
  assertRange(ui, "Services", "all");
  assertRange(ui, "Folders", "some");
  ui.run(`
    data.devices.push({id:"new", status:"active"});
    data.services.push({id:"music"}, {id:"new-share", kind:"folder", folder_device_id:"pc"});
    syncTokenLimitSection();
  `);
  for (const group of ["Devices", "Services", "Folders"]) assertRange(ui, group, "some");
  ui.submit();
  ui.confirm();
  assert.deepEqual(ui.requests()[0].payload, { scopes, device_ids:["pc","work"], app_access:"selected",
    service_ids:["web"], folder_ids:["folder","other"], permission_key:"r1" });
});

test("explicit future access follows eligible live changes and round-trips dynamic permissions", () => {
  const scopes = ["read", "files_read"];
  const ui = permissionsFixture({ scopes, device_ids:["pc"], app_access:"none", folder_ids:["folder"] });
  ui.run(`
    data.devices.push({id:"old", status:"revoked"});
    data.services.push({id:"album"}, {id:"office", kind:"folder", folder_device_id:"work"},
      {id:"unavailable", kind:"folder", folder_device_id:"old"});
    syncTokenLimitSection();
  `);
  ui.change("tokenFutureFolders", true);
  assert.deepEqual(ui.checked("Folders"), ["folder", "other"]);
  ui.change("tokenFutureDevices", true);
  ui.change("tokenFutureServices", true);
  assert.deepEqual(ui.checked("Devices"), ["pc", "work"]);
  assert.deepEqual(ui.checked("Services"), ["web", "album"]);
  assert.deepEqual(ui.checked("Folders"), ["folder", "other", "office"]);
  ui.run(`
    data.devices.push({id:"new", status:"active"});
    data.services = data.services.filter(s => !["web", "other"].includes(s.id));
    data.services.push({id:"music"}, {id:"new-share", kind:"folder", folder_device_id:"new"});
    syncTokenLimitSection();
  `);
  assert.deepEqual(ui.checked("Devices"), ["pc", "work", "new"]);
  assert.deepEqual(ui.checked("Services"), ["album", "music"]);
  assert.deepEqual(ui.checked("Folders"), ["folder", "office", "new-share"]);
  assert.equal(ui.node("tokenCreate").disabled, false);
  ui.submit();
  ui.confirm();
  const saved = ui.requests()[0].payload;
  assert.deepEqual(saved, { scopes, device_ids:[], app_access:"all",
    service_ids:[], folder_ids:[], permission_key:"r1" });
  const reopened = permissionsFixture(saved);
  for (const [group, id] of [["Devices","work"], ["Services","web"], ["Folders","other"]]) {
    assertRange(reopened, group, "all", true);
    reopened.choose(group, id, false);
    assertRange(reopened, group, group === "Services" ? "none" : "some");
    reopened.change("tokenAll" + group, true);
    assertRange(reopened, group, "all");
    assert.ok(reopened.checked(group).includes(id));
    assert.equal(reopened.node("tokenUnchanged").hidden, true);
    reopened.change("tokenFuture" + group, true);
    assertRange(reopened, group, "all", true);
    assert.equal(reopened.node("tokenUnchanged").hidden, false);
  }
});

test("turning off future access keeps all current selections and saves fixed lists", () => {
  const scopes = ["read", "files_read"];
  const ui = permissionsFixture({ scopes });
  const current = { Devices:["pc", "work"], Services:["web"], Folders:["folder", "other"] };
  for (const [group, ids] of Object.entries(current)) {
    assertRange(ui, group, "all", true);
    ui.change("tokenFuture" + group, false);
    assertRange(ui, group, "all");
    assert.deepEqual(ui.checked(group), ids);
  }
  ui.submit();
  ui.confirm();
  const saved = ui.requests()[0].payload;
  assert.deepEqual(saved, { scopes, device_ids:current.Devices, app_access:"selected",
    service_ids:current.Services, folder_ids:current.Folders, permission_key:"r1" });
  const reopened = permissionsFixture(saved);
  for (const group of Object.keys(current)) assertRange(reopened, group, "all");
  assert.equal(reopened.node("tokenUnchanged").hidden, false);
});

test("unchecking one item under all keeps its siblings and saves only those IDs", () => {
  const scopes = ["read", "files_read"];
  const ui = permissionsFixture({ scopes });
  ui.run('data.services.push({id:"album"}); syncTokenLimitSection()');
  ui.choose("Devices", "work", false);
  ui.choose("Services", "album", false);
  ui.choose("Folders", "other", false);
  ui.run("syncTokenLimitSection()");
  for (const [group, id] of [["Devices","pc"], ["Services","web"], ["Folders","folder"]]) {
    assertRange(ui, group, "some");
    assert.deepEqual(ui.checked(group), [id]);
  }
  ui.submit();
  ui.confirm();
  assert.deepEqual(ui.requests()[0].payload, { scopes, device_ids:["pc"], app_access:"selected",
    service_ids:["web"], folder_ids:["folder"], permission_key:"r1" });
});

test("clearing all empties a group and manually checking every item never adds future access", () => {
  const scopes = ["read", "files_read"];
  const ui = permissionsFixture({ scopes });
  const current = { Devices:["pc", "work"], Services:["web"], Folders:["folder", "other"] };
  for (const [group, ids] of Object.entries(current)) {
    assertRange(ui, group, "all", true);
    assert.deepEqual(ui.checked(group), ids);
    ui.change("tokenAll" + group, false);
    assert.deepEqual(ui.checked(group), []);
    assertRange(ui, group, "none");
    assert.equal(ui.node("tokenCreate").disabled, true);
    for (const [i, id] of ids.entries()) {
      ui.choose(group, id);
      assertRange(ui, group, i + 1 === ids.length ? "all" : "some");
    }
    assert.equal(ui.node("tokenCreate").disabled, false);
  }
  ui.run(`
    data.devices.push({id:"new", status:"active"});
    data.services.push({id:"music"}, {id:"new-share", kind:"folder", folder_device_id:"pc"});
    syncTokenLimitSection();
  `);
  for (const [group, ids] of Object.entries(current)) {
    assert.deepEqual(ui.checked(group), ids);
    assertRange(ui, group, "some");
  }
  ui.submit();
  ui.confirm();
  assert.deepEqual(ui.requests()[0].payload, { scopes, device_ids:current.Devices, app_access:"selected",
    service_ids:current.Services, folder_ids:current.Folders, permission_key:"r1" });
});

test("a PC change cancels the last snapshot, never conflates absence with an outage and does not poll", async () => {
  const ui = permissionsFixture({ scopes:["control"] });
  assert.equal(ui.node("tokenScopeRead").checked,true);
  assert.equal(ui.node("tokenScopeRead").disabled,true);
  assert.equal(ui.run('selectedTokenScopes().join()'),"control");
  const calls = [];
  ui.ctx.api = (method,path,_,ctrl) => new Promise(resolve => calls.push({method,path,ctrl,resolve}));
  ui.change("tokenScopeStatus",true);
  ui.choose("Checks","pc/LazyWolf");
  ui.run("syncTokenLimitSection()");
  assert.equal(calls.length,1);
  ui.change("tokenCheckDevice", "work");
  assert.equal(calls.length,2);
  assert.equal(calls[0].ctrl.signal.aborted,true);
  assert.equal(calls[1].path,"/api/devices/work/service-statuses");
  const state = () => ui.node("tokenLimitChecks").children.find(r => r.children[0].dataset.id === "work/LazyWolf").children[2].textContent;
  calls[1].resolve({states:{LazyWolf:"not_installed"}});
  await new Promise(setImmediate);
  calls[0].resolve({states:{LazyWolf:"running"}});
  await new Promise(setImmediate);
  assert.equal(state(),"未安装");
  ui.node("tokenCheckRefresh").listeners.click();
  calls[2].resolve({states:{}});
  await new Promise(setImmediate);
  assert.equal(state(),"未确认");
  ui.node("tokenCheckRefresh").listeners.click();
  ui.node("tokenDialog").close();
  assert.equal(calls[3].ctrl.signal.aborted,true);
});

test("only connected providers appear, offline checks can be removed but cannot be added", () => {
  const ui = permissionsFixture({scopes:["read","service_status"],service_checks:["work/sshd"]});
  ui.run('data.devices[0].can_check_services=false;syncTokenLimitSection()');
  assert.equal(ui.node("tokenCheckDevice").children.length,1);
  ui.choose("Checks","work/TermService");
  assert.equal(ui.node("tokenCreate").disabled,false);
  ui.run('data.devices[1].can_check_services=false;syncTokenLimitSection()');
  assert.equal(ui.node("tokenCreate").disabled,true);
  assert.match(ui.node("tokenCheckHint").textContent,/断开/);
  ui.change("tokenScopeStatus",false);
  assert.equal(ui.node("tokenCreate").disabled,false);
});

test("an empty device-scoped wildcard offers only its sole named provider and requires confirmation", () => {
  const ui = permissionsFixture({ scopes:["read","files_read"], device_ids:["pc","work"] });
  ui.choose("Devices", "pc", false);
  assertRange(ui, "Folders", "none", true);
  assert.match(ui.node("tokenIncludeHosts").textContent, /同时允许.*主机/);
  ui.submit();
  assert.deepEqual(ui.requests(), []);
  ui.node("tokenIncludeHosts").listeners.click();
  assert.match(ui.node("tokenFolderHint").textContent, /当前可访问 2 个/);
  assert.deepEqual(ui.requests(), []);
});

test("a claimed invitation does not force a device scope change to edit files", () => {
  const { change, choose, submit, confirm, requests } = permissionsFixture({
    scopes:["read","invite"], device_ids:["pc"]
  });
  change("tokenScopeFiles","files_read");
  choose("Folders","folder");
  submit();
  confirm();
  assert.deepEqual(requests()[0].payload,{scopes:["read","invite","files_read"],device_ids:["pc"],app_access:"all",service_ids:[],folder_ids:["folder"],permission_key:"r1"});
});

test("a selected folder remains separate from the ordinary app range even with audit enabled", () => {
  const { change, choose, submit, confirm, requests, node } = permissionsFixture({
    scopes:["read","control","audit"], device_ids:["pc"], service_ids:["web"]
  });
  change("tokenScopeFiles", "files_read");
  choose("Folders", "folder");
  submit();
  assert.match(node("confirmDescription").textContent, /仅设备：主机.*仅应用：网页 · 仅文件夹：资料/);
  confirm();
  assert.deepEqual(requests()[0].payload, { scopes:["read","control","audit","files_read"],
    device_ids:["pc"], app_access:"selected", service_ids:["web"], folder_ids:["folder"], permission_key:"r1" });
});

test("control and file access can be disabled without dropping a pre-existing allowlist", () => {
  const { node, change, submit, confirm, requests } = permissionsFixture({
    scopes:["read","control","files_write"], service_ids:["web","folder"], folder_ids:["folder"]
  });
  assert.equal(node("tokenScopeFiles").value, "files_write");
  change("tokenScopeControl", false);
  change("tokenScopeFiles", "");
  submit();
  confirm();
  assert.deepEqual(requests()[0].payload, { scopes:["read"], device_ids:[], app_access:"selected", service_ids:["web"],
    folder_ids:[], permission_key:"r1" });
});

test("editing cannot silently change a restricted group to all, even after live updates or concurrent edits", () => {
  const ui = permissionsFixture({ device_ids:["pc"], service_ids:["web"], scopes:["read"] });
  ui.choose("Devices", "pc", false);
  ui.submit();
  assert.match(ui.node("tokenError").textContent, /选择设备/);
  ui.choose("Devices", "pc");
  ui.choose("Services", "web", false);
  ui.submit();
  assert.match(ui.node("tokenError").textContent, /选择应用/);
  ui.choose("Services", "web");
  ui.change("tokenScopeFiles", "files_read");
  ui.choose("Folders", "folder");
  ui.choose("Folders", "folder", false);
  ui.submit();
  assert.match(ui.node("tokenError").textContent, /勾选.*文件夹/);
  ui.choose("Folders", "other");
  ui.submit();
  ui.run("data.tokens = [{...item,permission_key:'r2'}]; syncTokenLimitSection()");
  ui.confirm();
  assert.match(ui.node("confirmError").textContent, /刷新/);
  assert.deepEqual(ui.requests(), []);
  for (const invalid of [{device_ids:["gone"]},{service_ids:["gone"]},{folder_ids:["gone"],scopes:["read","files_read"]}]) {
    const stale = permissionsFixture(invalid);
    stale.change("tokenScopeAudit", true);
    stale.submit();
    assert.match(stale.node("tokenError").textContent, /范围有变化/);
    assert.deepEqual(stale.requests(), []);
  }
});

test("a missing folder can be replaced deliberately, while deletion during an edit requires reopening", () => {
  const ui = permissionsFixture({ scopes:["read","files_read"], folder_ids:["gone"], service_ids:["gone"] });
  ui.choose("Folders", "gone", false);
  assert.equal(ui.node("tokenNoServices").checked,true);
  ui.submit();
  assert.deepEqual(ui.requests(), []);
  ui.choose("Folders", "other");
  ui.submit();
  ui.confirm();
  assert.deepEqual(ui.requests()[0].payload, { scopes:["read","files_read"], device_ids:[],
    app_access:"none", service_ids:[], folder_ids:["other"], permission_key:"r1" });
  const live = permissionsFixture({ scopes:["read","files_read"], folder_ids:["other"] });
  live.run("data.services.pop(); syncTokenLimitSection()");
  live.choose("Folders", "other", false);
  live.choose("Folders", "folder");
  live.submit();
  assert.match(live.node("tokenError").textContent, /刷新/);
  assert.deepEqual(live.requests(), []);
});

test("closing an edit never leaves scopes or ranges selected for a new assistant", () => {
  const ui = permissionsFixture({ scopes:["invite","control","audit","files_write"],
    device_ids:["pc"], service_ids:["folder"], folder_ids:["folder"] });
  const { node, run } = ui;
  node("tokenDialog").close();
  node("tokenCreateOpen").listeners.click();
  assert.equal(node("tokenBasics").hidden, false);
  assert.equal(node("tokenName").required, true);
  assert.equal(node("tokenLimitSection").open, false);
  assert.equal(node("tokenEditInfo").textContent, "");
  assert.equal(node("tokenScopeFiles").value, "");
  assertRange(ui, "Devices", "all");
  assertRange(ui, "Services", "all");
  assertRange(ui, "Folders", "none");
  assert.deepEqual(JSON.parse(run("JSON.stringify(tokenPermissions(tokenSelection()))")),
    { scopes:["read"], device_ids:["pc","work"], app_access:"selected", service_ids:["web"], folder_ids:[] });
});

test("expired or revoked assistants are not editable", () => {
  for (const status of ["revoked","expired"]) assert.equal(permissionsFixture({ status }).edit, undefined);
});
