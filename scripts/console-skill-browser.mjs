// Invoked only by the synthetic HTTPS fixture. Never attach to a user's browser.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, readdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";
import https from "node:https";

const step = (text) => console.log("STEP " + text);

async function download(session, scratch) {
  const dir = await mkdtemp(path.join(scratch, "download-"));
  await session.send("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: dir, eventsEnabled: true });
  const complete = new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(Error("download timeout")), 10000);
    const receive = (event) => {
      const msg = JSON.parse(event.data);
      if (msg.method !== "Browser.downloadProgress" || msg.params.state === "inProgress") return;
      clearTimeout(timeout);
      session.ws.removeEventListener("message", receive);
      resolve(msg.params.state);
    };
    session.ws.addEventListener("message", receive);
  });
  await session.eval('document.getElementById("tokenSkillDownload").click()');
  assert.equal(await complete, "completed");
  const files = await readdir(dir, { withFileTypes: true });
  assert.equal(files.length, 1);
  assert(files[0].isFile() && files[0].name.endsWith(".md"));
  return readFile(path.join(dir, files[0].name), "utf8");
}

// This separate process receives only the exported skill via stdin. It has
// neither the admin's session nor any connection to the browser.
function reader(markdown) {
  const cli = fileURLToPath(new URL("./console-skill-reader.mjs", import.meta.url));
  const run = spawnSync(process.execPath, [cli], {
    input: markdown, windowsHide: true, encoding: "utf8", timeout: 24000,
    env: { NODE_EXTRA_CA_CERTS: process.env.NODE_EXTRA_CA_CERTS }
  });
  const result = JSON.parse(run.stdout);
  assert.equal(run.status, result.status["agent/interfaces"] === 401 ? 1 : 0);
  return result;
}

export async function verifySkill(s, lab) {
  assert.match(lab.base, /^https:\/\/127\.0\.0\.1:\d+$/);
  await s.send("Page.enable");
  await s.send("Page.navigate", { url: lab.base + "/lazywolf/" });
  assert(await s.waitFor('document.querySelector("#pw")?.getClientRects().length && !document.querySelector("#loginSubmit").disabled'));
  await s.eval('document.querySelector("#pw").value = ' + JSON.stringify(lab.password) + '; document.querySelector("#login").requestSubmit(); true');
  assert(await s.waitFor('document.querySelectorAll("#devices .device-row").length === 2'));
  step("login and two synthetic devices");
  const click = (selector) => s.eval("document.querySelector(" + JSON.stringify(selector) + ").click()");
  await click('[data-page="services"]');
  await click("#folderSection summary");
  assert(await s.waitFor('document.querySelector("#folderApps .badge")?.textContent === "可浏览"'));
  await click("#folderApps .service-actions button");
  assert(await s.waitFor('document.querySelector("#folderApps .badge")?.textContent === "可浏览"'));
  assert(!await s.eval('document.querySelector("#folderApps").textContent.includes("note.txt")'));
  step("directory check with no file names disclosed");
  await click('[data-page="settings"]');
  await click("#agentOpen");
  let template;
  async function issue(scope) {
    await click("#tokenCreateOpen");
    assert(await s.eval('tokenDialog.open && tokenScopeRead.checked && !tokenScopeInvite.checked && !tokenScopeControl.checked && !tokenScopeAudit.checked && !tokenScopeDashboard.checked && !tokenScopeFiles.value'));
    assert(await s.eval("tokenAllDevices.checked && tokenAllServices.checked && !tokenFutureDevices.checked && !tokenFutureServices.checked"));
    await s.eval('document.querySelector("#tokenName").value = ' + JSON.stringify(scope));
    await s.eval('tokenName.dispatchEvent(new Event("input",{bubbles:true}))');
    if (scope !== "Read") {
      await click("#tokenScopeRead");
      if (scope.startsWith("files_")) {
        await s.eval('tokenScopeFiles.value = ' + JSON.stringify(scope) + '; tokenScopeFiles.dispatchEvent(new Event("change", {bubbles:true}))');
        await click("#tokenLimitFolders input");
      } else await click("#tokenScope" + scope);
      if (scope === "Invite") {
        if (!await s.eval("tokenLimitSection.open")) await click("#tokenLimitSection summary");
        await click("#tokenFutureDevices");
        assert(await s.eval("tokenFutureDevices.checked && !tokenCreate.disabled"));
      }
      if (scope === "Status") {
        assert(await s.eval("tokenCreate.disabled && !tokenStatusScope.hidden"));
        await click("#tokenLimitChecks label:not([hidden]) input");
        assert(await s.eval("!tokenCreate.disabled"));
      }
      if (scope === "Dashboard") {
        assert(await s.eval("tokenCreate.disabled && !tokenDashboardScope.hidden"));
        await click("#tokenLimitDashboards input");
        assert(await s.eval("!tokenCreate.disabled && tokenLimitSection.hidden"));
      }
    }
    await click("#tokenCreate");
    if (scope === "Dashboard") {
      assert(await s.waitFor('confirmDialog.open && confirmDescription.textContent.includes("Dashboard")'));
      await click("#confirmSubmit");
    }
    assert(await s.waitFor('!tokenSecretBox.hidden && !tokenReveal.open && !tokenAddressHint.hidden && document.querySelector("#tokenList .danger-text")'));
    const file = await download(s, lab.scratch);
    // The loopback console instructs the user to supply the reachable origin.
    // No path, admin session or API credentials are supplied to the reader.
    assert(file.includes("你的控制台 HTTPS 地址"));
    const skill = file.replaceAll("你的控制台 HTTPS 地址", lab.base);
    const auth = skill.match(/^认证：.Authorization: (Bearer [^\s`]+)/m)?.[1];
    assert(auth && !auth.includes("PASTE_TOKEN_HERE"));
    assert(skill.includes("GET " + lab.base + "/lazywolf/api/agent/interfaces"));
    const generic = skill.replace(auth, "Bearer PASTE_TOKEN_HERE");
    if (!template) template = generic;
    assert(generic === template, "Skill changed with the selected permissions");
    assert(!/folder-apps|service-checks|agent\/(tasks|dashboards)|\/devices|\/grants|audit\/records/.test(skill));
    const catalog = JSON.parse(await request(auth, "GET", "agent/interfaces"));
    assert.equal(catalog.version, 1);
    const routes = catalog.interfaces.map(row => row.method + " " + row.path).sort();
    const lists = ["GET /devices", "GET /services", "GET /grants", "GET /events"];
    const folders = ["GET /folder-apps", "GET /folder-apps/{id}/file", "GET /folder-apps/{id}/files", "GET /folder-apps/{id}/status"];
    const advertised = {
      Read: lists,
      Dashboard: ["GET /agent/dashboards", "POST /agent/dashboards/{id}/snapshot"],
      Status: ["GET /service-checks", "GET /service-checks/{device_id}/{service}", "GET /agent/tasks/{device}/service-status"],
      Audit: ["GET /audit/records"],
      Control: [...lists, "DELETE /grants/{device}/{service}", "PUT /grants/{device}/{service}"],
      files_read: folders,
      files_write: [...folders, "PUT /folder-apps/{id}/file", "PUT /folder-apps/{id}/file-parts",
        "POST /folder-apps/{id}/mkdir", "DELETE /folder-apps/{id}/file"],
      Invite: ["POST /devices", "POST /devices/{id}/claims", "GET /events"]
    };
    assert.deepEqual(routes, advertised[scope].sort());
    await click("#tokenSecretDone");
    assert(await s.eval('tokenSecretBox.hidden && !tokenSecret.value && !tokenSkill.textContent'));
    step(scope + " only: downloaded Markdown, cleared credential");
    return { skill, request: request.bind(null, auth) };
  }
  async function revoke() {
    assert.equal(await s.eval('document.querySelectorAll("#tokenList .danger-text").length'), 1);
    await click("#tokenList .danger-text");
    await click("#confirmSubmit");
    assert(await s.waitFor('!confirmDialog.open && !document.querySelector("#tokenList .danger-text") && document.querySelector("#tokenList").textContent.includes("已撤销")'));
  }
  const { skill, request: read } = await issue("Read");
  const report = reader(skill);
  assert.deepEqual(report.status, { "agent/interfaces": 200, devices: 200, services: 200, grants: 200 });
  assert.equal(report.totalDevices, 2);
  assert.equal(report.onlineCount, 1);
  assert.deepEqual(report.online, [{ device: "D1", grantedApps: ["S1"], unresolved: 0 }]);
  step("independent reader: devices, services, grants 200; 1/2 online with correct grant");

  async function request(auth, method, route, expected = 200, body, partHeaders) {
    const url = new URL("/lazywolf/api/" + route, lab.base);
    assert.equal(url.origin, lab.base);
    const response = await new Promise((resolve, reject) => {
      const headers = { ...partHeaders, Authorization: auth };
      if (body !== undefined) headers["Content-Type"] = Buffer.isBuffer(body) ? "application/octet-stream" : "application/json";
      const req = https.request(url, { method, headers, signal: AbortSignal.timeout(8000) }, resolve);
      req.on("error", reject);
      req.end(Buffer.isBuffer(body) ? body : JSON.stringify(body));
    });
    assert.equal(response.statusCode, expected);
    const chunks = [];
    for await (const chunk of response) chunks.push(chunk);
    const bytes = Buffer.concat(chunks);
    assert(!bytes.includes(auth.slice(7)));
    return ["application/octet-stream", "image/png"].includes(response.headers["content-type"]) ? bytes : bytes.toString("utf8");
  }
  const events = JSON.parse(await read("GET", "events"));
  assert(Array.isArray(events.events) && typeof events.cursor === "string");
  await read("GET", "audit/records", 403);
  await read("GET", "folder-apps", 403);
  await read("POST", "devices", 403);
  await read("GET", "settings", 403);
  await read("GET", "audit/export", 403);
  step("default read: events accessible; audit, folders, invites, settings and log export denied");
  await click("#tokenList .token-audit summary");
  assert(await s.waitFor(`["读取设备列表", "读取应用列表", "读取授权"].every(title =>
    Array.from(document.querySelectorAll("#tokenList .token-audit-list li span"))
      .some(row => row.textContent.includes(title + " · 成功")))`));
  await revoke();
  assert.deepEqual(reader(skill).status, { "agent/interfaces": 401 });
  step("audit visible, revoked in browser, original reader rejected with 401");

  const { request: control } = await issue("Control");
  const online = JSON.parse(await control("GET", "devices")).find(d => d.online);
  const photo = JSON.parse(await control("GET", "services")).find(svc => svc.name === "相册");
  const original = JSON.parse(await control("GET", "grants"));
  const grant = "grants/" + online.id + "/" + photo.id;
  await control("PUT", grant, 204);
  assert(JSON.parse(await control("GET", "grants")).some(g => g.device_id === online.id && g.service_id === photo.id));
  await control("DELETE", grant, 204);
  assert.deepEqual(JSON.parse(await control("GET", "grants")), original);
  await control("GET", "audit/records", 403);
  await control("GET", "folder-apps", 403);
  // Edit the active assistant through the browser. Keep using the credential
  // from the original downloaded file, without reissuing or re-importing it.
  async function editFiles(enable) {
    assert(await s.eval(`(() => {
      const edit = Array.from(document.querySelectorAll("#tokenList button")).find(b => b.textContent === "编辑权限");
      edit?.click();
      return tokenDialog.open && tokenScopeControl.checked && !tokenScopeInvite.checked && !tokenScopeAudit.checked;
    })()`));
    if (enable) {
      assert(await s.eval('!tokenScopeFiles.value && !tokenAllFolders.checked'));
      await s.eval('tokenScopeFiles.value="files_read"; tokenScopeFiles.dispatchEvent(new Event("change",{bubbles:true}))');
      assert(await s.eval('!tokenFolderScope.hidden && !tokenAllFolders.checked && !tokenLimitFolders.querySelector("input:checked")'));
      await click("#tokenLimitFolders input");
    } else {
      assert(await s.eval('tokenScopeFiles.value==="files_read" && tokenAllFolders.checked && !tokenFutureFolders.checked && tokenLimitFolders.querySelectorAll("input:checked").length===1'));
      await s.eval('tokenScopeFiles.value=""; tokenScopeFiles.dispatchEvent(new Event("change",{bubbles:true}))');
    }
    await click("#tokenCreate");
    assert(await s.waitFor('confirmDialog.open && tokenDialog.open'));
    await click("#confirmSubmit");
    assert(await s.waitFor('!confirmDialog.open && !tokenDialog.open && tokenSecretBox.hidden && !tokenSecret.value && !tokenSkill.textContent && !tokenCreateOpen.disabled'));
  }
  async function currentFolderRoutes() {
    const live = JSON.parse(await control("GET", "agent/interfaces"));
    return live.interfaces.filter(row => row.path.startsWith("/folder-apps")).map(row => row.method);
  }
  assert.deepEqual(await currentFolderRoutes(), []);
  await editFiles(true);
  assert.deepEqual(await currentFolderRoutes(), ["GET", "GET", "GET", "GET"]);
  const edited = JSON.parse(await control("GET","folder-apps"));
  assert(edited.length === 1 && !edited[0].root);
  const shared = "folder-apps/" + encodeURIComponent(edited[0].id);
  assert.equal(String(await control("GET",shared+"/file?path=note.txt")), "fixture only");
  await control("DELETE", shared+"/file?path=note.txt",403);
  assert(JSON.parse(await control("GET","services")).some(app => app.id === photo.id));
  await editFiles(false);
  assert.deepEqual(await currentFolderRoutes(), []);
  step("unchanged credential discovered folder routes before, during and after the grant");
  await control("GET",shared+"/files",403);
  assert.deepEqual(JSON.parse(await control("GET","grants")), original);
  step("edited in place: same credential 403 -> selected folder read 200, delete 403 -> removed 403; grants unchanged");
  async function checkRange(group, all, checked, future = false) {
    const state = await s.eval(`(() => {
      const list = document.getElementById("tokenLimit${group}");
      const boxes = [...list.querySelectorAll("input[type=checkbox]")];
      return {
        all: document.getElementById("tokenAll${group}").checked,
        partial: document.getElementById("tokenAll${group}").indeterminate,
        future: document.getElementById("tokenFuture${group}").checked,
        visible: boxes.filter(box => box.checkVisibility()).length,
        checked: boxes.filter(box => box.checked).length,
        badge: list.textContent.includes("已包含")
      };
    })()`);
    assert.deepEqual(state, { all, partial: checked > 0 && !all, future, visible: {Folders:1, Devices:2, Services:3}[group], checked, badge:false }, group);
  }
  await click("#tokenList .token-row-actions button");
  assert(await s.eval('tokenDialog.open && tokenScopeControl.checked && !tokenScopeFiles.value'));
  await click("#tokenScopeControl");
  if (!await s.eval("tokenScopeRead.checked")) await click("#tokenScopeRead");
  await s.eval('tokenScopeFiles.value="files_read"; tokenScopeFiles.dispatchEvent(new Event("change",{bubbles:true}))');
  if (!await s.eval("tokenLimitSection.open")) await click("#tokenLimitSection summary");
  await checkRange("Devices", true, 2);
  await checkRange("Services", true, 3);
  await click("#tokenFutureServices");
  await checkRange("Services", true, 3, true);
  await click("#tokenFutureDevices");
  await checkRange("Devices", true, 2, true);
  await click("#tokenAllFolders");
  await checkRange("Folders", true, 1);
  await click("#tokenAllFolders");
  await checkRange("Folders", false, 0);
  assert(await s.eval("tokenCreate.disabled"));
  await click("#tokenAllFolders");
  await click(`#tokenLimitDevices input:not([data-id="${online.id}"])`);
  await checkRange("Devices", false, 1);
  await click(`#tokenLimitDevices input:not([data-id="${online.id}"])`);
  await checkRange("Devices", true, 2);
  await click(`#tokenLimitDevices input:not([data-id="${online.id}"])`);
  await checkRange("Devices", false, 1);
  await checkRange("Folders", true, 1);
  await click("#tokenLimitServices input");
  await checkRange("Services", false, 2);
  await click("#tokenLimitServices input");
  await checkRange("Services", true, 3);
  await click("#tokenNoServices");
  await checkRange("Services", false, 0);
  assert(await s.eval('tokenAllFolders.checked && tokenAllFoldersOption.checkVisibility() && !tokenCreate.disabled'));
  step("native checkboxes: all, clear, narrow, manually select current apps and deny apps");
  await click("#tokenCreate");
  assert(await s.waitFor('confirmDialog.open && confirmDescription.textContent.includes("不含普通应用")'));
  await click("#confirmSubmit");
  assert(await s.waitFor('!confirmDialog.open && !tokenDialog.open && !tokenCreateOpen.disabled'));
  await click("#tokenList .token-row-actions button");
  assert(await s.eval('tokenNoServices.checked && !tokenAllServices.checked && tokenAllFolders.checked && tokenCreate.disabled'));
  await checkRange("Devices", false, 1);
  await checkRange("Services", false, 0);
  await checkRange("Folders", true, 1);
  assert.deepEqual(JSON.parse(await control("GET", "devices")).map(d => d.id), [online.id]);
  assert.equal(String(await control("GET",shared+"/file?path=note.txt")), "fixture only");
  assert(!JSON.parse(await control("GET","services")).some(app => app.id === photo.id));
  assert.deepEqual(JSON.parse(await control("GET","grants")), []);
  await control("PUT", grant, 403);
  step("reopened same assistant: all shared folders readable; ordinary applications hidden and grant changes denied");
  await click("#tokenAllDevices");
  await click("#tokenAllServices");
  await checkRange("Devices", true, 2);
  await checkRange("Services", true, 3);
  assert(await s.eval("!tokenNoServices.checked"));
  await s.eval('tokenScopeFiles.value=""; tokenScopeFiles.dispatchEvent(new Event("change",{bubbles:true}))');
  await click("#tokenScopeRead");
  await click("#tokenScopeControl");
  await click("#tokenCreate");
  assert(await s.waitFor('confirmDialog.open'));
  await click("#confirmSubmit");
  assert(await s.waitFor('!confirmDialog.open && !tokenDialog.open && !tokenCreateOpen.disabled'));
  await control("GET",shared+"/files",403);
  assert.deepEqual(JSON.parse(await control("GET","grants")), original);
  await click("#tokenList .token-row-actions button");
  await checkRange("Devices", true, 2);
  await checkRange("Services", true, 3);
  assert(await s.eval("tokenCreate.disabled && !tokenUnchanged.hidden"));
  await click('#tokenDialog [data-close="tokenDialog"]');
  await revoke();
  await control("GET", "devices", 401);
  step("control: grant added/removed, files and audit denied, revoked");

  const { request: board } = await issue("Dashboard");
  const targets = JSON.parse(await board("GET", "agent/dashboards"));
  assert.equal(targets.length, 1);
  assert.deepEqual(Object.keys(targets[0]).sort(), ["id", "name"]);
  const snapshot = "agent/dashboards/" + encodeURIComponent(targets[0].id) + "/snapshot";
  await board("GET", "services", 403);
  await board("GET", "devices", 403);
  await board("POST", snapshot, 400, { url: "https://example.test" });
  if (lab.render === "1") {
    const png = await board("POST", snapshot);
    assert(Buffer.isBuffer(png) && png.subarray(0, 8).equals(Buffer.from("89504e470d0a1a0a", "hex")));
    assert.equal(png.readUInt32BE(16), 1280);
    assert.equal(png.readUInt32BE(20), 720);
    step("dashboard: downloaded Skill and captured one PNG over loopback HTTPS");
  }
  await revoke();
  await board("POST", snapshot, 401);
  step("dashboard: explicit selection, no inventory or URL override, revoked");

  const { request: status, skill: statusSkill } = await issue("Status");
  assert(!/GET \/devices|folder-apps|\b(?:PUT|POST|DELETE)\b/.test(statusSkill));
  const allowed = JSON.parse(await status("GET", "service-checks"));
  assert.equal(allowed.length, 1);
  assert.equal(allowed[0].service, "TermService");
  const checks = "service-checks/" + allowed[0].device_id;
  const task = "agent/tasks/" + encodeURIComponent(allowed[0].device_id) + "/service-status";
  await status("GET", checks + "/TermService", 502);
  await status("GET", task, 502);
  await status("GET", checks + "/sshd", 403);
  await status("GET", "devices", 403);
  await status("GET", "folder-apps", 403);
  await revoke();
  await status("GET", "service-checks", 401);
  await status("GET", task, 401);
  step("service checks: individual and grouped queries report absent client, other services and files denied, revoked");

  const { request: history } = await issue("Audit");
  const audit = JSON.parse(await history("GET", "audit/records"));
  assert(audit.available && audit.recent.length > 0);
  await history("GET", "devices", 403);
  await history("GET", "folder-apps", 403);
  await history("GET", "audit/export", 403);
  await revoke();
  await history("GET", "audit/records", 401);
  step("audit only: records accessible, export denied, revoked");

  const { request: view } = await issue("files_read");
  const folders = JSON.parse(await view("GET", "folder-apps"));
  assert(folders.length === 1 && !folders[0].root);
  const folder = "folder-apps/" + encodeURIComponent(folders[0].id);
  assert.deepEqual(JSON.parse(await view("GET", folder + "/status")), { status: "readable" });
  assert((await view("GET", folder + "/files?path=")).includes("note.txt"));
  await view("PUT", folder + "/file?path=note.txt", 403, Buffer.from([1]));
  await view("DELETE", folder + "/file?path=note.txt", 403);
  assert.equal(String(await view("GET", folder + "/file?path=note.txt")), "fixture only");
  await view("GET", "devices", 403);
  await revoke();
  await view("GET", "folder-apps", 401);
  step("files_read: directory and file accessible, overwrite and delete denied, revoked");

  const { request: write } = await issue("files_write");
  await write("GET", "folder-apps");
  await write("POST", folder + "/mkdir", 204, { path: "test" });
  const note = folder + "/file?path=" + encodeURIComponent("test/note.json");
  await write("PUT", note, 204, { note: "来自助手" });
  assert.deepEqual(JSON.parse(await write("GET", note)), { note: "来自助手" });
  await write("DELETE", note, 204);
  await write("GET", note, 404);
  const bin = folder + "/file?path=" + encodeURIComponent("test/图 #1+.bin");
  const payload = Buffer.from([0, 255, 128, 13, 10, 42, 0]);
  await write("PUT", bin, 204, payload);
  assert.deepEqual(await write("GET", bin), payload);
  const size = 4 << 20;
  const large = Buffer.alloc(size + 131, 0xa7);
  large.fill(0x3c, size);
  const digest = data => createHash("sha256").update(data).digest("hex");
  const partial = bin.replace("/file?", "/file-parts?");
  const part = (start, end, status) => write("PUT", partial, status, large.subarray(start, end + 1), {
    "Content-Range": "bytes " + start + "-" + end + "/" + large.length,
    "X-Content-SHA256": digest(large)
  });
  await part(0, size - 1, 202);
  assert.deepEqual(await write("GET", bin), payload);
  await part(size, large.length - 1, 204);
  assert.equal(digest(await write("GET", bin)), digest(large));
  step("multipart: old bytes intact at 4 MiB, final full digest matched");
  await write("DELETE", bin, 204);
  await write("DELETE", folder + "/file?path=test", 204);
  await write("GET", "grants", 403);
  await write("GET", "audit/records", 403);
  await revoke();
  await write("GET", "folder-apps", 401);
  step("files_write: binary and JSON round trips, deleted, grants and audit denied, revoked");

  const { request: invite } = await issue("Invite");
  await invite("GET", "events");
  await invite("GET", "devices", 403);
  const device = JSON.parse(await invite("POST", "devices", 201, { name: "测试手机", purpose: "home" }));
  assert(device.id && device.status === "pending");
  const claims = "devices/" + device.id + "/claims";
  const link = JSON.parse(await invite("POST", claims, 201, { kind: "link" }));
  assert(link.path?.startsWith("/claim/") && link.urls?.length);
  const qr = JSON.parse(await invite("POST", claims, 201, { kind: "qr" }));
  assert(qr.id && qr.app_only && qr.qrs?.length === 1 && qr.qrs[0].uri.startsWith("lazywolf://"));
  assert(Buffer.from(qr.qrs[0].png, "base64").subarray(0, 8).equals(Buffer.from("89504e470d0a1a0a", "hex")));
  await invite("POST", "claims/" + qr.id + "/deliver", 403);
  await revoke();
  await invite("GET", "events", 401);
  step("invite: events accessible, link and app QR issued, config delivery denied, revoked");
}
