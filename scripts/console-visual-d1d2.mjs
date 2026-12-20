// Console visual check for the D1/D2 UI (log filters + revoked-device delete).
// Starts the isolated fixture, drives headless Chrome over CDP, and writes
// PNGs plus a small JSON report. Never touches a real data directory.
// Application sharing walkthrough: ./build.ps1 -Target console-apps-visual
// Layout walkthrough: ./build.ps1 -Target console-layout
// HTTPS agent walkthrough: ./build.ps1 -Target console-agent
// Chrome is located from CHROME_PATH or the usual Windows install paths.

import { spawn } from "node:child_process";
import { lstat, mkdir, mkdtemp, realpath, writeFile, rm } from "node:fs/promises";
import { existsSync } from "node:fs";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createFixtureServer } from "./console-ui-fixture.mjs";

process.env.NO_PROXY = "127.0.0.1,localhost";
process.env.no_proxy = "127.0.0.1,localhost";

const apps = process.argv[2] === "--apps";
const layout = process.argv[2] === "--layout";
const agent = process.argv[2] === "--agent";
const verifySync = apps && process.env.LAZYWOLF_VERIFY_SYNC === "1";
const outDir = process.env.LAZYWOLF_UI_CAPTURE_DIR && (apps || layout)
  ? path.resolve(process.env.LAZYWOLF_UI_CAPTURE_DIR, layout ? "layout" : "apps")
  : layout ? fileURLToPath(new URL("../artifacts/console-layout-20261213/", import.meta.url))
  : verifySync ? fileURLToPath(new URL("../artifacts/official-updates-20261213/web/", import.meta.url))
  : apps ? fileURLToPath(new URL("../artifacts/browser-service-20261213/web/", import.meta.url))
  : path.resolve(process.argv[2] || fileURLToPath(new URL("../artifacts/console-d1d2-20261208/", import.meta.url)));
const CHROME = process.env.CHROME_PATH || [
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
  "C:/Program Files/Microsoft/Edge/Application/msedge.exe",
].find((p) => existsSync(p));
if (!CHROME) throw new Error("chrome not found; set CHROME_PATH");

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const pageFailures = [];

async function bounded(task, ms) {
  let timer;
  try {
    return await Promise.race([task, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("browser test timed out")), ms);
    })]);
  } finally {
    clearTimeout(timer);
  }
}

async function cdp(port, pathName) {
  const res = await fetch(`http://127.0.0.1:${port}${pathName}`, { signal: AbortSignal.timeout(8000) });
  return res.json();
}

class Session {
  constructor(ws) { this.ws = ws; this.id = 0; this.pending = new Map(); }
  static async open(url) {
    const ws = new WebSocket(url);
    await bounded(new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; }), 8000);
    const s = new Session(ws);
    ws.onclose = () => {
      for (const { reject } of s.pending.values()) reject(new Error("browser disconnected"));
      s.pending.clear();
    };
    ws.onmessage = (event) => {
      const msg = JSON.parse(event.data);
      if (msg.id && s.pending.has(msg.id)) {
        const { resolve, reject } = s.pending.get(msg.id);
        s.pending.delete(msg.id);
        msg.error ? reject(new Error(msg.error.message)) : resolve(msg.result);
      }
    };
    return s;
  }
  async send(method, params = {}) {
    if (this.ws.readyState !== WebSocket.OPEN) throw new Error("browser disconnected");
    const id = ++this.id;
    try {
      return await bounded(new Promise((resolve, reject) => {
        this.pending.set(id, { resolve, reject });
        this.ws.send(JSON.stringify({ id, method, params }));
      }), 12000);
    } finally {
      this.pending.delete(id);
    }
  }
  async eval(expression) {
    const r = await this.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.text + " " + (r.exceptionDetails.exception?.description || ""));
    return r.result?.value;
  }
  async waitFor(expression, timeout = 8000) {
    const started = Date.now();
    for (;;) {
      try { if (await this.eval(expression)) return true; } catch { /* page may be mid-navigation */ }
      if (Date.now() - started > timeout) return false;
      await sleep(120);
    }
  }
  async shot(file) {
    const { data } = await this.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
    await writeFile(file, Buffer.from(data, "base64"));
  }
}

async function main() {
  let lab;
  if (agent) {
    assert.equal(process.env.LAZYWOLF_AGENT_FIXTURE, "1");
    let input = "";
    for await (const chunk of process.stdin.setEncoding("utf8")) input += chunk;
    lab = JSON.parse(input);
    assert.match(lab.base, /^https:\/\/127\.0\.0\.1:\d+$/);
    assert.match(lab.pin, /^[A-Za-z0-9+/]{43}=$/);
  } else await mkdir(outDir, { recursive: true });
  const root = await realpath(agent ? lab.scratch : outDir);
  const profile = await mkdtemp(path.join(root, "chrome-test-"));
  const original = await lstat(profile, { bigint: true });
  const fixture = createFixtureServer({ port: 0, scenario: apps || layout ? "apps" : "default", layoutAssistant: layout });
  let chrome, session;
  try {
    const port = await fixture.listen();
    // The loopback fixture rejects foreign hosts and never forwards requests.
    chrome = spawn(CHROME, [
      "--headless=new", "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0",
      `--user-data-dir=${profile}`, "--no-first-run", "--no-default-browser-check",
      "--disable-background-networking", "--disable-sync", "--disable-component-update",
      "--disable-extensions", "--disable-quic", "--disable-default-apps",
      ...(agent ? ["--ignore-certificate-errors-spki-list=" + lab.pin] : []),
      `--proxy-server=http://127.0.0.1:${port}`, "--proxy-bypass-list=127.0.0.1",
      "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
      "--window-size=1280,900", "about:blank",
    ], { windowsHide: true, stdio: ["ignore", "ignore", "pipe"] });
    async function run() {
      session = await openTestPage(chrome);
      if (!agent) return walkthrough(session, port);
      const { verifySkill } = await import("./console-skill-browser.mjs");
      await verifySkill(session, lab);
    }
    // Keep time for a blocked reader to finish and for Chrome to exit before
    // the parent test's hard deadline, even if a CDP event never arrives.
    if (agent) await bounded(run(), 45000);
    else await run();
  } finally {
    if (chrome?.pid && chrome.exitCode === null && chrome.signalCode === null) {
      const exited = new Promise((done) => chrome.once("exit", done));
      if (session) {
        session.send("Browser.close").catch(() => {});
        await Promise.race([exited, sleep(1500)]);
        session.ws.close();
      }
      if (chrome.exitCode === null && chrome.signalCode === null) chrome.kill();
      await exited;
    }
    fixture.server.closeAllConnections();
    fixture.server.close();
    const current = await lstat(profile, { bigint: true });
    if (path.dirname(profile) !== root || !/^chrome-test-[a-z0-9]{6}$/i.test(path.basename(profile)) ||
        !current.isDirectory() || current.isSymbolicLink() || await realpath(profile) !== profile ||
        current.dev !== original.dev || current.ino !== original.ino) throw new Error("unexpected test profile path");
    await rm(profile, { recursive: true, maxRetries: 5 });
  }
}

async function openTestPage(chrome) {
  const cdpPort = await new Promise((resolve, reject) => {
    let buf = "";
    const timer = setTimeout(() => reject(new Error("chrome did not report a CDP port")), 20000);
    chrome.once("error", (e) => { clearTimeout(timer); reject(e); });
    chrome.stderr.on("data", (chunk) => {
      buf += chunk.toString();
      const m = buf.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\//);
      if (m) { clearTimeout(timer); resolve(Number(m[1])); }
    });
  });
  const targets = await cdp(cdpPort, "/json/list");
  const page = targets.find((t) => t.type === "page" && t.url === "about:blank");
  const url = new URL(page.webSocketDebuggerUrl);
  assert.equal(url.origin, `ws://127.0.0.1:${cdpPort}`);
  return Session.open(url);
}

async function walkthrough(s, port) {
  await s.send("Page.enable");
  await s.send("Runtime.enable");
  s.ws.addEventListener("message", (event) => {
    const msg = JSON.parse(event.data);
    if (msg.method === "Runtime.consoleAPICalled") {
      pageFailures.push({ type: msg.params.type, text: msg.params.args.map((a) => a.value ?? a.description ?? a.type).join(" ") });
    }
    if (msg.method === "Runtime.exceptionThrown") {
      pageFailures.push({ type: "exception", text: msg.params.exceptionDetails.text + " " + (msg.params.exceptionDetails.exception?.description || "") });
    }
  });
  await s.send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });

  const base = `http://127.0.0.1:${port}`;
  const report = { fixture: base, steps: [] };
  const step = (name, detail) => {
    const entry = { name, ...detail };
    report.steps.push(entry);
    return entry;
  };

  // Log in with the fixture password.
  await s.send("Page.navigate", { url: base + "/" });
  assert(await s.waitFor(`document.querySelector('#pw')?.getClientRects().length && !document.getElementById('loginSubmit').disabled`), "fixture login not visible");
  if (layout) await layoutWalkthrough(s, step, true);
  if (apps) {
    assert(await s.eval(`!!document.querySelector('#login a.site-link[href="/lazywolf/home/"][target="_blank"][rel~="noopener"][rel~="noreferrer"]')?.getClientRects().length`));
    await s.shot(path.join(outDir, "00-home-login.png"));
  }
  await s.eval(`(() => {
    const pw = document.getElementById("pw");
    pw.value = "ui-preview-only";
    const form = pw.closest("form");
    form.requestSubmit();
    return true;
  })()`);
  if (!await s.waitFor(`document.getElementById("page-devices") && !document.getElementById("page-devices").hidden`)) {
    throw new Error("fixture login failed");
  }
  step("login", { ok: true });
  // Let the initial device payload settle before switching pages, then wait for
  // the log list to render instead of sleeping a fixed amount.
  assert(await s.waitFor(`document.querySelectorAll("#devices .device-row").length > 0`), "devices not rendered");
  if (layout) {
    await layoutWalkthrough(s, step, false);
    await navigationWalkthrough(s, step);
    assert(await s.waitFor('document.querySelector("#liveSyncStatus").hidden'), "fixture status stream did not reconnect");
    assert.equal(pageFailures.filter(entry => entry.type === "exception" || entry.type === "error").length, 0, "console page errors");
    const result = await fetch(base + "/__test/state", { headers: { "X-LazyWolf": "1" } });
    const { requests } = await result.json();
    assert(!requests.some(r => r.method !== "GET" && r.path !== "/api/login"), "layout checks must not change fixture state");
  }
  else if (apps) await sharingWalkthrough(s, base, step);
  else await logsWalkthrough(s, step);
  await writeFile(path.join(outDir, "report.json"), JSON.stringify(report, null, 2));
  if (layout) console.log("Layout captures:", report.steps.filter(step => step.innerWidth).length);
  else console.log(JSON.stringify(report, null, 2));
}

// Runs inside the synthetic page. Return only dimensions and selectors, never form contents.
function measureLayout() {
  const modal = document.activeElement.closest("dialog[open]") || document.querySelector("dialog[open]");
  const root = document.documentElement;
  const box = el => el.getBoundingClientRect();
  const visible = el => el.getClientRects().length > 0;
  const workspace = box(document.querySelector(".workspace"));
  const errors = [];
  const panel = modal || document.querySelector(".app-shell:not([hidden])") || document.querySelector("#login");
  const result = { innerWidth, scrollWidth: root.scrollWidth, scrollY,
    left: workspace.left, width: workspace.width, pageOverflow: root.scrollHeight > root.clientHeight, errors };
  if (modal) {
    const r = box(modal);
    const h = box(modal.querySelector(".dialog-heading"));
    result.gaps = [h.left - r.left, r.right - h.right];
    result.scrollable = modal.scrollHeight > modal.clientHeight;
    if (Math.abs(result.gaps[0] - result.gaps[1]) > 1) errors.push("asymmetric dialog");
    if (r.left < -1 || r.right > innerWidth + 1 || r.top < -1 || r.bottom > innerHeight + 1 ||
        modal.scrollWidth > modal.clientWidth + 1) errors.push("clipped dialog");
  }
  for (const button of panel.querySelectorAll("button, a.nav-item, .log-filter-row input, .log-filter-row select")) {
    if (!visible(button)) continue;
    const r = box(button);
    const container = button.closest(".log-filter, .dialog, .navigation, .device-row, .service-row") || panel;
    const bounds = box(container);
    if (r.left < bounds.left - 1 || r.right > bounds.right + 1) errors.push("outside " + (button.id || button.className));
  }
  for (const row of panel.querySelectorAll(".header-actions,.dialog-actions,.service-actions,.row-action,.token-row-actions,.log-filter-row")) {
    const boxes = [...row.children].filter(visible).map(box);
    for (const [i, a] of boxes.entries()) for (const b of boxes.slice(i + 1)) {
      if (a.bottom <= b.top || b.bottom <= a.top) continue;
      if (a.right > b.left + 1 || Math.abs(a.top + a.height / 2 - b.top - b.height / 2) > 1) {
        errors.push("button overlap or misalignment in " + row.className);
      }
    }
  }
  return result;
}

async function navigationWalkthrough(s, step) {
  const visible = name => 'document.querySelector("[data-page=' + name + '][aria-current=page]") && document.querySelector("#page-' + name + '").checkVisibility()';
  const reload = async (name, extra = "true") => {
    await s.eval("window.beforeReload = true");
    await s.send("Page.reload", { ignoreCache: true });
    assert(await s.waitFor('!window.beforeReload && ' + visible(name) + ' && (' + extra + ')'), "reload lost " + name);
  };
  await s.eval('window.sameDocument = true; document.querySelector("[data-page=services]").click(); folderSection.querySelector("summary").click()');
  assert(await s.eval('window.sameDocument && location.hash === "#/services/folders" && folderSection.open'));
  await reload("services", 'folderSection.open && folderApps.querySelector(".service-row")');
  await s.eval('window.sameDocument = true; document.querySelector("[data-page=settings]").click(); agentOpen.click()');
  assert(await s.eval('window.sameDocument && location.hash === "#/settings/agents" && tokenFold.open'));
  await s.eval('document.querySelector("#tokenList .token-row-actions button").click()');
  assert(await s.eval('tokenDialog.open && location.hash === "#/settings/agents"'));
  await reload("settings", 'tokenFold.open && !tokenDialog.open && tokenFold.getBoundingClientRect().top < innerHeight');
  await s.eval('window.sameDocument = true; document.querySelector("[data-page=logs]").click()');
  assert(await s.waitFor(visible("logs") + ' && logList.querySelector("li")'));
  await s.eval("history.back()");
  assert(await s.waitFor(visible("settings") + ' && tokenFold.open && window.sameDocument'));
  await s.eval("history.forward()");
  assert(await s.waitFor(visible("logs") + ' && window.sameDocument'));
  await reload("logs", 'logList.querySelector("li")');
  await s.eval('document.querySelector(".brand").click()');
  assert(await s.eval(visible("devices") + ' && location.hash === "#/devices"'));
  step("navigation", { reload: ["folders", "agents", "logs"], backForward: true });
}

// Capture settled geometry, including the page behind a panel. A busy indicator
// can run indefinitely, and scrollbars have their own idle/active checks.
const settleMotion = () => Promise.allSettled(document.getAnimations()
  .filter(a => a.transitionProperty !== "scrollbar-color" && Number.isFinite(a.effect.getComputedTiming().endTime))
  .map(a => a.finished)).then(() => true);

async function motionWalkthrough(s, step, point, enabled) {
  const mouse = type => s.send("Input.dispatchMouseEvent", { type, ...point, button: "left", clickCount: 1 });
  await mouse("mousePressed");
  const pressed = await s.eval(`(async () => {
    const button = document.querySelector("#addDeviceOpen");
    const transitions = button.getAnimations().filter(a => a.transitionProperty === "transform");
    await Promise.all(transitions.map(a => a.finished));
    return { active: button.matches(":active"), moving: transitions.length > 0,
      transform: getComputedStyle(button).transform !== "none" };
  })()`);
  await mouse("mouseReleased");
  assert(pressed.active && (enabled ? pressed.transform : !pressed.moving), "button press feedback");
  const result = await s.eval(`(async () => {
    const dialog = document.querySelector("#nameDialog");
    const openings = [];
    for (let i = 0; i < 2; i++) {
      if (i) document.querySelector("#addDeviceOpen").click();
      if (!dialog.matches(":modal") || !dialog.contains(document.activeElement)) throw Error("modal lost focus");
      openings.push([null, "::backdrop"].map(pseudo => {
        const style = getComputedStyle(dialog, pseudo);
        return style.animationName !== "none" && parseFloat(style.animationDuration) > 0;
      }));
      const closed = new Promise(resolve => dialog.addEventListener("close", resolve, { once: true }));
      dialog.querySelector("[data-close]").click();
      await closed;
    }
    const visit = name => {
      document.querySelector("[data-page=" + name + "]").click();
      return document.querySelector("#page-" + name).getAnimations().filter(a => a instanceof CSSAnimation);
    };
    const changes = [visit("services"), visit("settings"), visit("devices")];
    const repeat = visit("devices").some(a => !changes[2].includes(a));
    // No listeners on this clone. Never change a grant or update setting.
    const row = document.createElement("label");
    row.className = "grant-row";
    const toggle = document.querySelector("#syncToggle").cloneNode();
    toggle.removeAttribute("id");
    toggle.disabled = toggle.checked = false;
    row.append(toggle);
    document.body.append(row);
    const state = () => [getComputedStyle(toggle).backgroundColor, getComputedStyle(toggle, "::after").transform];
    const before = state();
    toggle.click();
    const effects = toggle.getAnimations({ subtree: true });
    const properties = effects.map(a => a.transitionProperty);
    await Promise.all(effects.map(a => a.finished));
    const changed = state().every((value, i) => value !== before[i]);
    row.remove();
    return { openings, pages: changes.map(list => !!list.length), repeat, changed,
      track: properties.includes("background-color"), thumb: properties.includes("transform") };
  })()`);
  assert.deepEqual(result, { openings: [[enabled, enabled], [enabled, enabled]], pages: [enabled, enabled, enabled],
    repeat: false, changed: true, track: enabled, thumb: enabled });
  step(enabled ? "motion" : "reduced-motion", { pressed, ...result });
}

async function layoutWalkthrough(s, step, login) {
  const paint = () => s.eval("new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve(true))))");
  const measure = () => s.eval("(" + measureLayout.toString() + ")()");
  for (const [width, height, mobile = false] of [
    [1280, 900], [390, 844, true], [768, 1024], [320, 700, true], [844, 390, true], [980, 720],
  ]) {
    await s.send("Emulation.setEmulatedMedia", { features: [
      { name: "prefers-color-scheme", value: width === 980 ? "dark" : "light" },
      { name: "prefers-reduced-motion", value: width === 1280 ? "no-preference" : "reduce" },
    ] });
    await s.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile });
    await s.send("Emulation.setTouchEmulationEnabled", { enabled: mobile });
    const capture = async suffix => {
      const name = width + "-" + suffix;
      if (mobile) await sleep(180); // Let the browser's transient tap highlight disappear.
      await paint();
      await s.eval("(" + settleMotion.toString() + ")()");
      const metrics = await measure();
      await s.shot(path.join(outDir, name + ".png"));
      assert(metrics.innerWidth === width && metrics.scrollWidth <= width + 1, name + " horizontal overflow: " + metrics.scrollWidth);
      assert.deepEqual(metrics.errors, [], name + ": " + metrics.errors.join(", "));
      return step(name, metrics);
    };
    const target = async (selector, scroll = true) => {
      const find = "document.querySelector(" + JSON.stringify(selector) + ")";
      if (scroll) await s.eval(find + '?.scrollIntoView({behavior:"instant", block:"center", inline:"nearest"})');
      await paint();
      const point = await s.eval(`(() => {
        const button = ${find};
        if (!button || !button.getClientRects().length) return null;
        const r = button.getBoundingClientRect(), x = r.left + r.width / 2, y = r.top + r.height / 2;
        return button.contains(document.elementFromPoint(x,y)) ? {x, y} : null;
      })()`);
      assert(point, width + " unreachable: " + selector);
      return point;
    };
    const click = async (selector, point) => {
      point ??= await target(selector);
      if (mobile) {
        await s.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [point] });
        await s.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
      } else {
        for (const type of ["mousePressed", "mouseReleased"]) {
          await s.send("Input.dispatchMouseEvent", { type, ...point, button: "left", clickCount: 1 });
        }
      }
      await paint();
    };
    const modal = async (trigger, id, name, interact) => {
      const point = await target(trigger);
      const before = await measure();
      await click(trigger, point);
      assert(await s.eval('document.activeElement.closest("dialog[open]")?.id === ' + JSON.stringify(id)), width + " wrong dialog: " + id);
      const during = await capture(name);
      if (interact) await interact();
      if (id === "deviceDialog" && !mobile) {
        // Recreate the rows during a live refresh, then close with the keyboard.
        const deviceID = await s.eval('document.querySelector(' + JSON.stringify(trigger) + ').closest(".device-row").dataset.deviceId');
        await s.eval("renderDevices()");
        for (const type of ["keyDown", "keyUp"]) {
          await s.send("Input.dispatchKeyEvent", { type, key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
        }
        await paint();
        assert(await s.waitFor("document.activeElement.matches(" + JSON.stringify(trigger) + ")", 700), "device keyboard focus not restored");
        assert.equal(await s.eval('document.activeElement.closest(".device-row").dataset.deviceId'), deviceID);
      } else {
        await click("#" + id + " .dialog-heading [data-close]");
      }
      if (id === "confirmDialog" && trigger === "#reviewPurpose") {
        assert(await s.eval('document.querySelector("#deviceDialog").open && document.activeElement.id === "reviewPurpose"'),
          "cancel did not return to the same device review");
        await click('#deviceDialog .dialog-heading [data-close]');
      }
      assert(!await s.eval('!!document.querySelector("dialog[open]")'), "dialog did not close: " + id);
      const after = await measure();
      during.shift = Math.max(...[during, after].flatMap(m => [
        Math.abs(before.left - m.left), Math.abs(before.width - m.width), Math.abs(before.scrollY - m.scrollY),
      ]));
      assert(during.shift <= 1, width + " background shifted: " + id + " (" + during.shift + "px)");
    };
    // The classic Windows gutter is part of this test. Do not hide scrollbars in Chrome.
    const verifyFade = async selector => {
      const dialog = selector !== "html";
      const node = "document.querySelector(" + JSON.stringify(selector) + ")";
      const state = () => s.eval(`(() => {
        const el = ${node};
        const rect = el.getBoundingClientRect();
        return { pageY:scrollY, y:el.scrollTop, range:el.scrollHeight - el.clientHeight,
          x:rect.left, width:rect.width, color:getComputedStyle(el).scrollbarColor };
      })()`);
      const hidden = "rgba(0, 0, 0, 0) rgba(0, 0, 0, 0)";
      assert(await s.waitFor("getComputedStyle(" + node + ").scrollbarColor === " + JSON.stringify(hidden), 4000),
        selector + " scrollbar did not fade out");
      const idle = await state();
      assert(idle.range > 0, selector + " must overflow vertically");
      const label = width + (dialog ? "-modal" : "-page");
      await s.shot(path.join(outDir, label + "-idle.png"));
      if (dialog) {
        await s.send("Input.dispatchMouseEvent", { type:"mouseWheel", x: width/2, y: height/2, deltaX:0, deltaY:135 });
      } else {
        await s.send("Input.dispatchMouseEvent", { type:"mouseMoved", x: width/2, y: height/2 });
      }
      await sleep(260);
      const active = await state();
      assert.notEqual(active.color, hidden, "activity must reveal scrollbar");
      assert.equal(active.width, idle.width);
      assert.equal(active.x, idle.x);
      if (dialog) {
        assert.notEqual(active.y, idle.y, "wheel must move the dialog");
        assert.equal(active.pageY, idle.pageY, "wheel moved page behind dialog");
      }
      await s.shot(path.join(outDir, label + "-active.png"));
      step(label, { idle, active });
    };
    if (login) {
      await capture("login");
      await target("#loginSubmit");
      continue;
    }
    const visit = async page => {
      await click('[data-page="' + page + '"]');
      assert(await s.waitFor('document.querySelector("#page-' + page + '").checkVisibility()'), "missing " + page);
      if (page === "logs") assert(await s.waitFor('document.querySelector("#logList li") !== null'));
      await s.eval("scrollTo({top:0, left:0, behavior:'instant'})");
      return capture(page);
    };
    await visit("devices");
    if (width === 1280 || width === 980) await motionWalkthrough(s, step, await target("#addDeviceOpen"), width === 1280);
    await modal("#addDeviceOpen", "nameDialog", "devices-dialog", async () => {
      assert(await s.eval('nameSubmit.disabled && nameError.hidden'));
      assert(await s.eval('devName.value = "我的手机"; devName.dispatchEvent(new Event("input",{bubbles:true})); nameSubmit.disabled && !nameError.hidden'));
      assert(await s.eval('devName.value = "测试平板"; devName.dispatchEvent(new Event("input",{bubbles:true})); !nameSubmit.disabled && nameError.hidden'));
      await target("#nameSubmit");
    });
    await modal("#devices .row-action button", "deviceDialog", "device-detail");
    await click("#devices .row-action button.primary");
    await modal("#reviewPurpose", "confirmDialog", "device-review", () => target("#confirmSubmit"));
    await visit("services");
    await modal("#addServiceOpen", "addServiceDialog", "services-dialog", () => target("#newServiceSubmit"));
    await modal("#services .service-actions button:last-child", "serviceDialog", "service-detail");
    await modal("#services .service-actions button:first-child", "serviceConnectDialog", "service-connect");
    await click("#folderSection summary");
    if (await s.eval('!!document.querySelector("#folderApps .badge")')) {
      assert(await s.waitFor('document.querySelector("#folderApps .badge").textContent === "可浏览"'));
      await target("#folderApps .service-actions button");
      await capture("folder-check");
    }
    await modal("#addFolderOpen", "addFolderDialog", "folder", async () => {
      assert(await s.eval('folderSubmit.disabled && folderError.hidden'));
      assert(await s.eval(String.raw`folderName.value="共享测试"; folderDevice.selectedIndex=2; folderRoot.value="D:\\"; folderRoot.dispatchEvent(new Event("input",{bubbles:true})); folderSubmit.disabled && !folderError.hidden`));
      assert(await s.eval(String.raw`folderRoot.value="D:\\资料"; folderRoot.dispatchEvent(new Event("input",{bubbles:true})); !folderSubmit.disabled && folderError.hidden`));
    });
    await click("#folderSection summary");
    let settings = await visit("settings");
    // Existing assistants can expand this panel on first entry. Start the
    // scrollbar transition with both panels collapsed, then reopen it below.
    if (await s.eval('tokenFold.open')) {
      await click("#tokenFold > summary");
      settings = await capture("settings-folded");
    }
    await click("#updateFold > summary");
    const expanded = await capture("updates");
    if (width === 1280) {
      assert(!settings.pageOverflow && expanded.pageOverflow, "settings must cross the page scrollbar threshold");
      assert.equal(settings.left, expanded.left);
      assert.equal(settings.width, expanded.width);
      await verifyFade("html");
    }
    await click("#updateFold > summary");
    await click("#agentOpen");
    assert(await s.eval('document.querySelector("#tokenFold").open'), "AI assistant panel stayed closed");
    await capture("agent");
    await modal("#tokenList .token-row-actions button", "tokenDialog", "agent-edit", async () => {
      assert(await s.eval('tokenScopeControl.checked && !tokenScopeFiles.value && tokenDialogTitle.textContent === "编辑权限"'));
      await s.eval('tokenScopeFiles.value = "files_read"; tokenScopeFiles.dispatchEvent(new Event("change",{bubbles:true}))');
      await click("#tokenLimitFolders input");
      assert(await s.eval('tokenAllFolders.checked && !tokenFutureFolders.checked && tokenLimitFolders.querySelector("input").checked'));
      await target("#tokenCreate");
      await capture("agent-folder");
      if (!await s.eval("tokenLimitSection.open")) await click("#tokenLimitSection > summary");
      assert(await s.eval('tokenAllDevices.checked && tokenAllServices.checked && !tokenLimitSection.querySelector(".token-limit-list input:not(:checked)")'));
      await target("#tokenLimitApps");
      await capture("agent-all");
      for (const group of ["Devices", "Services"]) {
        await click("#tokenLimit" + group + " input");
        assert(await s.eval(`tokenAll${group}.indeterminate && !tokenAll${group}.checked && !tokenFuture${group}.checked`));
        await click("#tokenLimit" + group + " input");
        assert(await s.eval(`!tokenAll${group}.indeterminate && tokenAll${group}.checked && !tokenFuture${group}.checked`));
      }
      await target("#tokenLimitApps");
      await capture("agent-reselected");
      await click("#tokenAllServices");
      await click("#tokenLimitServices input");
      await click("#tokenAllDevices");
      await click("#tokenLimitDevices input");
      assert(await s.eval('tokenIncludeHosts.checkVisibility() && tokenFolderHint.textContent.includes("书房电脑") && tokenAllFoldersOption.checkVisibility()'));
      assert(await s.eval('tokenCreate.disabled && (tokenCreate.click(), !confirmDialog.open)'));
      assert(await s.eval('tokenFixIssue.checkVisibility() && !tokenFixIssue.disabled'));
      await click("#tokenFixIssue");
      // Exercise the form's own navigation without scrolling the missing host into view for it.
      const includeHost = await target("#tokenIncludeHosts", false);
      assert(await s.eval('tokenCreate.disabled && tokenLimitDevices.querySelectorAll("input:checked").length === 1'));
      await capture("agent-provider");
      await click("#tokenIncludeHosts", includeHost);
      assert(await s.eval('!tokenCreate.disabled'));
      assert(await s.eval('tokenIncludeHosts.hidden && tokenLimitDevices.querySelectorAll("input:checked").length === 2 && tokenFolderHint.textContent.includes("开放 1 个")'));
      await capture("agent-resolved");
      await click("#tokenFutureFolders");
      await click("#tokenNoServices");
      assert(await s.eval("tokenCreate.disabled && tokenAllFolders.checked && !tokenAllServices.checked"));
      await click("#tokenScopeControl");
      if (!await s.eval("tokenScopeRead.checked")) await click("#tokenScopeRead");
      await target("#tokenLimitApps");
      assert(await s.eval("!tokenCreate.disabled && tokenNoServices.checked && tokenAllFolders.checked"));
      assert(await s.eval('tokenLimitFolders.querySelector("input").checked && !tokenLimitServices.querySelector("input:checked")'));
      await capture("agent-files-only");
      await click("#tokenAllServices");
      assert(await s.eval('tokenLimitServices.querySelectorAll("input:checked").length === 2'));
      await click("#tokenLimitServices input");
      assert(await s.eval("!tokenNoServices.checked && !tokenAllServices.checked && tokenAllFolders.checked"));
      assert(await s.eval('!tokenLimitServices.querySelector("input").checked && tokenLimitServices.querySelectorAll("input:checked").length === 1'));
      await click("#tokenLimitFolders input");
      assert(await s.eval('!tokenAllFolders.checked && !tokenFutureFolders.checked && tokenCreate.disabled'));
      await click("#tokenLimitFolders input");
      await click("#tokenScopeControl");
      await click("#tokenScopeStatus");
      assert(await s.eval('tokenCreate.disabled && tokenCheckDevice.length === 1 && tokenCheckDevice.selectedOptions[0].textContent.includes("书房电脑")'));
      assert(await s.waitFor(`(() => {
        const expected = { LazyWolfClient: "运行中", LazyWolf: "未安装", LazyWolfRelay: "未确认" };
        const states = [...document.querySelectorAll("#tokenLimitChecks label:not([hidden]) .token-state")];
        return Object.entries(expected).every(([key, text]) => states.some(state =>
          state.checkVisibility() && state.textContent.includes(text) &&
          state.closest("label").querySelector("input").dataset.id === tokenCheckDevice.value + "/" + key));
      })()`), width + " missing or mismatched service states for 书房电脑");
      await click("#tokenAllChecks");
      assert(await s.eval('tokenAllChecks.checked && !tokenLimitChecks.querySelector("label:not([hidden]) input:not(:checked)")'));
      await click("#tokenLimitChecks label:not([hidden]) input");
      assert(await s.eval('tokenAllChecks.indeterminate'));
      await click("#tokenLimitChecks label:not([hidden]) input");
      assert(await s.eval('tokenAllChecks.checked && !tokenAllChecks.indeterminate'));
      await click("#tokenAllChecks");
      await click("#tokenLimitChecks label:not([hidden]) input");
      assert(await s.eval('!tokenCreate.disabled && /共选 1 项.*单独或一起.*不能启停/.test(tokenCheckHint.textContent)'));
      await target("#tokenLimitChecks");
      await capture("agent-status");
      const host = await s.eval("tokenCheckDevice.value");
      const selectedDevices = () => s.eval('[...tokenLimitDevices.querySelectorAll("input:checked")].map(box => box.dataset.id)');
      const before = await selectedDevices();
      assert(before.includes(host) && before.length === 2);
      await click('#tokenLimitDevices input[data-id="' + host + '"]:checked');
      assert.deepEqual(await selectedDevices(), before.filter(id => id !== host));
      assert(await s.eval('tokenCreate.disabled && tokenIncludeCheckHosts.checkVisibility() && !tokenIncludeCheckHosts.disabled'));
      await target("#tokenIncludeCheckHosts");
      await capture("agent-status-missing-host");
      await click("#tokenIncludeCheckHosts");
      assert.deepEqual(await selectedDevices(), before);
      assert(await s.eval('!tokenCreate.disabled && tokenIncludeCheckHosts.hidden && tokenLimitChecks.querySelectorAll("input:checked").length === 1'));
      await target("#tokenCreate");
      await capture("agent-status-resolved");
    });
    await modal("#tokenCreateOpen", "tokenDialog", "settings-dialog", async () => {
      assert(await s.eval('tokenScopeRead.checked && !tokenScopeControl.checked && !tokenScopeInvite.checked && !tokenScopeAudit.checked && !tokenScopeFiles.value && !tokenLimitSection.open'), "assistant must default to basic viewing only");
      await click("#tokenLimitSection > summary");
      assert(await s.eval('tokenLimitSection.open && tokenLimitDevices.checkVisibility()'));
      await click("#tokenAllDevices");
      assert(await s.eval('!tokenLimitDevices.querySelector("input:checked")'));
      await click("#tokenLimitDevices input");
      await click("#tokenScopeControl");
      assert(await s.eval('tokenTTL.value === "7" && tokenLimitDevices.querySelector("input").checked'));
      await s.eval("document.querySelector('#tokenDialog').scrollTop = 0");
      await capture("agent-scope");
      if (width === 980) await verifyFade("#tokenDialog");
      await target("#tokenCreate"); // Never authorize or generate a token in the layout check.
      await click("#tokenScopeControl");
      assert(await s.eval('tokenTTL.value === "90" && tokenLimitDevices.querySelector("input").checked && tokenRangeText.textContent.includes("1 台设备")'));
      assert(await s.eval('!tokenScopeDashboard.checked && tokenDashboardScope.hidden'));
      // Add a synthetic board to this page only. Stop at the confirmation step.
      await s.eval(`data.services.push({ id:"layout-board", name:"家庭用电", kind:"dashboard",
        target_host:"127.0.0.1", target_port:8080, approval_key:"a".repeat(64) });
        tokenName.value = "看板助手"; tokenName.dispatchEvent(new Event("input"))`);
      await click("#tokenScopeRead");
      await click("#tokenScopeDashboard");
      assert(await s.eval('tokenLimitSection.hidden && tokenCreate.disabled && tokenDashboardScope.querySelectorAll("input").length === 1'));
      await click("#tokenFixIssue");
      await click("#tokenLimitDashboards input", await target("#tokenLimitDashboards input", false));
      assert(await s.eval('!tokenCreate.disabled && /一张截图.*无法操作网页/.test(tokenDashboardScope.textContent) && tokenDashboardHint.textContent.includes("隐私")'));
      await capture("agent-dashboard");
      await click("#tokenCreate");
      assert(await s.eval('confirmDialog.open && !confirmSubmit.disabled && confirmDescription.textContent.includes("家庭用电") && !confirmDescription.textContent.includes("全部设备")'));
      await capture("agent-dashboard-review");
      await s.eval('data.services.at(-1).approval_key = "b".repeat(64); syncTokenLimitSection(); setBusy(false)');
      assert(await s.eval("confirmSubmit.disabled && tokenCreate.disabled"));
      await click('#confirmDialog .dialog-heading [data-close]');
      await target("#tokenLimitDashboards");
      assert(await s.eval('tokenLimitDashboards.querySelector("input[data-missing]").checked && !tokenLimitDashboards.querySelector("input:not([data-missing])").checked && /地址或证书.*重新选择/.test(tokenDashboardHint.textContent)'));
      await capture("agent-dashboard-expired");
      await click("#tokenLimitDashboards input[data-missing]");
      assert(await s.eval('tokenCreate.disabled && !tokenLimitDashboards.querySelector("input:checked")'));
      await click("#tokenLimitDashboards input");
      assert(await s.eval('!tokenCreate.disabled'));
      await s.eval('data.services = data.services.filter((s) => s.id !== "layout-board")');
    });
    await click("#tokenFold summary");
    await click("#advancedSettings summary");
    await capture("advanced");
    await click("#advancedSettings summary");
    await visit("logs");
    await target("#exportLogsOpen");
    await target("#logTo");
    console.log("Console layout " + width + "x" + height + " OK");
  }
}

async function sharingWalkthrough(s, base, step) {
  const click = (selector) => s.eval(`(() => {
    const el = document.querySelector(${JSON.stringify(selector)});
    if (!el?.getClientRects().length || el.disabled) throw new Error("expected an enabled button");
    el.click();
  })()`);
  const capture = async (name, width, selector) => {
    await s.send("Emulation.setDeviceMetricsOverride", {
      width, height: width === 390 ? 844 : 900, deviceScaleFactor: 1, mobile: width === 390
    });
    const metrics = await s.eval(`(async () => {
      await document.fonts.ready;
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      const panel = document.querySelector("${selector}");
      await (${settleMotion})();
      if (panel.id === "updateFold") panel.scrollIntoView({ block: "center", behavior: "instant" });
      const rect = panel.getBoundingClientRect();
      return { viewport: innerWidth, panelWidth: Math.round(rect.width),
        overflowX: document.documentElement.scrollWidth > innerWidth || panel.scrollWidth > panel.clientWidth ||
          rect.left < 0 || rect.right > innerWidth,
        clipped: rect.top < 0 || rect.bottom > innerHeight || panel.scrollHeight > panel.clientHeight + 1 };
    })()`);
    step(name, metrics);
    await s.shot(path.join(outDir, name + ".png"));
    assert.equal(metrics.viewport, width);
    assert(!metrics.overflowX && !metrics.clipped, name + " layout: " + JSON.stringify(metrics));
  };
  const checkGrants = async (expected) => {
    const res = await fetch(base + "/__test/state", { headers: { "X-LazyWolf": "1" } });
    const state = await res.json();
    const service = state.services.find((item) => item.name === "书房电脑 · 远程终端");
    assert.equal(service.target_host, state.devices[1].tunnel_ip.split("/")[0]);
    assert.equal(service.target_port, 22);
    assert.deepEqual(state.grants.filter((g) => g.service_id === service.id).map((g) => g.device_id),
      expected ? [state.devices[0].id] : []);
    step(expected ? "grant" : "revoke", { recipients: Number(expected) });
  };

  assert(await s.waitFor(`statusRevision === 1 && document.querySelector("#liveSyncStatus").hidden`), "missing fixture status snapshot");
  for (const width of [1280, 390, 320]) {
    await s.send("Emulation.setDeviceMetricsOverride", { width, height: 844, deviceScaleFactor: 1, mobile: width < 700 });
    assert(await s.eval(`(() => {
      const a = document.querySelector('nav a.site-link[href="/lazywolf/home/"][target="_blank"][rel~="noopener"][rel~="noreferrer"]');
      const r = a.getBoundingClientRect();
      return r.width > 0 && r.left >= 0 && r.right <= innerWidth && r.bottom <= innerHeight &&
        a.scrollWidth <= a.clientWidth && document.elementFromPoint(r.x+r.width/2,r.y+r.height/2)?.closest("a") === a;
    })()`), "homepage nav inaccessible at " + width);
  }
  await s.send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
  await click('[data-page="services"]');
  await s.eval(`(() => {
    const id = "demo-window";
    data.services.unshift({id, name:"家里的浏览器", kind:"browser_dynamic", proto:"tcp", target_host:"127.0.0.1", target_port:8080, approval_key:"demo-key"});
    Object.assign(data.status,{home_host:"Study-PC",home_ipv4:"192.168.20.8",browser_available:false, browser_reason:"installation",browser_sites_stopped:[id]});
    renderServices();
    openService(id);
  })()`);
  assert(await s.eval(`document.querySelector("#serviceProvider").textContent.includes("Study-PC") &&
    document.querySelector("#serviceHelpText").textContent.includes("127.0.0.1:8080")`));
  await capture("host-reason", 1280, "#serviceDialog");
  await capture("host-reason-mobile", 390, "#serviceDialog");
  // Exercise the same dialog with a supported viewer and a legacy, incompatible
  // grant. These synthetic capabilities never leave this page.
  await s.eval(`(() => {
    window.originalViewers = data.devices;
    data.devices = data.devices.map((d,i) => ({...d,browser_capability:i === 1 ? "unsupported" : i === 0 ? "dashboard" : "dynamic"}));
    data.devices.push({id:"waiting-viewer",name:"新设备",status:"active",browser_capability:"unknown"});
    data.grants.push({device_id:data.devices[1].id,service_id:"demo-window"});
    data.grants.push({device_id:data.devices[2].id,service_id:"demo-window"});
    Object.assign(data.status,{browser_reason:"",browser_sites_stopped:[],browser_available:true});
    renderServices();
  })()`);
  assert(await s.eval(`(() => {
    const box = document.querySelector("#serviceRecipients");
    const switches = box.querySelectorAll("[role=switch]");
    return switches.length === 2 && switches[0].dataset.id === data.devices[0].id &&
      switches[1].dataset.id === data.devices[2].id && switches[1].checked &&
      box.querySelectorAll(".grant-unavailable").length === 2 &&
      box.querySelector(".grant-unavailable button")?.textContent === "收回授权" &&
      !document.querySelector("#serviceDialog").textContent.includes("仅限安卓");
  })()`));
  await capture("window-access", 1280, "#serviceDialog");
  await capture("window-access-mobile", 390, "#serviceDialog");
  await click("#serviceSiteEdit");
  assert(await s.eval(`(() => {
    const input = document.querySelector("#serviceSiteInput");
    if (input.value !== "127.0.0.1:8080" || document.querySelector("#serviceSiteScheme").value !== "http" || document.querySelector("#serviceSiteSave").textContent !== "检查网页") return false;
    input.value = "https://127.0.0.1:8081";
    input.dispatchEvent(new Event("input", {bubbles:true}));
    return !document.querySelector("#serviceSiteSave").disabled;
  })()`), "target editor not ready");
  await capture("window-edit", 1280, "#serviceDialog");
  await capture("window-edit-mobile", 390, "#serviceDialog");
  await click("#serviceSiteSave");
  await capture("window-review-mobile", 390, "#confirmDialog");
  await s.eval(`closeDialog("confirmDialog")`);
  assert(await s.eval(`showSiteCertificate({
    kind:"browser_cert_required",
    certificate:{host:"127.0.0.1",port:443,sha256:"0123456789abcdef".repeat(4),expired:true,valid_until:"2023-12-01"}
  }, {target_host:"127.0.0.1",target_port:80}, true) && document.querySelector("#serviceSiteSave").disabled`));
  await capture("window-certificate", 1280, "#serviceDialog");
  await capture("window-certificate-mobile", 390, "#serviceDialog");
  await click("#serviceSiteCancel");
  await click("#serviceSiteWeb");
  assert(await s.eval(`document.querySelector("#addServiceDialog").open &&
    !document.querySelector("#serviceDialog").open &&
    document.querySelector("#webAddress").value === "http://127.0.0.1:8080" &&
    !document.querySelector("#newServiceRecipients input:checked") &&
    document.querySelector("#newServiceTypeHint").textContent.includes("重新选择") &&
    document.querySelector("#browserSiteCertificate").hidden`), "web draft copied a grant, edit or exception");
  await capture("window-to-web-mobile", 390, "#addServiceDialog");
  await s.eval(`(() => {
    document.querySelector("#addServiceDialog").close();
    data.services.shift();
    data.grants = data.grants.filter(g => g.service_id !== "demo-window");
    renderServices();
  })()`);
  await s.send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
  await s.eval(`data.status.browser_available = true`);
  await click("#addServiceOpen");
  assert(await s.eval(`(() => {
    const type = document.querySelector("#newServiceType");
    const hint = document.querySelector("#newServiceTypeHint");
    if (type.value !== "web" || !hint.textContent.includes("默认浏览器")) return false;
    type.value = "dashboard";
    type.dispatchEvent(new Event("change", {bubbles:true}));
    const input = document.querySelector("#browserSite");
    input.value = "https://192.168.20.7:443/";
    input.dispatchEvent(new InputEvent("input", {bubbles:true, inputType:"insertFromPaste"}));
    if (input.value !== "192.168.20.7" || document.querySelector("#browserSiteScheme").value !== "https") return false;
    const viewers = document.querySelectorAll("#newServiceRecipients input");
    return hint.textContent.includes("滚动") && !document.querySelector("#newServiceSubmit").disabled &&
      document.querySelector("#addServiceAdvanced").hidden && document.querySelector("#newServiceProviderField").hidden &&
      viewers.length === 1 && viewers[0].dataset.id === data.devices[0].id && !viewers[0].checked;
  })()`), "dashboard should list only supported devices");
  await capture("00-dashboard", 1280, "#addServiceDialog");
  await capture("00-dashboard-mobile", 390, "#addServiceDialog");
  assert(await s.eval('showSiteCertificate({kind:"browser_cert_required",certificate:{host:"192.168.20.7", port:443, sha256:"a".repeat(64), expired:true, valid_until:"2023-01-01"}}, newServicePayload(), false) && document.querySelector("#newServiceSubmit").disabled'));
  await capture("dashboard-expired", 1280, "#addServiceDialog");
  await capture("dashboard-expired-mobile", 390, "#addServiceDialog");
  await s.eval(`(() => {
    document.querySelector("#addServiceDialog").close();
    data.devices = window.originalViewers;
    delete window.originalViewers;
    renderServices();
  })()`);
  await s.send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
  await s.waitFor(`document.querySelector('#newServiceName').value === ''`);
  assert.equal(await s.eval("document.querySelector('#pageTitle').textContent"), "共享的应用");
  await click("#addServiceOpen");
  await s.eval(`(() => {
    const provider = document.querySelector("#newServiceProvider");
    const pc = Array.from(provider.options).find((o) => o.text === "书房电脑");
    if (!pc || provider.textContent.includes("我的手机")) throw new Error("wrong providers");
    provider.value = pc.value;
    provider.dispatchEvent(new Event("change"));
    const type = document.querySelector("#newServiceType");
    type.value = "rdp";
    type.dispatchEvent(new Event("change"));
  })()`);
  await click("#newServiceRecipients input");
  assert(await s.eval(`document.querySelector("#newServiceSubmit").textContent === "添加并共享"
    && document.querySelector("#newServiceRecipients input:checked").closest("label").textContent.includes("我的手机")`));
  await capture("create-desktop-mobile", 390, "#addServiceDialog");
  await click("#newServiceRecipients input");
  await s.eval(`(() => {
    const type = document.querySelector("#newServiceType");
    type.value = "ssh";
    type.dispatchEvent(new Event("change"));
  })()`);
  await click("#newServiceRecipients input");
  assert.equal(await s.eval("document.querySelector('#newServiceSubmit').textContent"), "添加并共享");
  await capture("01-create-wide", 1280, "#addServiceDialog");
  await capture("02-create-mobile", 390, "#addServiceDialog");
  await click("#newServiceSubmit");
  assert(await s.waitFor(`!document.querySelector("#addServiceDialog").open &&
    document.querySelector("#services .service-row:last-child").textContent.includes("获取 SSH 命令")`), "share failed");
  await checkGrants(true);
  await click("#msgDismiss");
  await capture("03-apps-wide", 1280, "#services");
  await capture("04-apps-mobile", 390, "#services");
  await click("#services .service-row:last-child .service-actions button:last-child");
  await capture("05-manage-mobile", 390, "#serviceDialog");
  const switchRect = () => s.eval('document.querySelector("#serviceRecipients input").getBoundingClientRect().toJSON()');
  await s.eval('document.querySelector("#serviceRecipients input").focus()');
  const beforeGrant = await switchRect();
  for (const enabled of [false, true]) {
    await click("#serviceRecipients input");
    const expected = enabled ? "获取 SSH 命令" : "选择设备";
    assert(await s.waitFor(`document.querySelector("#services .service-row:last-child").textContent.includes("${expected}") &&
      !document.querySelector("#serviceRecipients input").disabled`), "grant status did not change");
    await checkGrants(enabled);
    assert(await s.eval('document.activeElement === document.querySelector("#serviceRecipients input")'),
      "authorization update lost keyboard focus");
    assert.equal(await s.eval('document.querySelector("#serviceRecipients .grant-saved")?.textContent'),
      enabled ? "已授权" : "已收回");
    assert.deepEqual(await switchRect(), beforeGrant, "success feedback moved the next switch");
  }
  await click('#serviceDialog button.button[data-close="serviceDialog"]');
  await s.eval('if (!document.querySelector("#msgDismiss").hidden) document.querySelector("#msgDismiss").click()');
  await click('[data-page="settings"]');
  await click("#updateFold summary");
  assert(await s.waitFor(`document.querySelectorAll("#updateList .service-row").length === 2 &&
    !document.querySelector("#updateRefresh").disabled`), "update candidates not loaded");
  const labels = await s.eval(`[...document.querySelectorAll("#updateList .card-main")].map(node => node.textContent)`);
  assert.match(labels[0], /Windows.*已发布 0\.1\.29.*待发布 0\.1\.30/);
  assert.match(labels[1], /Android.*尚未发布.*待发布 0\.1\.30/);
  step("synthetic-update-versions", { labels });
  for (const [width, name, platform, row] of [[1280, "wide", "Windows", "first"], [390, "mobile", "Android", "last"]]) {
    await capture(width === 1280 ? "06-updates-wide" : "08-updates-mobile", width, "#updateFold");
    assert(await s.eval(`[...document.querySelectorAll("#updateList button")].every(node => {
      const box = node.getBoundingClientRect();
      return box.width > 0 && box.left >= 0 && box.right <= innerWidth && box.bottom <= innerHeight &&
        node.contains(document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2));
    })`), name + " update action obscured");
    await click("#updateList .service-row:" + row + "-child .button.primary");
    assert(await s.waitFor(`document.querySelector("#confirmDialog").open &&
      document.querySelector("#confirmTitle").textContent.includes("${platform} 0.1.30") &&
      document.querySelector("#confirmSubmit").textContent === "确认发布"`), name + " incorrect update confirmation");
    await capture(width === 1280 ? "07-publish-wide" : "09-publish-mobile", width, "#confirmDialog");
    await click('#confirmDialog button.secondary[data-close="confirmDialog"]');
    assert(await s.waitFor('!document.querySelector("#confirmDialog").open && !confirmAction'), "cancel did not clear pending action");
  }
  const snapshot = await fetch(base + "/__test/state", { headers: { "X-LazyWolf": "1" } }).then((res) => res.json());
  const updates = snapshot.requests.filter((req) => req.path.startsWith("/api/updates"));
  assert(updates.length > 0 && updates.every((req) => req.method === "GET" && req.status === 200), "unexpected update mutation");
  step("update-confirmations-cancelled", { mutations: 0 });

  await click('[data-page="devices"]');
  await s.eval('window.scrollTo({top: 0, behavior: "instant"})');
  const applicant = snapshot.devices.find((d) => d.purpose_request);
  assert.equal(applicant.purpose, "home");
  assert.equal(applicant.purpose_request.target, "office");
  const review = '#devices [data-device-id="' + applicant.id + '"] .row-action button';
  assert.equal(await s.eval(`document.querySelector(${JSON.stringify(review)}).textContent`), "用途待审批");
  await capture("10-devices-wide", 1280, "#devices");
  await click("#addDeviceOpen");
  await s.eval(`document.querySelector("#devName").value = "随身平板"`);
  const choices = (id) => s.eval(`[...document.querySelectorAll("#${id} .grant-name")].map(node => node.firstChild.textContent)`);
  assert.equal(await s.eval('document.querySelector("#invitePurpose").value'), "home");
  assert.deepEqual(await choices("addGrants"), ["远程桌面", "家庭相册", "书房电脑 · 远程终端"]);
  const checkGroup = async (id) => {
    const master = 'input[aria-controls="' + id + '"]';
    const state = () => s.eval(`(() => {
      const inputs = [...document.querySelectorAll("#${id} input")];
      const group = document.querySelectorAll('${master}');
      return [group.length, group[0].checked, group[0].indeterminate, inputs.filter(i => i.checked).length];
    })()`);
    assert.deepEqual(await state(), [1, false, false, 0]);
    await click("#" + id + " input");
    assert.deepEqual(await state(), [1, false, true, 1]);
    await click(master);
    assert.deepEqual(await state(), [1, true, false, (await choices(id)).length]);
    await click(master);
    assert.deepEqual(await state(), [1, false, false, 0]);
  };
  await checkGroup("addGrants");
  await click("#addGrants .grant-row:last-child input");
  await capture("11-invite-home-wide", 1280, "#nameDialog");
  await s.eval(`(() => {
    const picker = document.querySelector("#invitePurpose");
    if (!picker.getClientRects().length || picker.disabled) throw new Error("purpose selector unavailable");
    picker.value = "office";
    picker.dispatchEvent(new Event("change"));
  })()`);
  assert.deepEqual(await choices("addGrants"), ["远程桌面", "家庭相册", "书房电脑 · 远程终端"]);
  assert.equal(await s.eval('document.querySelectorAll("#addGrants input:checked").length'), 1);
  assert(await s.eval('document.querySelector("#addGrants .grant-row:last-child input").checked'));
  await capture("12-invite-office-wide", 1280, "#nameDialog");
  await capture("13-invite-office-mobile", 390, "#nameDialog");
  await click('#nameDialog .button.secondary[data-close="nameDialog"]');
  await click(review);
  assert.match(await s.eval('document.querySelector("#devicePurpose").textContent'), /连回家里/);
  assert.match(await s.eval('document.querySelector("#requestTitle").textContent'), /访问与共享/);
  await capture("14-pending-mobile", 390, "#deviceDialog");
  await capture("15-pending-wide", 1280, "#deviceDialog");
  await click("#reviewPurpose");
  assert.deepEqual(await choices("purposeGrants"), ["远程桌面", "家庭相册", "书房电脑 · 远程终端"]);
  assert.deepEqual(await s.eval('[...document.querySelectorAll("#purposeGrants input")].map(i => i.checked)'), [true, true, false]);
  await click('input[aria-controls="purposeGrants"]');
  await click('input[aria-controls="purposeGrants"]');
  await checkGroup("purposeGrants");
  assert.equal(await s.eval('document.querySelectorAll("#purposeGrants input:checked").length'), 0);
  assert.match(await s.eval('document.querySelector("#confirmSubmit").textContent'), /不分配应用/);
  await click("#purposeGrants .grant-row:first-child input");
  await click("#purposeGrants .grant-row:last-child input");
  const changes = await s.eval('[...document.querySelectorAll("#purposeChanges p")].map(n => n.textContent)');
  assert.deepEqual(changes, ["将失去 · 家庭相册", "将新增 · 书房电脑 · 远程终端", "将保留 · 远程桌面"]);
  step("review-diff", { changes });
  await capture("16-review-wide", 1280, "#confirmDialog");
  await capture("17-review-mobile", 390, "#confirmDialog");
  await click('#confirmDialog .button.secondary[data-close="confirmDialog"]');
  assert(await s.waitFor('!document.querySelector("#confirmDialog").open && !confirmAction && !document.querySelector("#purposeGrants input")'), "approval not cancelled");
  // A proposal from an existing member never grants access on its own.
  await s.eval(`(() => {
    if (document.querySelector("#deviceDialog").open) closeDialog("deviceDialog");
    const host = data.devices.find(d => d.name === "书房电脑");
    data.share_requests = [{id: "shr_fedcba9876543210", name: "书房书架",
      device_id: host.id, kind: "web", port: 8080, expires_at: new Date(Date.now() + 86400000).toISOString()}];
    renderShareRequests();
  })()`);
  await click("#reviewShares");
  await capture("24-share-request", 390, "#shareRequests");
  await click("#shareRequests .button.primary");
  assert.match(await s.eval('document.querySelector("#confirmDescription").textContent'), /书房电脑 · 网页 · TCP 8080/);
  assert.deepEqual(await choices("shareRecipients"), ["我的手机"]);
  assert.equal(await s.eval('document.querySelector("#shareRecipients .grant-name small").textContent'), "连回家里 · 在线");
  assert(await s.eval('document.querySelector("#confirmSubmit").disabled && !document.querySelector("#shareRecipients input").checked'));
  await click("#shareRecipients input");
  assert(await s.eval('!document.querySelector("#confirmSubmit").disabled && document.querySelector("#shareSelection").textContent === "已选 1 台"'));
  await capture("25-share-mobile", 390, "#confirmDialog");
  await capture("26-share-wide", 1280, "#confirmDialog");
  await click('#confirmDialog .button.secondary[data-close="confirmDialog"]');
  await s.eval('data.share_requests = []; renderShareRequests()');
  await click('[data-page="devices"]');
  // A provider can now stop sharing inside the approval. Inspect the
  // consequences and both cancel paths without writing to the fixture.
  await s.eval(`(() => {
    if (document.querySelector("#deviceDialog").open) closeDialog("deviceDialog");
    const host = data.devices.find(d => d.name === "书房电脑");
    host.purpose_request = { id: "req_fedcba9876543210", target: "home", expires_at: new Date(Date.now() + 86400000).toISOString() };
    renderDevices();
  })()`);
  await s.eval(`openDevice(data.devices.find(d => d.name === "书房电脑").id)`);
  assert(await s.waitFor('!document.querySelector("#reviewPurpose").disabled && document.querySelector("#reviewPurpose").getClientRects().length && document.querySelector("#purposeProviders .purpose-provider")'));
  assert(await s.eval('document.querySelector("#grants").hidden'));
  await capture("20-provider-wide", 1280, "#deviceDialog");
  await capture("21-provider-mobile", 390, "#deviceDialog");
  await click("#reviewPurpose");
  assert(await s.waitFor('document.querySelector("#outgoingApps").textContent.includes("远程终端") && document.querySelector("#confirmSubmit").textContent.includes("停止共享")'));
  await capture("22-stop-sharing", 390, "#confirmDialog");
  // Short portrait viewports can scroll all the way to the action buttons.
  // The destination must remain in sight while the user checks the last grant.
  await s.send("Emulation.setDeviceMetricsOverride", { width: 360, height: 550, deviceScaleFactor: 1, mobile: true });
  const pinnedReview = await s.eval(`(async () => {
    const panel = document.querySelector("#confirmDialog");
    panel.scrollTop = panel.scrollHeight;
    await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    const title = document.querySelector("#confirmTitle").getBoundingClientRect();
    const submit = document.querySelector("#confirmSubmit").getBoundingClientRect();
    const box = panel.getBoundingClientRect();
    return panel.scrollTop > 0 && title.top >= box.top && title.bottom < submit.top &&
      submit.bottom <= box.bottom && panel.scrollWidth <= panel.clientWidth;
  })()`);
  assert(pinnedReview, "approval destination or submit hidden after scrolling");
  await s.shot(path.join(outDir, "22-stop-sharing-scrolled.png"));
  await s.eval('document.querySelector("#confirmDialog").scrollTop = 0');
  await capture("23-stop-sharing", 1280, "#confirmDialog");
  await click('#confirmDialog .button.secondary[data-close="confirmDialog"]');
  assert(await s.eval('document.querySelector("#deviceDialog").open && document.querySelector("#grants").hidden'));
  await click("#editCurrentGrants");
  await click("#grants .grant-row input");
  assert(await s.waitFor('document.querySelector("#confirmDialog").open && document.querySelector("#confirmSubmit").textContent.includes("取消申请")'));
  await capture("22-grant-warning", 390, "#confirmDialog");
  await click('#confirmDialog .button.secondary[data-close="confirmDialog"]');
  await click('#deviceDialog .dialog-heading [data-close="deviceDialog"]');
  const after = await fetch(base + "/__test/state", { headers: { "X-LazyWolf": "1" } }).then((res) => res.json());
  assert.deepEqual(after.grants, snapshot.grants);
  assert.deepEqual(after.devices, snapshot.devices);
  assert.equal(after.mutation_count, snapshot.mutation_count);
  step("purpose-review-cancelled", { mutations: 0 });
  if (verifySync) {
    await click('[data-page="settings"]');
    assert(await s.waitFor('!document.querySelector("#syncToggle").disabled && !document.querySelector("#syncToggle").checked'));
    await click("#syncToggle");
    assert(await s.waitFor('document.activeElement === document.querySelector("#syncSource")'));
    await capture("17-update-address-mobile", 390, "#updateFold");
    await s.eval('syncSource.value="https://updates.example.com/releases/"; syncSource.dispatchEvent(new Event("input",{bubbles:true}))');
    await click("#syncSave");
    assert(await s.waitFor('document.querySelector("#syncToggle").checked && document.querySelector("#syncProgress").value === 43 && document.querySelector("#syncProgress").max === 97'));
    await capture("18-update-progress-wide", 1280, "#updateFold");
    await capture("19-update-progress-mobile", 390, "#updateFold");
    await click("#syncToggle");
    assert(await s.waitFor('!document.querySelector("#syncToggle").checked && document.querySelector("#syncProgress").hidden'));
    const state = await fetch(base + "/__test/state", { headers: { "X-LazyWolf": "1" } }).then(res => res.json());
    assert.deepEqual(state.requests.slice(after.requests.length).filter(r => r.method !== "GET").map(r => r.path),
      ["/api/updates/sync", "/api/updates/sync"]);
    step("official-updates-synthetic-only", { received: 43, total: 97, publishRequests: 0 });
  }
  assert.deepEqual(pageFailures.filter((error) => ["exception", "error"].includes(error.type)), []);
}

async function logsWalkthrough(s, step) {
  await s.eval(`document.querySelector('[data-page="logs"]').click(); true`);
  if (!await s.waitFor(`document.querySelectorAll("#logList .audit-record").length > 0`, 12000)) {
    throw new Error("log list empty: " + JSON.stringify(await s.eval(`({
      page: document.getElementById("pageTitle")?.textContent,
      logsHidden: document.getElementById("page-logs").hidden,
      devicesHidden: document.getElementById("page-devices").hidden,
      summary: document.getElementById("logSummary").textContent,
      error: document.getElementById("logError").textContent,
      filterError: document.getElementById("logFilterError").textContent,
      rows: document.querySelectorAll("#logList .audit-record").length,
      listChildren: document.getElementById("logList").children.length
    })`)) + " console=" + JSON.stringify(pageFailures));
  }
  const unfiltered = await s.eval(`({
    rows: document.querySelectorAll("#logList .audit-record").length,
    summary: document.getElementById("logSummary").textContent,
    filterHidden: document.getElementById("logFilterActive").hidden
  })`);
  step("logs-unfiltered", unfiltered);
  await s.shot(path.join(outDir, "01-logs-unfiltered.png"));

  // Filter: connections only.
  await s.eval(`(() => {
    const kind = document.getElementById("logKind");
    kind.value = "connection";
    kind.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
  })()`);
  await s.waitFor(`document.getElementById("logFilterActive").textContent.includes("只看连接")`);
  await sleep(400);
  const onlyConn = await s.eval(`({
    rows: document.querySelectorAll("#logList .audit-record").length,
    summary: document.getElementById("logSummary").textContent,
    active: document.getElementById("logFilterActive").textContent,
    titles: [...document.querySelectorAll("#logList .audit-record strong")].map((n) => n.textContent)
  })`);
  step("logs-connections", onlyConn);
  await s.shot(path.join(outDir, "02-logs-connections.png"));

  // Filter: text query with a kind reset.
  await s.eval(`(() => {
    const kind = document.getElementById("logKind"); kind.value = ""; kind.dispatchEvent(new Event("change", { bubbles: true }));
    const q = document.getElementById("logQuery"); q.value = "我的手机"; q.dispatchEvent(new Event("input", { bubbles: true }));
    return true;
  })()`);
  await s.waitFor(`document.getElementById("logSummary").textContent.includes("找到")`);
  await sleep(400);
  const byName = await s.eval(`({
    rows: document.querySelectorAll("#logList .audit-record").length,
    summary: document.getElementById("logSummary").textContent,
    active: document.getElementById("logFilterActive").textContent
  })`);
  step("logs-query", byName);
  await s.shot(path.join(outDir, "03-logs-query.png"));

  // Filter: date range that has no records.
  await s.eval(`(() => {
    const q = document.getElementById("logQuery"); q.value = ""; q.dispatchEvent(new Event("input", { bubbles: true }));
    const from = document.getElementById("logFrom"); from.value = "2020-01-01"; from.dispatchEvent(new Event("change", { bubbles: true }));
    const to = document.getElementById("logTo"); to.value = "2020-01-02"; to.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
  })()`);
  await s.waitFor(`document.getElementById("logSummary").textContent.includes("没有符合")`);
  const empty = await s.eval(`({
    rows: document.querySelectorAll("#logList .audit-record").length,
    summary: document.getElementById("logSummary").textContent,
    active: document.getElementById("logFilterActive").textContent
  })`);
  step("logs-empty-range", empty);
  await s.shot(path.join(outDir, "04-logs-empty.png"));

  // Narrow viewport with the filter bar.
  await s.send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 2, mobile: true });
  await s.eval(`(() => {
    const from = document.getElementById("logFrom"); from.value = ""; from.dispatchEvent(new Event("change", { bubbles: true }));
    const to = document.getElementById("logTo"); to.value = ""; to.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
  })()`);
  await s.waitFor(`document.getElementById("logSummary").textContent.includes("共")`);
  await sleep(400);
  const narrow = await s.eval(`(() => {
    const row = document.querySelector(".log-filter-row");
    const rect = row.getBoundingClientRect();
    return { overflowX: document.documentElement.scrollWidth > window.innerWidth, rowWidth: Math.round(rect.width), viewport: window.innerWidth };
  })()`);
  step("logs-narrow", narrow);
  await s.shot(path.join(outDir, "05-logs-narrow.png"));
  await s.send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });

  // D2: revoke + permanent delete of a device from the UI.
  await s.eval(`document.querySelector('[data-page="devices"]').click(); true`);
  if (!await s.waitFor(`document.querySelectorAll("#devices .device-row").length > 0`, 10000)) {
    throw new Error("device list empty: " + JSON.stringify(await s.eval(`({
      page: document.getElementById("pageTitle")?.textContent,
      devicesHidden: document.getElementById("page-devices").hidden,
      rows: document.querySelectorAll("#devices .device-row").length,
      rowsAny: document.querySelectorAll(".device-row").length,
      search: document.getElementById("deviceSearch")?.value,
      html: document.getElementById("devices").textContent.slice(0, 200)
    })`)) + " console=" + JSON.stringify(pageFailures));
  }
  await s.eval(`(() => {
    const rows = [...document.querySelectorAll("#devices .device-row")];
    const target = rows.find((r) => r.textContent.includes("我的手机")) || rows[0];
    target.click();
    return true;
  })()`);
  await s.waitFor(`document.getElementById("deviceDialog").open`);
  await s.shot(path.join(outDir, "06-device-active.png"));
  const activeHasDelete = await s.eval(`!document.getElementById("deviceDelete").hidden`);
  await s.eval(`(() => { document.getElementById("deviceRevoke").click(); return true; })()`);
  if (!await s.waitFor(`document.getElementById("confirmDialog").open && document.getElementById("confirmTitle").textContent.includes("撤销")`, 6000)) {
    throw new Error("revoke confirm not shown: " + JSON.stringify(await s.eval(`({
      open: document.getElementById("confirmDialog").open,
      title: document.getElementById("confirmTitle").textContent,
      deviceStatus: document.getElementById("deviceDialog").open
    })`)));
  }
  await s.shot(path.join(outDir, "07-confirm-revoke.png"));
  await s.eval(`(() => { document.getElementById("confirmForm").requestSubmit(); return true; })()`);
  if (!await s.waitFor(`!document.getElementById("confirmDialog").open`, 8000)) {
    throw new Error("revoke confirm did not close");
  }
  await s.waitFor(`document.querySelectorAll("#revokedDevices .device-row").length >= 1`, 8000);
  const revokedSection = await s.eval(`(() => {
    const section = document.getElementById("revokedSection");
    if (section && section.tagName === "DETAILS") section.open = true;
    return { open: !!section && !section.hidden, text: section ? section.textContent.slice(0, 200) : "" };
  })()`);
  await s.shot(path.join(outDir, "08-revoked-section.png"));
  const clickedDelete = await s.eval(`(() => {
    const btn = [...document.querySelectorAll("#revokedDevices .device-row button")]
      .find((node) => node.textContent.includes("永久删除"));
    if (btn) btn.click();
    return !!btn;
  })()`);
  if (!clickedDelete) throw new Error("no permanent delete entry on revoked rows");
  if (!await s.waitFor(`document.getElementById("confirmDialog").open && document.getElementById("confirmTitle").textContent.includes("永久删除")`, 6000)) {
    throw new Error("delete confirm not shown: " + JSON.stringify(await s.eval(`({
      open: document.getElementById("confirmDialog").open,
      title: document.getElementById("confirmTitle").textContent,
      body: document.getElementById("confirmDescription").textContent
    })`)));
  }
  const deleteCopy = await s.eval(`({
    title: document.getElementById("confirmTitle").textContent,
    body: document.getElementById("confirmDescription").textContent,
    label: document.getElementById("confirmSubmit").textContent
  })`);
  step("delete-confirm", { activeHasDelete, revokedSection, deleteCopy });
  await s.shot(path.join(outDir, "09-confirm-delete.png"));
  await s.eval(`(() => { document.getElementById("confirmForm").requestSubmit(); return true; })()`);
  await s.waitFor(`!document.getElementById("confirmDialog").open`, 8000);
  await sleep(400);
  const after = await s.eval(`({
    revokedCount: document.getElementById("revokedCount").textContent,
    revokedRows: document.querySelectorAll("#revokedDevices .device-row").length,
    activeRows: document.querySelectorAll("#devices .device-row").length,
    notice: document.getElementById("msg").textContent.trim()
  })`);
  step("deleted", after);
  await s.shot(path.join(outDir, "10-after-delete.png"));

}

main().catch((error) => {
  if (agent) {
    const line = error.stack?.match(/console-skill-browser\.mjs:(\d+)/)?.[1];
    console.log("STEP failed at browser check " + (line || "startup"));
  } else console.error(error);
  process.exit(1);
});
