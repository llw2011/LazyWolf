// ./build.ps1 -Target website. No real console, deployment or browser profile.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { lstat, mkdir, mkdtemp, readFile, readdir, realpath, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";

process.env.NO_PROXY = process.env.no_proxy = "127.0.0.1";
const repo = await realpath(fileURLToPath(new URL("../", import.meta.url)));
const output = path.join(process.env.LAZYWOLF_UI_CAPTURE_DIR || path.join(repo, "artifacts"), "website");
const chromePath = [
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
  "C:/Program Files/Microsoft/Edge/Application/msedge.exe",
].find(existsSync);
assert(chromePath, "A local Chrome or Edge installation is required");

async function file(name) {
  const p = path.join(repo, name);
  assert.equal(await realpath(p), p, "unexpected fixture path");
  assert((await lstat(p)).isFile());
  return readFile(p);
}

// Serve a verified snapshot only. No filesystem lookup from HTTP input.
const sitePath = "/lazywolf/";
const assets = new Map();
for (const [name, type] of Object.entries({
  "index.html": "text/html; charset=utf-8", "site.css": "text/css; charset=utf-8",
  "site.js": "text/javascript; charset=utf-8", "wolf.svg": "image/svg+xml", "home.svg": "image/svg+xml",
})) {
  assets.set(sitePath + name, { type, data: await file("website/" + name) });
}
assets.set(sitePath, assets.get(sitePath + "index.html"));
const projectLicense = (await file("LICENSE")).toString("utf8").replaceAll("\r\n", "\n").trimEnd();
const noticeName = "THIRD-PARTY-NOTICES.txt";
const noticePath = sitePath + noticeName;
const notices = { type: "text/plain; charset=utf-8", data: await file(noticeName) };
assets.set(noticePath, notices);
const repository = "https://github.com/llw2011/LazyWolf";
const roles = { host: ["windows"], guest: ["windows", "android"], relay: ["windows", "linux"] };
const labels = { windows: /Windows/i, android: /Android|安卓/i, linux: /Linux/i };
const release = Object.fromEntries((await file("internal/version/release.properties")).toString("utf8")
  .split(/\r?\n/).filter(line => line && !line.startsWith("#")).map(line => line.split("=")));
const packages = {};
for (const [platform, product] of [["windows", "installer"], ["android", "android"], ["linux", "relay"]]) {
  const base = "artifacts/releases/" + product;
  const dirs = (await readdir(path.join(repo, base), { withFileTypes: true }))
    .filter(entry => entry.isDirectory() || entry.isSymbolicLink());
  assert.equal(dirs.length, 1, "expected exactly one current " + product + " build");
  const version = dirs[0].name;
  assert.equal(version, release[product], product + " differs from release.properties");
  assert.match(version, /^\d+\.\d+\.\d+$/);
  const dir = base + "/" + version + "/";
  const info = JSON.parse((await file(dir + "build-info.json")).toString("utf8").replace(/^\uFEFF/, ""));
  assert.equal(info.version, version);
  let name, expected;
  if (platform === "windows") {
    name = "LazyWolf-Setup-" + version + ".exe";
    assert.equal(info.setup, name);
    for (const key of ["desktop", "server", "relay"]) {
      assert.equal(info[key + "Version"], release[key], key + " in installer differs from release.properties");
    }
    expected = info.sha256;
  } else if (platform === "android") {
    name = "lazywolf-" + version + ".apk";
    assert.equal(info.channel, "release");
    assert.equal(info.version_code, Number(release.androidCode));
    expected = info.apk_sha256;
  } else {
    name = "lazywolf-relay-" + version + "-linux-amd64";
    assert.equal(info.component, "relay");
    assert.equal(info.dirty, false);
    const entries = info.files.filter(entry => entry.file === name);
    assert.equal(entries.length, 1, "missing or ambiguous relay build");
    expected = entries[0].sha256;
  }
  const data = await file(dir + name);
  const sha256 = createHash("sha256").update(data).digest("hex");
  assert.equal(sha256, expected.toLowerCase(), name);
  const url = sitePath + dir + name;
  assets.set(url, { data, name, type: platform === "android" ? "application/vnd.android.package-archive" : "application/octet-stream" });
  packages[platform] = { version, url, sha256, size: data.length, desktop: info.desktopVersion, host: info.serverVersion, relay: info.relayVersion };
}

for (const name of ["site.css", "site.js"]) {
  const key = sitePath + name;
  assets.set(key + "?v=" + packages.windows.version, assets.get(key));
}
const headers = { "x-lw-fixture": randomBytes(24).toString("hex") };
const server = createServer((req, res) => {
  const asset = assets.get(req.url);
  if (req.headers.host !== "127.0.0.1:" + server.address().port ||
      req.headers["x-lw-fixture"] !== headers["x-lw-fixture"] ||
      !asset || !["GET", "HEAD"].includes(req.method)) {
    res.writeHead(404).end();
    return;
  }
  if (asset.name) res.setHeader("Content-Disposition", 'attachment; filename="' + asset.name + '"');
  res.writeHead(200, {
    "Cache-Control": "no-store", "Content-Type": asset.type, "Content-Length": asset.data.length,
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
  });
  res.end(req.method === "GET" ? asset.data : undefined);
});
server.on("connect", (_, socket) => socket.destroy());

async function connect(chrome) {
  const host = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("headless browser not ready")), 20000);
    chrome.once("error", e => { clearTimeout(timer); reject(e); });
    let line = "";
    chrome.stderr.on("data", data => {
      line = (line + data).slice(-4096);
      const match = /DevTools listening on ws:\/\/(127\.0\.0\.1:\d+)\//.exec(line);
      if (match) { clearTimeout(timer); resolve(match[1]); }
    });
  });
  const targets = await (await fetch("http://" + host + "/json/list", { redirect: "error" })).json();
  const target = targets.find(t => t.type === "page" && t.url === "about:blank");
  assert.equal(new URL(target.webSocketDebuggerUrl).origin, "ws://" + host);
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await once(ws, "open");
  let id = 0;
  const pending = new Map(), errors = [];
  ws.onmessage = e => {
    const msg = JSON.parse(e.data);
    if (msg.method === "Runtime.exceptionThrown") errors.push(msg.params.exceptionDetails.text);
    if (msg.method === "Runtime.consoleAPICalled" && msg.params.type === "error") errors.push("console error");
    if (msg.method === "Log.entryAdded" && msg.params.entry.source === "security" && msg.params.entry.level === "error") {
      errors.push(msg.params.entry.text);
    }
    const callback = pending.get(msg.id ?? msg.method);
    if (callback) callback(msg);
  };
  const wait = key => new Promise((resolve, reject) => {
    const timer = setTimeout(() => { pending.delete(key); reject(new Error("CDP timeout " + key)); }, 20000);
    pending.set(key, msg => {
      clearTimeout(timer);
      pending.delete(key);
      if (msg.error) reject(new Error(msg.error.message));
      else resolve(msg.result ?? msg.params);
    });
  });
  function send(method, params = {}) {
    const reply = wait(++id);
    ws.send(JSON.stringify({ id, method, params }));
    return reply;
  }
  async function evaluate(expression) {
    const r = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
    assert(!r.exceptionDetails, r.exceptionDetails?.exception?.description || "page evaluation failed");
    return r.result.value;
  }
  return { ws, wait, send, evaluate, errors };
}

async function verifyMotion({ send, evaluate, wait }, click, paint, width, mobile) {
  // Exercise the real controls, without letting smooth scrolling race later taps.
  await evaluate('document.documentElement.style.scrollBehavior = "auto"');
  const effects = async (trigger, ...targets) => {
    // Finish earlier runs first, so a second click must start a fresh animation.
    await evaluate(`for (const target of ${JSON.stringify(targets)}) {
      for (const animation of document.querySelector(target)?.getAnimations({subtree:true}) ?? []) {
        if (animation instanceof CSSAnimation) animation.finish();
      }
    }`);
    await click(trigger);
    for (const target of targets) {
      assert(await evaluate(`document.querySelector(${JSON.stringify(target)}).getAnimations({subtree:true}).some(a =>
        a instanceof CSSAnimation && a.playState === "running" && Number.isFinite(a.effect.getComputedTiming().endTime))`),
        "missing click animation on " + target + " at " + width);
    }
  };
  const replay = ".hero .landscape button[data-replay]";
  await effects(replay, ".hero .signal-path");
  await effects(replay, ".hero .signal-path");
  for (const role of ["host", "guest"]) {
    const hash = "#start-" + role;
    await effects('.start a[href="' + hash + '"]', hash);
    assert.equal(await evaluate("location.hash"), hash);
  }

  const heights = () => evaluate(`["#muse", ".conversation"].map(s => document.querySelector(s).offsetHeight)`);
  const initial = await heights();
  for (const topic of ["pc", "album", "file", "power", "power"]) {
    const result = { file: ".sample-file", power: ".sample-power svg" }[topic] ?? ".sample-list span";
    const panel = "[data-answer=" + topic + "]:not([inert]) ";
    await effects("[data-example=" + topic + "]", panel + ".question", panel + result);
    assert.deepEqual(await heights(), initial, "Muse moved on " + topic);
  }
  const visible = () => evaluate(`Array.from(document.querySelectorAll("[data-answer]"))
    .filter(el => el.checkVisibility({visibilityProperty:true})).map(el => el.dataset.answer)`);
  await evaluate(`for (const topic of ["file", "pc", "power", "album"]) {
    document.querySelector("[data-example=" + topic + "]").click();
  }`);
  await paint();
  assert.deepEqual(await visible(), ["album"]);
  assert.deepEqual(await heights(), initial);

  // Chrome handles the real download. Neither the page nor its animation promises a saved file.
  const guest = "#start-guest ";
  const pick = async system => {
    const selector = guest + "a[data-package=" + system + "]";
    const [request] = await Promise.all([wait("Browser.downloadWillBegin"), click(selector)]);
    assert(request.url.endsWith(packages[system].url));
    assert(await evaluate(`document.querySelector("#start-guest a[aria-current=true]")?.matches("${selector}")`));
  };
  const animated = (selector, name) => evaluate(`document.querySelector("${selector}").getAnimations()
    .some(a => a.animationName === "${name}" && Number.isFinite(a.effect.getComputedTiming().endTime))`);
  const guidePosition = () => evaluate(`document.querySelector("#start-guest .guide-link").offsetTop`);
  const top = await guidePosition();
  for (const system of ["android", "windows", "windows"]) {
    await pick(system);
    assert(await animated(guest + "a[aria-current=true] svg", "drop-in"));
    assert(await animated(guest + ".receipt", "read-answer"));
    assert.equal(await guidePosition(), top, "the next step moved after a download");
  }
  await click(guest + ".guide-link");
  assert(await animated("dialog[open]", "open-guide"));
  assert(await evaluate('document.querySelector("#guide [data-device=windows]").ariaPressed === "true"'));
  await click("#guide [data-device=android]");
  assert(await animated("#guide [data-instructions=android]", "reveal-step"));
  await evaluate(`for (const value of ["windows", "android", "windows"]) {
    document.querySelector("#guide [data-device=" + value + "]").click();
  }`);
  assert(await evaluate('document.querySelector("#guide [data-instructions]:not([hidden])").dataset.instructions === "windows"'));
  await click("#guide [data-close]");
  assert(await evaluate("!document.querySelector('dialog[open]')"));
  if (mobile) {
    await click("#faq details > summary");
    assert(await animated("#faq details[open] .faq-answer", "read-answer"));
  } else {
    await click("#faq-tab-1");
    assert(await animated(".faq-scene .leaf", "turn-page"));
    await send("Input.dispatchKeyEvent", { type: "keyDown", key: "ArrowRight" });
    await send("Input.dispatchKeyEvent", { type: "keyUp", key: "ArrowRight" });
    assert(await evaluate('document.activeElement.matches("#faq-tab-2[aria-selected=true]")'));
    assert(await animated(".faq-scene .tail", "wag"));
  }
  await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
  await paint();
  assert(await evaluate(`!document.querySelector("${replay}").checkVisibility({visibilityProperty:true})`));
  await click("[data-example=power]");
  assert.deepEqual(await visible(), ["power"]);
  await pick("android");
  await click(guest + ".guide-link");
  assert(await evaluate('document.querySelector("#guide [data-device=android]").ariaPressed === "true"'));
  await click("#guide [data-device=windows]");
  assert(await evaluate("!document.getAnimations().some(a => a instanceof CSSAnimation)"), "reduced motion ignored");
  await click("#guide [data-close]");
  console.log("motion " + width + " OK");
  return { width, mobile, heroReplay: true, shortcuts: true, museReplay: true, packageChoice: true, guide: true, faq: true, reduced: true };
}

async function verifyPage(session, origin, size, motionOnly = false) {
  const { wait, send, evaluate } = session;
  const [width, height, mobile, name, agent] = size;
  await send("Emulation.setUserAgentOverride", {
    userAgent: agent ?? (mobile ? "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 Chrome/130.0 Mobile Safari/537.36" : ""),
  });
  await send("Emulation.setDeviceMetricsOverride", { width, height, mobile, deviceScaleFactor: 1 });
  await send("Emulation.setTouchEmulationEnabled", { enabled: mobile });
  const url = origin + sitePath;
  await Promise.all([wait("Page.loadEventFired"), send("Page.navigate", { url })]);
  async function paint() {
    await evaluate(`(async () => {
      const images = Array.from(document.images).filter(i => i.getAttribute("src") || i.srcset);
      for (const i of images) i.loading = "eager";
      await Promise.all([document.fonts.ready, ...images.map(i => i.decode())]);
      await new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)));
    })()`);
  }
  await evaluate('history.scrollRestoration = "manual"; scrollTo({top:0, behavior:"instant"})');
  await paint();
  if (motionOnly) return verifyMotion(session, click, paint, width, mobile);
  async function shot(filename, clip) {
    const result = await send("Page.captureScreenshot", {
      format: "png", fromSurface: true, captureBeyondViewport: !!clip, clip,
    });
    const bytes = Buffer.from(result.data, "base64");
    assert.equal(bytes.readUInt32BE(16), clip?.width ?? width);
    assert.equal(bytes.readUInt32BE(20), clip?.height ?? height);
    await writeFile(path.join(output, filename + ".png"), bytes);
  }
  const info = await evaluate(`(() => {
    const anchors = Array.from(document.querySelectorAll('a[href^="#"]'), a => a.hash.slice(1));
    return {
      url: location.href, title: document.title, width: innerWidth, height: innerHeight,
      images: document.images.length, anchors: anchors.length, css: document.styleSheets.length,
      missing: anchors.filter(id => id && !document.getElementById(decodeURIComponent(id))),
      roles: Array.from(document.querySelectorAll("#download article[data-role-card]"), card => card.dataset.roleCard),
      packages: Array.from(document.querySelectorAll("a[data-package]"), a => ({
        platform: a.dataset.package, href: a.href, label: a.innerText,
        role: a.closest("#download article[data-role-card]")?.dataset.roleCard,
        download: a.hasAttribute("download"), recommended: a.classList.contains("recommended"),
      })),
      questions: document.querySelectorAll("#faq details").length,
    };
  })()`);
  assert.equal(info.url, url);
  assert.deepEqual(await evaluate(`Array.from(document.querySelectorAll("a[href='admin/']"), a =>
    [a.closest("footer") !== null, a.textContent.trim(), a.href])`), [[true, "本站管理", url + "admin/"]]);
  assert(await evaluate(`Array.from(document.querySelectorAll("a[download]")).every(a =>
    a.href === new URL("THIRD-PARTY-NOTICES.txt", location.href).href ||
    a.href.startsWith(new URL("artifacts/releases/", location.href).href))`),
    "all downloads should resolve inside the site, including the host-only package");
  assert.equal(info.width, width, "missing responsive viewport");
  assert(info.anchors > 0 && info.questions > 0 && info.images >= 2 && info.css > 0);
  assert.deepEqual(info.missing, [], "broken section links");
  const card = role => "#download article[data-role-card=" + role + "]";
  const expectPlatform = name === "linux" ? "linux" : name === "ios" ? null : mobile ? "android" : "windows";
  assert.deepEqual(info.roles.slice().sort(), Object.keys(roles).sort(), "wrong download cards");
  assert.equal(info.roles[0], expectPlatform === "android" ? "guest" : "host", "wrong first card");
  if (expectPlatform === "android") {
    assert.equal(info.packages[0].platform, "android", "first download must work on Android");
    if (name === "mobile") {
      assert(await evaluate('document.querySelector("a[data-package=android]").getBoundingClientRect().bottom <= innerHeight'),
        "Android download not in first viewport");
    }
  }
  assert.equal(info.packages.length, 5);
  const recommendations = {};
  for (const [role, choices] of Object.entries(roles)) {
    const links = info.packages.filter(link => link.role === role);
    assert.deepEqual(links.map(link => link.platform).sort(), choices.slice().sort(), "wrong downloads for " + role);
    const recommended = links.filter(link => link.recommended).map(link => link.platform);
    assert.deepEqual(recommended, choices.includes(expectPlatform) ? [expectPlatform] : [],
      "wrong suggestion for " + role + " at " + name);
    recommendations[role] = recommended[0] ?? null;
  }
  if (name === "ios") assert(await evaluate("document.querySelector('.platform-note').checkVisibility()"));
  for (const [platform, pkg] of Object.entries(packages)) {
    const links = info.packages.filter(link => link.platform === platform);
    assert(links.length > 0, "missing download " + platform);
    const megabytes = (pkg.size / 1_000_000).toFixed(1);
    for (const { href, label, download } of links) {
      assert(download, "missing native download attribute for " + platform);
      assert.equal(href, origin + pkg.url);
      assert.match(label, labels[platform]);
      assert.match(label, new RegExp("(^|[^0-9.])" + pkg.version.replaceAll(".", "\\.") + "(?![0-9.])"),
        platform + " version missing from download label");
      assert.match(label, new RegExp("(^|[^0-9.])" + megabytes.replace(".", "\\.") + "\\s*MB\\b"),
        platform + " package size should read " + megabytes + " MB");
    }
    if (name === "desktop") {
      // Verify actual HTTP bytes without letting Chrome save a second installer.
      const response = await fetch(links[0].href, { headers, redirect: "error", signal: AbortSignal.timeout(15000) });
      assert.equal(response.status, 200);
      assert.equal(Number(response.headers.get("Content-Length")), pkg.size);
      assert.equal(response.headers.get("Content-Disposition"), 'attachment; filename="' + path.basename(pkg.url) + '"');
      const hash = createHash("sha256");
      for await (const chunk of response.body) hash.update(chunk);
      assert.equal(hash.digest("hex"), pkg.sha256);
    }
  }
  const checkWidth = async () => {
    const measured = await evaluate("Math.max(document.documentElement.scrollWidth, document.body.scrollWidth)");
    assert(measured <= width + 1, "overflow at " + width + "px: " + measured);
    return measured;
  };
  const scrollWidth = await checkWidth();
  const layout = { before: await measure() };
  const { cssContentSize } = await send("Page.getLayoutMetrics");
  const fullHeight = Math.ceil(cssContentSize.height);
  await shot(name);
  if (name === "desktop" || name === "mobile") {
    await shot(name === "desktop" ? "full" : "mobile-full",
      { x: 0, y: 0, width, height: fullHeight, scale: 1 });
    const rect = await evaluate('document.getElementById("download").getBoundingClientRect().toJSON()');
    assert(rect.height > 0, "missing download section");
    await shot(name + "-downloads",
      { x: 0, y: Math.floor(rect.y), width, height: Math.ceil(rect.bottom) - Math.floor(rect.y), scale: 1 });
    const features = await evaluate('document.getElementById("features").getBoundingClientRect().toJSON()');
    await shot(name + "-features",
      { x: 0, y: Math.floor(features.y), width, height: Math.ceil(features.bottom) - Math.floor(features.y), scale: 1 });
  }

  // Hit-test the rendered controls at their real viewport positions.
  async function click(selector, index = 0) {
    const find = `document.querySelectorAll(${JSON.stringify(selector)})[${index}]`;
    assert(await evaluate("!!" + find), "missing control " + selector);
    await evaluate(find + '.scrollIntoView({block:"center", behavior:"instant"})');
    await paint();
    const point = await evaluate(`(() => {
      const el = ${find};
      const r = el.getBoundingClientRect(), x = r.x + r.width / 2, y = r.y + r.height / 2;
      return r.width > 0 && r.height > 0 && r.left >= -1 && r.right <= innerWidth + 1 &&
        el.contains(document.elementFromPoint(x,y)) ? {x,y} : null;
    })()`);
    assert(point, "cannot reach " + selector + " at width " + width);
    if (mobile) {
      await send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [point] });
      await send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
    } else {
      for (const type of ["mousePressed", "mouseReleased"]) {
        await send("Input.dispatchMouseEvent", { type, ...point, button: "left", clickCount: 1 });
      }
    }
    await paint();
  }

  async function dialogState() {
    return evaluate(`(() => {
      const dialogs = Array.from(document.querySelectorAll("dialog[open]"));
      const dialog = dialogs[0];
      const r = dialog?.getBoundingClientRect();
      const images = Array.from(document.querySelectorAll("img"))
        .filter(img => (dialog?.id === "guide" && dialog.contains(img)) ||
          ["home.svg#desktop", "home.svg#console"].includes(img.getAttribute("src")))
        .filter(img => img.checkVisibility({ visibilityProperty: true, opacityProperty: true }));
      return {
        opened: dialogs.map(d => d.id),
        title: dialog?.querySelector("h2")?.innerText.trim(),
        text: dialog?.innerText.trim(),
        fits: !!dialog && r.width > 0 && r.height > 0 && r.left >= -1 && r.top >= -1 &&
          r.right <= innerWidth + 1 && r.bottom <= innerHeight + 1 && dialog.scrollWidth <= dialog.clientWidth + 1,
        images: images.map(img => img.getAttribute("src")),
        decoded: images.every(img => dialog?.contains(img) && img.naturalWidth > 0 && img.width > 0 && img.height > 0),
      };
    })()`);
  }
  async function openDialog(trigger, id) {
    await click(trigger);
    const state = await dialogState();
    assert.deepEqual(state.opened, [id], trigger + " did not open its dialog");
    assert(state.text && state.fits, id + " is empty or clipped at " + width + "px");
    await checkWidth();
    return state;
  }
  async function closeDialog(id) {
    await click("dialog#" + id + "[open] [data-close]");
    const state = await dialogState();
    assert.deepEqual(state.opened, [], id + " did not close");
    assert.deepEqual(state.images, [], "guide image visible outside its dialog");
    await checkWidth();
  }

  async function press(key, windowsVirtualKeyCode) {
    for (const type of ["keyDown", "keyUp"]) {
      await send("Input.dispatchKeyEvent", { type, key, code: key, windowsVirtualKeyCode });
    }
    await paint();
  }
  const escape = () => press("Escape", 27);

  async function jumpToDownloads(selector) {
    await click(selector);
    assert.equal(await evaluate("location.hash"), "#download");
    assert(await evaluate(`(() => {
      const section = document.getElementById("download").getBoundingClientRect();
      const card = document.querySelector("#download article[data-role-card]").getBoundingClientRect();
      return section.top < innerHeight && section.bottom > 0 && card.top < innerHeight && card.bottom > 0;
    })()`), "unreachable download section via " + selector);
  }
  async function measure() {
    return evaluate(`(() => {
      function edges(el) {
        const {left, right, width} = el.getBoundingClientRect();
        return {left, right, width};
      }
      const dialog = document.querySelector("dialog[open]");
      const frame = dialog && edges(dialog);
      const body = dialog && edges(dialog.querySelector(".body"));
      return {
        left: edges(document.querySelector(".brand")).left,
        width: edges(document.querySelector("#download")).width,
        gutter: innerWidth - document.documentElement.clientWidth,
        ...(dialog && {
          insetLeft: body.left - frame.left, insetRight: frame.right - body.right,
          overflow: dialog.scrollHeight > dialog.clientHeight, bodyWidth: body.width,
        }),
      };
    })()`);
  }
  async function verifyFade(selector) {
    const color = () => evaluate(`getComputedStyle(document.querySelector("${selector}")).scrollbarColor`);
    const motion = value => send("Emulation.setEmulatedMedia", {
      features: [{ name: "prefers-reduced-motion", value }],
    });
    await motion("no-preference");
    const move = x => send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y: 195 });
    await move(673);
    await sleep(240);
    const active = await color();
    const hidden = "rgba(0, 0, 0, 0) rgba(0, 0, 0, 0)";
    assert.notEqual(active, hidden);
    await sleep(1540);
    const idle = await color();
    await shot(selector === "#guide" ? "idle-dialog" : "idle-page");
    assert.equal(idle, hidden, "scrollbar should disappear when idle");
    const start = await evaluate("window.scrollY");
    if (selector === "#guide") {
      await send("Input.dispatchMouseEvent", { type: "mouseWheel", x: 684, y: 240, deltaX: 0, deltaY: 175 });
    } else {
      await move(684);
    }
    await paint();
    const fading = await color();
    await sleep(220);
    assert.equal(await color(), active, "input did not reveal scrollbar");
    if (selector === "#guide") {
      assert(await evaluate('document.getElementById("guide").scrollTop') > 0, "scrolling did not reach guide");
      assert.equal(await evaluate("window.scrollY"), start, "background scrolled behind dialog");
    }
    console.log(selector, { idle, fading, active });
    await motion("reduce");
    return { idle, fading, active };
  }
  const fades = {};
  if (name === "desktop") fades.page = await verifyFade("html");
  await openDialog(card("host") + " button.guide-link", "guide");
  layout.closedDetails = await measure();
  await click("[data-guide=host] summary");
  layout.openDetails = await measure();
  if (name === "desktop") {
    await shot("scrolling-dialog");
    fades.guide = await verifyFade("#guide");
    assert.deepEqual(await measure(), layout.openDetails, "fading moved content");
  }
  await closeDialog("guide");
  layout.after = await measure();
  if (name === "desktop") {
    console.log("layout", JSON.stringify(layout));
    assert(layout.before.gutter > 0, "this test requires a classic desktop scrollbar");
    assert(layout.openDetails.overflow && !layout.closedDetails.overflow, "missing transition to scrollable");
  }
  for (const state of Object.values(layout)) {
    assert(Math.abs(state.left - layout.before.left) <= 1 && Math.abs(state.width - layout.before.width) <= 1,
      "background moved at " + name);
    if (state.bodyWidth) assert(Math.abs(state.insetLeft - state.insetRight) <= 1, "uneven gutters at " + name);
  }
  assert.equal(layout.openDetails.bodyWidth, layout.closedDetails.bodyWidth, "dialog content moved at " + name);
  await evaluate('document.querySelector("[data-guide=host] details").open = false');
  async function checkInstructions(role, platform) {
    const state = await dialogState();
    assert.deepEqual(state.opened, ["guide"]);
    assert(state.fits && state.title, "clipped or missing guide for " + role + "/" + platform);
    assert(await evaluate('document.querySelector("[data-guide=' + role + ']").checkVisibility()'),
      "wrong guide for " + role);
    if (role === "host") {
      assert(state.text.includes("提供家里的应用") && state.text.includes("邀请设备"));
      assert(state.text.includes("在家庭主机的开始菜单打开「懒狼管理」"));
      assert(state.text.includes("一个网络只需一台家庭主机") && state.text.includes("加入已有网络"));
      assert(state.text.includes("网络与证书信息") && state.text.includes("home.example.com:51888"),
        "missing direct connection address guidance");
    } else if (role === "guest") {
      const android = platform === "android";
      assert(state.text.includes(android ? "添加并连接" : "「连接」"));
      assert(!state.text.includes(android ? "「连接」" : "添加并连接"));
      assert(state.text.includes("「粘贴邀请」") && !state.text.includes("立即连接"));
      if (android) {
        assert(state.text.includes("仅添加，暂不连接") && !state.images.length);
        assert(state.text.includes("「扫描二维码」") && state.text.includes("「粘贴」") && !state.text.includes("「接受邀请」"));
      } else {
        assert(["安装桌面客户端", "＋ 添加连接", "分享本机应用", "「分享本机」", "提交申请", "访问与共享", "连回家里"].every(t => state.text.includes(t)),
          "the desktop guide should submit shares to the joined network");
        assert(state.text.split("「粘贴邀请」").length === 3 && !state.text.includes("「加入其他网络」"),
          "the desktop guide must cover both opening the invite form and pasting the invitation");
      }
    } else if (platform === "linux") {
      assert(state.text.includes(path.basename(packages.linux.url)), "Linux guide missing exact filename");
    } else {
      assert(state.text.includes("复制配对邀请") && !state.text.includes("linux-amd64"),
        "Windows relay guide must match the setup program");
    }
    return state;
  }
  const modes = Object.keys(roles);
  const guides = { guest: ["home.svg#desktop"], host: ["home.svg#console"], relay: [] };
  for (const mode of modes) {
    await openDialog(card(mode) + " button.guide-link", "guide");
    let guide = await checkInstructions(mode, recommendations[mode] ?? "windows");
    if (name === "desktop" || name === "mobile") {
      await shot((name === "mobile" ? "mobile-" : "") + mode + "-guide");
    }
    if (mode === "host") {
      assert(guide.text.includes("邀请设备") && !guide.images.length);
      await click("[data-guide=host] summary");
      guide = await dialogState();
    }
    if (mode === "guest") {
      await click("[data-device=android]");
      await checkInstructions(mode, "android");
      await click("[data-device=windows]");
      guide = await checkInstructions(mode, "windows");
    }
    if (mode === "relay") {
      await click("[data-relay-os=linux]");
      await checkInstructions(mode, "linux");
      if (name === "desktop" || name === "mobile") await shot(name + "-linux-guide");
      await click("[data-relay-os=windows]");
      guide = await checkInstructions(mode, "windows");
    }
    assert.deepEqual(guide.images, guides[mode], "wrong guide image for " + mode);
    assert(guide.fits && guide.decoded, "missing or broken guide image for " + mode);
    if (mode === "guest") {
      await click("#zoom");
      assert(await evaluate(`document.querySelector("#zoom").getAttribute("aria-pressed") === "true" &&
        document.querySelector(".preview").scrollWidth > document.querySelector(".preview").clientWidth`));
      assert((await dialogState()).fits, "zoom overflowed dialog");
      if (name === "desktop") {
        const { x, y, start } = await evaluate(`(() => {
          const frame = document.querySelector(".preview");
          const rect = frame.getBoundingClientRect();
          return { x: rect.left + 240, y: rect.top + 160, start: frame.scrollLeft };
        })()`);
        await send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, buttons: 1, button: "left", clickCount: 1 });
        for (const step of [10, 40, 80]) {
          await send("Input.dispatchMouseEvent", { type: "mouseMoved", x: x-step, y, buttons: 1, button: "left" });
        }
        await send("Input.dispatchMouseEvent", { type: "mouseReleased", x: x-80, y, button: "left", clickCount: 1 });
        await paint();
        assert(await evaluate('document.querySelector(".preview").scrollLeft') > start + 60, "desktop pan did not work");
      }
      await click(".preview");
      assert.equal(await evaluate('document.querySelector("#zoom").getAttribute("aria-pressed")'), "false");
    }
    await closeDialog("guide");
    assert(await evaluate('document.activeElement.matches("' + card(mode) + ' button.guide-link")'),
      "focus lost after closing " + mode);
  }
  const updates = await openDialog("#changes", "updates");
  assert.deepEqual(updates.images, [], "guide image leaked into updates");
  for (const pkg of Object.values(packages)) assert(updates.text.includes(pkg.version));
  assert(updates.text.includes("Windows 安装包 " + packages.windows.version) && updates.text.includes("安卓版 " + packages.android.version));
  assert(packages.windows.relay && updates.text.includes("独立中继 " + packages.windows.relay));
  assert(packages.windows.desktop && updates.text.includes("桌面客户端 " + packages.windows.desktop));
  assert(packages.windows.host && ["家庭主机 " + packages.windows.host, "Linux x64 中继 " + packages.linux.version,
    "读取看板快照", "服务状态", "访问与共享", "连回家里", "分享本机应用", "「分享本机」", "批准共享", "本机组件", "备份数据"].every(t => updates.text.includes(t)),
    "release notes must cover sharing, local components and the packaged host");
  assert(["家里的浏览器", "另建网页", "设备授权保留", "重新选择设备", "换浏览器", "只读看板", "预览"].every(t => updates.text.includes(t)),
    "release notes should distinguish websites, read-only dashboards and existing window grants");
  await click("#updates summary", 0);
  assert((await dialogState()).text.includes("停止 LazyWolf"));
  await closeDialog("updates");
  for (const role of ["host", "guest"]) {
    await click('.start a[href="#start-' + role + '"]');
    assert.equal(await evaluate("location.hash"), "#start-" + role);
    assert(await evaluate(`(() => {
      const target = document.querySelector(".roles article:target");
      const bounds = target.querySelector("a[data-package]").getBoundingClientRect();
      return target.dataset.roleCard === "${role}" && bounds.top >= 0 && bounds.bottom <= innerHeight;
    })()`), "role shortcut missed the appropriate download at " + name);
  }
  const museJump = '.copy a[href="#muse"]';
  await click(museJump);
  assert.equal(await evaluate("location.hash"), "#muse");
  for (const [topic, expected] of Object.entries({
    file: ["报价单.pdf", "仅查看"], pc: ["书房电脑在线吗", "懒狼客户端", "运行中", "已停止", "不能启停"],
    album: ["家庭相册", "离线", "不用开放照片"], power: ["支持读图", "一张图", "420 W"],
  })) {
    const selector = "[data-example=" + topic + "]";
    if (topic !== "file") await click(selector);
    const result = await evaluate(`(() => {
      const button = document.querySelector("${selector}");
      const panels = Array.from(document.querySelectorAll("[data-answer]"));
      const active = panels.filter(el => el.checkVisibility({visibilityProperty:true}));
      const selected = document.querySelectorAll('[data-example][aria-pressed="true"]');
      const b = button.getBoundingClientRect();
      return { title: button.innerText, hit: b.height >= 44 && b.width >= 44,
        ok: selected.length === 1 && selected[0] === button && active.length === 1 &&
          panels.every(el => el.inert === (el !== active[0])) &&
          active[0].id === button.getAttribute("aria-controls") && active[0].dataset.answer === "${topic}",
        text: active[0]?.innerText };
    })()`);
    assert(result.ok && result.hit && expected.every(t => result.text.includes(t)), "wrong Muse demo " + topic + " at " + name);
    assert(!result.title.includes("预告") && !result.text.includes("预告"), "obsolete preview label for " + topic);
    await checkWidth();
    if (["desktop", "mobile"].includes(name) && ["file", "power"].includes(topic)) {
      const box = await evaluate('document.getElementById("muse").getBoundingClientRect().toJSON()');
      await shot(name + "-muse-" + topic, {x:0, y:Math.floor(box.top + await evaluate("scrollY")), width, height:Math.ceil(box.height) + 1, scale:1});
    }
    const help = await openDialog("#muse .connect-agent", "agent");
    const required = {
      file: ["添加共享文件夹", "可浏览", "仅查看", "取消「查看设备和应用」"],
      pc: ["查询服务状态", "远程桌面", "懒狼客户端", "不开放"],
      album: ["访问范围", "家庭相册", "无需登录"],
      power: ["免登录", "支持读图", "取消「查看设备和应用」", "只勾选「读取看板快照」", "不能点击或输入", "撤销", "无法收回"],
    }[topic];
    const question = await evaluate('document.querySelector("[data-answer]:not([inert]) .question").textContent');
    assert([...required, question, "HTTPS", "创建授权", "请勿发到聊天里"].every(t => help.text.includes(t)), "wrong setup guide for " + topic);
    if (topic === "power") {
      assert(help.title.includes("Muse Agent") && !help.text.includes("预告") && !help.text.includes("添加共享文件夹"));
      if (["desktop", "mobile"].includes(name)) await shot(name + "-muse-power-guide");
      await click("#agent details[data-setup-for=power] summary");
      const editing = await dialogState();
      assert(editing.fits && ["编辑权限", "保存权限", "无需重新导入", "改址或换证"].every(t => editing.text.includes(t)));
    }
    await closeDialog("agent");
  }
  await click(museJump);
  assert(await evaluate('document.querySelector("#demo-file").checkVisibility({visibilityProperty:true})'), "Muse shortcut should reopen the file example");
  assert(await evaluate('document.querySelector("#muse .connect-agent").getBoundingClientRect().height >= 44'));
  const positions = await evaluate(`Array.from(document.querySelectorAll("#scenes button"), button => {
    const { left, top, height } = button.getBoundingClientRect();
    return { left, top, height };
  })`);
  assert.equal(positions.length, 3);
  for (const [index, pos] of positions.entries()) {
    assert(pos.height >= 44, "feature button too small");
    if (width > 800) assert(Math.abs(positions[0].top - pos.top) <= 1, "uneven feature row");
    if (width <= 800) assert(Math.abs(positions[0].left - pos.left) <= 1, "uneven feature list");
  }
  for (const id of ["home", "office", "privacy", "agent"]) {
    const state = await openDialog("#features [data-show=" + id + "]", id);
    assert(state.title && state.text.length > state.title.length);
    if (id === "privacy") {
      const snapshot = ["desktop", "mobile", "compact", "landscape"].includes(name);
      assert(state.text.includes("隐私建议") && state.text.includes("限制连接") &&
        state.text.includes("已安装的应用清单") && !state.text.includes("扫描应用"));
      if (snapshot) await shot(name + "-privacy");
      for (const [index, hint] of ["本次拦截", "解除限制"].entries()) {
        await click("#privacy [data-protection=phone] summary", index);
        assert((await dialogState()).text.includes(hint), "missing privacy advice " + hint);
      }
      await click("#privacy [data-protect=usb]");
      const usb = await dialogState();
      assert(usb.fits && usb.text.includes("扫描应用") && !usb.text.includes("隐私建议"));
      await click("#privacy [data-protection=usb] summary");
      assert((await dialogState()).text.includes("恢复应用"));
      if (snapshot) await shot(name + "-usb");
      await click("#privacy [data-protect=phone]");
      assert((await dialogState()).text.includes("隐私建议"));
    }
    if (id === "office") {
      assert(["分享应用的电脑选「访问与共享」", "手机选「连回家里」", "无需再装家庭主机或中继", "「分享本机」", "提交申请", "查看申请", "批准共享",
        "撤回申请", "停止共享"].every(t => state.text.includes(t)), "missing steps in the office guide");
      await click("#office summary", 0);
      const expanded = await dialogState();
      assert(expanded.fits && expanded.text.includes("连接设置") && expanded.text.includes("停止共享并批准切换"));
    }
    if (id === "agent") {
      assert(await evaluate(`(() => {
        const card = document.querySelector("#features [data-show=agent]").closest("article");
        return card.querySelector("h2").innerText.includes("Muse Agent") &&
          card.innerText.includes("报价单") && card.innerText.includes("对话示例") &&
          document.querySelector("meta[name=description]").content.includes("Muse Agent");
      })()`), "Muse Agent entry or example missing");
      assert(state.title.includes("Muse Agent") &&
        ["HTTPS", "查看设备和应用", "私密配置", "请勿发到聊天里", "帮我找最新版报价单"].every(t => state.text.includes(t)),
        "Muse onboarding needs a safe first query and private credential handling");
      assert(state.text.includes("添加助手") && state.text.includes("创建授权") &&
        state.text.includes("只读") && state.text.includes("下载接入文件") && state.text.includes("复制接入说明") &&
        state.text.includes("访问凭证"));
      if (["desktop", "mobile", "compact", "landscape"].includes(name)) await shot(name + "-agent");
      for (const [index, hint] of ["删除共享文件", "分享给 AI 助手的文件", "撤销"].entries()) {
        await click("#agent details:not([hidden]) summary", index);
        const expanded = await dialogState();
        assert(expanded.fits && expanded.text.includes(hint), "missing Agent guidance for " + hint);
        if (index === 1) assert(expanded.text.includes("几台设备在线") && expanded.text.includes("查询服务状态"));
        if (index === 0) assert(["可浏览", "编辑权限", "同时允许", "确认保存", "普通应用和共享文件夹可以分开选"].every(t => expanded.text.includes(t)));
      }
    }
    await closeDialog(id);
    if (id === "agent") {
      assert(await evaluate('document.activeElement.matches("#features [data-show=agent]")'), "Agent guide lost opener focus");
      await openDialog("#features [data-show=agent]", id);
      assert(await evaluate('!document.querySelector("#agent details[open]") && document.getElementById("agent").scrollTop === 0'),
        "Agent guide did not reopen at the first step");
      await closeDialog(id);
    }
  }
  const wideFAQ = width >= 960;
  const tabs = "#faq button[role=tab]", summaries = "#faq details > summary";
  const answerVisible = i => evaluate(`document.querySelectorAll("#faq details")[${i}]
    .querySelector(":scope[open] .faq-answer")?.checkVisibility({ visibilityProperty: true })`);
  assert.equal(info.questions, 9);
  async function faqShot(suffix = "") {
    const rect = await evaluate('document.querySelector("#faq").getBoundingClientRect().toJSON()');
    await shot(name + "-faq" + suffix, {
      x: 0, y: Math.floor(rect.top + await evaluate("scrollY")), width, height: Math.ceil(rect.height) + 1, scale: 1,
    });
  }
  // Resolve the topic from its action, regardless of the order of questions.
  async function openFAQ(action) {
    const i = await evaluate(`Array.from(document.querySelectorAll("#faq .faq-answer"))
      .findIndex(panel => panel.querySelector(${JSON.stringify(action)}))`);
    assert(i >= 0, "missing FAQ action " + action);
    await click(wideFAQ ? tabs : summaries, i);
    return async () => {
      assert(await evaluate(`document.activeElement.matches("#faq ${action}")`), "lost FAQ focus " + action);
      if (!wideFAQ) await click(summaries, i);
    };
  }
  async function checkReader(i, focused = false) {
    const state = await evaluate(`(() => {
      const tabs = [...document.querySelectorAll("${tabs}")];
      const panels = [...document.querySelectorAll("#faq .faq-answer")];
      const summaries = [...document.querySelectorAll("${summaries}")];
      const i = ${i}, panel = panels[i];
      const visible = el => el.checkVisibility({ visibilityProperty: true });
      const box = document.querySelector("#faq .faq-reader").getBoundingClientRect();
      return {
        selected: tabs.length === 9 && summaries.every(s => !visible(s)) &&
          tabs.every((t, j) => visible(t) && t.tabIndex === (j === i ? 0 : -1)
            && t.getAttribute("aria-selected") === String(j === i)),
        linked: panels.length === 9 && panels.every((p, j) => p.matches('[role=tabpanel]') && !!p.id &&
          tabs[j]?.getAttribute("aria-controls") === p.id && visible(p) === (j === i) && p.inert === (j !== i)),
        title: panel.querySelector("h3")?.textContent.trim(),
        question: summaries[i].querySelector("span").textContent.trim(),
        fits: panel.scrollWidth <= panel.clientWidth + 1 && panel.scrollHeight <= panel.clientHeight + 1,
        focused: tabs[i] === document.activeElement,
        grid: ["offsetLeft", "offsetTop"].map(prop => new Set(tabs.map(t => t[prop])).size),
        box: [box.left, box.top + scrollY, box.width, box.height],
      };
    })()`);
    assert(state.selected && state.linked && state.fits, "invalid FAQ at " + name + ": " + JSON.stringify(state));
    assert.equal(state.title, state.question);
    assert.deepEqual(state.grid, [3, 3]);
    if (focused) assert(state.focused, "keyboard focus left the FAQ");
    return state.box;
  }
  // Keep CDP's beyond-viewport screenshot overrides out of the geometry comparison.
  if (wideFAQ) {
    await evaluate('document.querySelector("#faq").scrollIntoView({block:"center", behavior:"instant"})');
    await paint();
  }
  const reader = wideFAQ && await checkReader(0);
  for (let i = 0; i < info.questions; i++) {
    if (wideFAQ) {
      await click(tabs, i);
      assert.deepEqual(await checkReader(i), reader, "FAQ moved on " + name + " selection " + i);
    } else {
      const open = () => evaluate(`document.querySelectorAll("#faq details")[${i}].open`);
      if (await open()) await click(summaries, i);
      await click(summaries, i);
      assert(await answerVisible(i), "FAQ did not open " + i);
      if (name === "mobile" && i === 0) await faqShot();
      await checkWidth();
      await click(summaries, i);
      assert(!(await open()), "FAQ did not close " + i);
    }
    await checkWidth();
  }
  if (name === "desktop") {
    for (const [key, code, index] of [
      ["Home", 36, 0], ["ArrowRight", 39, 1], ["ArrowDown", 40, 4],
      ["ArrowLeft", 37, 3], ["ArrowUp", 38, 0], ["End", 35, 8],
    ]) {
      await press(key, code);
      assert.deepEqual(await checkReader(index, true), reader, "FAQ moved on " + key);
    }
    const resize = async w => {
      await send("Emulation.setDeviceMetricsOverride", { width: w, height, mobile, deviceScaleFactor: 1 });
      await paint();
      assert(await evaluate("document.documentElement.scrollWidth <= innerWidth + 1"));
    };
    await resize(959);
    assert(await answerVisible(8), "FAQ lost selection at the narrow breakpoint");
    await resize(960);
    await checkReader(8);
    await resize(width);
    assert.deepEqual(await checkReader(8), reader);
  }
  if (name === "desktop" || name === "laptop") {
    await click(tabs, 0);
    assert.deepEqual(await checkReader(0), reader);
    await faqShot();
  }
  const closeVPN = await openFAQ("[data-start=usb]");
  if (name === "desktop") await faqShot("-vpn");
  const usbGuide = await openDialog("#faq [data-start=usb]", "privacy");
  assert(usbGuide.text.includes("扫描应用") && !usbGuide.text.includes("隐私建议"));
  assert.equal(await evaluate('document.querySelectorAll("#privacy details[open]").length'), 0);
  await closeDialog("privacy");
  await closeVPN();
  const closeHost = await openFAQ("[data-role=host]");
  await openDialog("#faq [data-role=host]", "guide");
  await checkInstructions("host", "windows");
  await closeDialog("guide");
  await closeHost();
  // Let the browser initiate the native download. Deny persistence of a second package.
  const receipts = () => evaluate(`Object.fromEntries(Array.from(
    document.querySelectorAll("#download article[data-role-card]"), card => {
      const hint = card.querySelector(".receipt");
      return [card.dataset.roleCard, hint?.checkVisibility() ? hint.innerText.trim() : ""];
    }))`);
  const downloads = [];
  for (const { role, platform } of info.packages) {
    const selector = card(role) + " a[data-package=" + platform + "]";
    const before = await receipts();
    const [request] = await Promise.all([wait("Browser.downloadWillBegin"), click(selector)]);
    const pkg = packages[platform];
    assert.equal(request.url, origin + pkg.url);
    assert.equal(request.suggestedFilename, path.basename(pkg.url));
    downloads.push({ role, platform, filename: request.suggestedFilename });
    assert.equal(await evaluate("location.href"), url + "#muse", "a native download must preserve the current page and section");
    const after = await receipts();
    assert(after[role] && after[role] !== before[role], "missing or stale hint for " + selector);
    if (role === "guest" && platform === "windows") assert(after[role].includes("「粘贴邀请」"));
    assert.deepEqual(after, { ...before, [role]: after[role] }, "download changed a different role");
    assert(await evaluate(`(() => {
      const card = document.querySelector("${card(role)}");
      const hint = card.querySelector(".receipt").getBoundingClientRect();
      const rect = card.getBoundingClientRect();
      return hint.width > 0 && hint.height > 0 && hint.top >= rect.top - 1 && hint.bottom <= rect.bottom + 1 &&
        hint.left >= rect.left - 1 && hint.right <= rect.right + 1;
    })()`), "hint outside download card " + role);
    if (name === "compact" || name === "mobile" || name === "desktop") await shot(name + "-" + role + "-" + platform);
    if (name === "ios") assert(await evaluate("document.querySelector('.platform-note').checkVisibility()"));
    await openDialog(card(role) + " button.guide-link", "guide");
    await checkInstructions(role, platform);
    await closeDialog("guide");
    await checkWidth();
  }
  const closeSetup = await openFAQ("[data-role=setup]");
  const setup = await openDialog("#faq [data-role=setup]", "guide");
  assert(setup.text.includes("安装桌面客户端") && setup.text.includes("安装或修复") && setup.text.includes("加入已有网络") && setup.text.includes("提供家里的应用") &&
    setup.text.includes("搭建中继服务器"));
  if (name === "compact" || name === "desktop") await shot(name + "-setup");
  await openDialog("[data-guide=setup] [data-role=host]", "guide");
  const host = await checkInstructions("host", "windows");
  const linked = await openDialog("[data-guide=host] [data-role=relay]", "guide");
  assert(linked.text.includes("配对邀请"));
  if (name === "desktop") await escape();
  else await click("#guide [data-back]");
  assert.equal((await dialogState()).title, host.title);
  assert(await evaluate('document.activeElement.matches("[data-guide=host] [data-role=relay]")'));
  await click("#guide [data-back]");
  assert.equal((await dialogState()).title, setup.title);
  for (const role of ["guest", "relay"]) {
    await openDialog("[data-guide=setup] [data-role=" + role + "]", "guide");
    await checkInstructions(role, "windows");
    await click("#guide [data-back]");
    assert.equal((await dialogState()).title, setup.title);
  }
  if (name === "desktop") await escape();
  else await closeDialog("guide");
  assert.deepEqual((await dialogState()).opened, []);
  await closeSetup();
  const closeRelay = await openFAQ("[data-role=relay]");
  const relay = await openDialog("#faq [data-role=relay]", "guide");
  assert(relay.title.includes("中继") && relay.text.includes("配对邀请"));
  await closeDialog("guide");
  await closeRelay();
  const badge = 'footer [data-show="license"]';
  const license = await openDialog(badge, "license");
  assert.equal(license.title, "开源许可与致谢");
  assert(license.text.includes("ZXing") && license.text.includes("NOIR"));
  assert(license.text.includes("AGPL-3.0-only") && license.text.includes("对应源码"));
  assert(projectLicense.startsWith("GNU AFFERO GENERAL PUBLIC LICENSE"));
  assert(projectLicense.includes("13. Remote Network Interaction"));
  assert.equal(await evaluate('document.querySelector("#license details").open'), false);
  assert.deepEqual(await evaluate(`Array.from(document.querySelectorAll("a.repo"), a => [
    a.closest("nav,footer,dialog").localName, a.href, a.target,
    a.relList.contains("noreferrer") && a.relList.contains("noopener")
  ])`), ["nav","footer","dialog"].map(place => [place, repository, "_blank", true]));
  await evaluate('document.getElementById("license").scrollTop = 0');
  if (["desktop", "mobile", "compact"].includes(name)) await shot(name + "-license");
  await click("#license summary");
  assert.equal(await evaluate('document.querySelector("#license details[open] pre").textContent'), projectLicense);
  assert((await dialogState()).fits, "license text overflows at " + width);
  await click("#license summary");
  assert.equal(await evaluate('document.querySelector("#notices pre").textContent'), "");
  const showNotices = async () => {
    await click("#notices summary");
    return evaluate(`new Promise(resolve => {
      const region = document.getElementById("notices");
      const watcher = new MutationObserver(done);
      function done() {
        if (region.querySelector("pre:not([hidden]), a:not([hidden])")) {
          watcher.disconnect();
          resolve(region.querySelector("pre").hidden ? "fallback" : "text");
        }
      }
      watcher.observe(region, { attributes: true, subtree: true, attributeFilter: ["hidden"] });
      done();
    })`);
  };
  if (name === "desktop") {
    assets.delete(noticePath);
    try {
      assert.equal(await showNotices(), "fallback");
      assert.equal(await evaluate('document.querySelector("#notices a").href'), repository + "/blob/main/" + noticeName);
      await click("#notices summary");
    } finally {
      assets.set(noticePath, notices);
    }
  }
  assert.equal(await showNotices(), "text");
  assert.equal(await evaluate('document.querySelector("#notices pre").textContent'), notices.data.toString("utf8").replace(/^\uFEFF/, ""));
  assert((await dialogState()).fits, "notices overflow at " + width);
  await click("#notices summary");
  const [download] = await Promise.all([wait("Browser.downloadWillBegin"), click("#license a[download]")]);
  assert.equal(download.url, origin + noticePath);
  assert.equal(download.suggestedFilename, noticeName);
  await closeDialog("license");
  assert(await evaluate('document.activeElement.matches(\'footer [data-show="license"]\')'));
  await evaluate('scrollTo({ top: document.body.scrollHeight, behavior: "instant" })');
  await paint();
  if (["desktop", "mobile", "compact"].includes(name)) await shot(name + "-footer");
  assert(await evaluate(`["header.wrap","footer .wrap"].every(selector => {
    const row = document.querySelector(selector);
    if (!row.querySelector(".repo").checkVisibility()) return false;
    const boxes = [...row.querySelectorAll("a,button")].filter(el => el.checkVisibility())
      .map(el => el.getBoundingClientRect());
    return boxes.every((box, i) => box.width > 0 && box.height >= 36 && box.left >= 0 &&
      box.right <= innerWidth && boxes.slice(i + 1).every(b =>
        box.right <= b.left || b.right <= box.left || box.bottom <= b.top || b.bottom <= box.top));
  })`), "navigation or footer overlaps at " + width);
  await jumpToDownloads('footer a[href="#download"]');
  await jumpToDownloads('nav a[href="#download"]');
  assert.deepEqual(session.errors, []);
  console.log(name + " " + width + "x" + height + " OK");
  return { name, width, height, scrollWidth, fullHeight, anchors: info.anchors, questions: info.questions,
    layout, fades, modes, guides, updates: true, privacy: true, agent: true, examples: ["file","pc","album","power"], roleShortcuts: true, recommendations,
    repository, license: "AGPL-3.0-only", thirdPartyNotices: download.suggestedFilename,
    nativeDownloads: downloads, downloadHints: downloads.length };
}

await mkdir(output, { recursive: true });
assert.equal(await realpath(output), output);
const profile = await mkdtemp(path.join(output, "chrome-test-"));
const original = await lstat(profile, { bigint: true });
let chrome, session;
try {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const host = "127.0.0.1:" + server.address().port;
  chrome = spawn(chromePath, [
    "--headless=new", "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0",
    "--user-data-dir=" + profile, "--no-first-run", "--no-default-browser-check",
    "--disable-background-networking", "--disable-sync", "--disable-component-update",
    "--disable-extensions", "--disable-quic", "--disable-default-apps",
    "--proxy-server=http://" + host, "--proxy-bypass-list=<-loopback>;" + host,
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1", "about:blank",
  ], { windowsHide: true, stdio: ["ignore", "ignore", "pipe"] });
  session = await connect(chrome);
  await session.send("Page.enable");
  await session.send("Runtime.enable");
  await session.send("Log.enable");
  await session.send("Network.enable");
  await session.send("Network.setExtraHTTPHeaders", { headers });
  await session.send("Browser.setDownloadBehavior", { behavior: "deny", eventsEnabled: true });
  const motion = [];
  for (const size of [[1440, 900, false], [390, 844, true]]) {
    await session.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "no-preference" }] });
    motion.push(await verifyPage(session, "http://" + host, size, true));
  }
  await session.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
  const views = [];
  for (const size of [
    [1440, 960, false, "desktop"], [320, 700, true, "compact"], [390, 844, true, "mobile"],
    [360, 800, true, "small"], [768, 1024, true, "tablet"], [1024, 768, false, "laptop"],
    [1920, 1080, false, "wide"], [844, 390, true, "landscape"],
  ]) views.push(await verifyPage(session, "http://" + host, size));
  views.push(await verifyPage(session, "http://" + host, [375, 812, true, "ios",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1"]));
  views.push(await verifyPage(session, "http://" + host, [1366, 768, false, "linux",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36"]));
  assert.deepEqual(session.errors, []);
  const report = { testedAt: new Date().toISOString(), path: sitePath, packages, views, motion };
  await writeFile(path.join(output, "report.json"), JSON.stringify(report, null, 2) + "\n");
} finally {
  if (chrome?.pid && chrome.exitCode === null && chrome.signalCode === null) {
    const exited = once(chrome, "exit");
    if (session?.ws.readyState === WebSocket.OPEN) {
      session.ws.send(JSON.stringify({ id: 999999, method: "Browser.close" }));
      await Promise.race([exited, sleep(1800)]);
      session.ws.close();
    }
    if (chrome.exitCode === null && chrome.signalCode === null) chrome.kill();
    await exited;
  }
  server.close();
  server.closeAllConnections();
  const current = await lstat(profile, { bigint: true });
  assert(path.dirname(profile) === output && /^chrome-test-[a-z0-9]{6}$/i.test(path.basename(profile)) &&
    current.isDirectory() && !current.isSymbolicLink() && await realpath(profile) === profile &&
    current.dev === original.dev && current.ino === original.ino, "unexpected Chrome profile");
  await rm(profile, { recursive: true, maxRetries: 5 });
}
