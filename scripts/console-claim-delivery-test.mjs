// Exercise the real console functions with fake DOM and fetch, without a server.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const source = readFileSync(new URL("../internal/console/static/app.js", import.meta.url), "utf8");

function fixture(delivery, creation = { id: "claim-test" }) {
  const nodes = new Map();
  const node = (id) => {
    if (!nodes.has(id)) nodes.set(id, {
      id, textContent: "", value: "", hidden: false, open: false,
      classList: { toggle() {} },
      showModal() { this.open = true; }, close() { this.open = false; },
      replaceChildren() {}, removeAttribute() {}, reset() {},
      querySelector() { return { insertAdjacentElement() {} }; },
      closest() { return node("claimDialog"); }
    });
    return nodes.get(id);
  };
  const document = {
    hidden: false, getElementById: node, addEventListener() {},
    querySelector: () => node("claimDialog").open ? node("claimDialog") : null,
    querySelectorAll: () => [], body: { append() {} }
  };
  const calls = [];
  const response = (status, body) => ({
    status, ok: status >= 200 && status < 300,
    json: async () => {
      if (body instanceof Error) throw body;
      return body;
    }
  });
  const fetch = async (path) => {
    calls.push(path);
    const result = await (calls.length === 1 ? creation : delivery);
    if (result instanceof Error) throw result;
    return response(result.status ?? 200, result.body ?? result);
  };
  const context = vm.createContext({ document, location: new URL("https://console.example/"), fetch, AbortController, setTimeout, clearTimeout, URL, console });
  vm.runInContext(source, context);
  vm.runInContext('authenticated = true; data = { status: {}, settings: { saved: { endpoint: "vpn.example.invalid:51888" } } }; load = async () => true;', context);
  return { context, calls, node, document };
}

async function run(f) {
  await vm.runInContext('generateWireGuard({ id: "device-test", name: "测试设备", status: "pending" })', f.context);
  // Older revisions did not return mutate's promise; still wait for the
  // actual asynchronous UI operation before inspecting its result.
  for (let n = 0; vm.runInContext("busy", f.context) && n < 30; n++) {
    await new Promise((resolve) => setImmediate(resolve));
  }
  assert.equal(vm.runInContext("busy", f.context), false, "UI operation did not finish");
}

test("truncated or incomplete QR delivery response offers safe recovery without retry", async () => {
  for (const body of [new Error("truncated secret"), {}, { config: "" }]) {
    const f = fixture({ status: 200, body });
    await run(f);
    assert.equal(f.calls.length, 2);
    assert.match(f.node("claimError").textContent, /结果未确认.*刷新.*若设备已激活.*撤销/);
    assert.doesNotMatch(f.node("claimError").textContent, /truncated secret/);
    assert.equal(f.node("claimContent").hidden, true);
  }
});

test("lost response and ambiguous server failure do not assume whether activation committed", async () => {
  for (const delivery of [new Error("network failure"), { status: 500, body: { error: "internal" } },
    { status: 502, body: { error: "upstream_failure" } }]) {
    const f = fixture(delivery);
    await run(f);
    assert.equal(f.calls.length, 2);
    assert.match(f.node("claimError").textContent, /结果未确认.*若设备已激活/);
  }
});

test("explicit post-commit and storage uncertainty retain their stronger guidance", async () => {
  for (const [kind, expected] of [["claim_post_commit_error", /已使用.*撤销/], ["write_uncertain", /停止修改和重试.*停服/],
    ["storage_quarantined", /停止修改和重试.*停服/], ["restart_pending", /重启/]]) {
    const f = fixture({ status: 500, body: { error: kind } });
    await run(f);
    assert.equal(f.calls.length, 2);
    assert.match(f.node("claimError").textContent, expected);
  }
});

async function waitForDelivery(f) {
  for (let n = 0; f.calls.length < 2 && n < 30; n++) await new Promise((resolve) => setImmediate(resolve));
  assert.equal(f.calls.length, 2, "delivery request did not start");
}

test("a completed delivery after closing or hiding discards the secret and reports recovery", async () => {
  for (const reason of ["closed", "hidden"]) {
    let finish;
    const delayed = new Promise((resolve) => { finish = resolve; });
    const f = fixture(delayed);
    const pending = run(f);
    await waitForDelivery(f);
    if (reason === "hidden") f.document.hidden = true;
    vm.runInContext("clearClaim()", f.context);
    finish({ status: 200, body: { config: "synthetic-secret", qr: { available: false } } });
    await pending;
    f.document.hidden = false;
    assert.equal(f.node("claimCode").value, "");
    assert.equal(vm.runInContext("claimPayload", f.context), null);
    assert.match(f.node("msgText").textContent, /已激活.*配置未显示.*撤销/);
    assert.doesNotMatch(f.node("msgText").textContent, /synthetic-secret/);
    assert.equal(f.node("msg").hidden, false);
    assert.equal(f.calls.length, 2);
  }
});

test("discarded delivery does not show a warning in a different session", async () => {
  let finish;
  const delayed = new Promise((resolve) => { finish = resolve; });
  const f = fixture(delayed);
  const pending = run(f);
  await waitForDelivery(f);
  vm.runInContext("sessionEpoch++; clearClaim()", f.context);
  finish({ status: 200, body: { config: "synthetic-secret", qr: { available: false } } });
  await pending;
  assert.equal(f.node("msgText").textContent, "");
  assert.equal(f.node("claimCode").value, "");
  assert.equal(vm.runInContext("claimPayload", f.context), null);
});

test("session expiry during delivery returns to login without a cross-session notice", async () => {
  const f = fixture({ status: 401, body: { error: "unauthenticated" } });
  await run(f);
  assert.equal(vm.runInContext("authenticated", f.context), false);
  assert.equal(f.node("msgText").textContent, "");
  assert.match(f.node("loginError").textContent, /登录已过期/);
  assert.equal(f.node("claimCode").value, "");
});

test("claim creation failure does not pretend that QR delivery was attempted", async () => {
  const f = fixture(null, new Error("network failure"));
  await run(f);
  assert.equal(f.calls.length, 1);
  assert.match(f.node("claimError").textContent, /提交结果未确认/);
  assert.doesNotMatch(f.node("claimError").textContent, /可能已激活/);
});

test("valid QR delivery shows the returned configuration once", async () => {
  const f = fixture({ status: 200, body: { config: "synthetic-config", qr: { available: false } } });
  await run(f);
  assert.equal(f.calls.length, 2);
  assert.equal(f.node("claimCode").value, "synthetic-config");
  assert.equal(f.node("claimContent").hidden, false);
  assert.equal(f.node("claimError").hidden, true);
});

test("connection instructions match scan-or-paste and browser-link choices", () => {
  const f = fixture(null);
  vm.runInContext(`claimMode = "link"; claimPayload = { choices: [
    { uri: "lazywolf://synthetic", loopback: false },
    { url: "https://example.invalid/claim", loopback: false }
  ] };`, f.context);
  f.node("claimHost").value = "0";
  vm.runInContext("claimHostChanged()", f.context);
  assert.equal(f.node("claimInstruction").textContent, "把邀请私发到另一台电脑，在那边复制，再点懒狼的「粘贴邀请」。手机直接扫码。");
  assert.equal(f.node("claimCode").value, "lazywolf://synthetic");
  f.node("claimHost").value = "1";
  vm.runInContext("claimHostChanged()", f.context);
  assert.equal(f.node("claimInstruction").textContent, "复制领取链接，在浏览器中打开并领取配置。");
  assert.equal(f.node("claimCode").value, "https://example.invalid/claim");
});
