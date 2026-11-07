// Same-origin API only. Public data is always inserted as text.
"use strict";
const $ = (id) => document.getElementById(id);
let data = null;
let authenticated = false;
let sessionEpoch = 0;
let loadSequence = 0;
let loading = false;
let busy = false;
let page = "devices";
let selectedDevice = null;
let nameTarget = null;
let serviceTarget = null;
let serviceConnectTarget = null;
let serviceConnectEpoch = 0;
let confirmAction = null;
let settingsDirty = false;
let settingsRevision = 0;
let settingsSaving = false;
let claimEpoch = 0;
let claimPayload = null;
let claimMode = "link";
let noticeTimer = null;
let warningStream = null;
let warningRevision = 0;
let latestWarnings = null;

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}
function button(text, className, action, mutation = false) {
  const node = el("button", className, text);
  node.type = "button";
  if (mutation) { node.dataset.mutation = ""; node.disabled = busy || !!data?.status.storage_uncertain; }
  node.addEventListener("click", action);
  return node;
}
function message(text = "", error = false) {
  clearTimeout(noticeTimer);
  placeNotice();
  $("msg").textContent = text;
  $("msg").hidden = !text;
  $("msg").classList.toggle("error", error);
  if (text && !error) noticeTimer = setTimeout(() => { $("msg").hidden = true; $("msg").textContent = ""; }, 4200);
}
function placeNotice() {
  const dialog = document.querySelector("dialog[open]");
  if (dialog) dialog.querySelector(".dialog-heading").insertAdjacentElement("afterend", $("msg"));
  else document.body.append($("msg"));
}
function showDialog(id) { $(id).showModal(); placeNotice(); }
function formError(id, text = "") { $(id).textContent = text; $(id).hidden = !text; }
function failureText(error, mutation = false) {
  const messages = {
    bad_password: "密码不正确，请重新输入。", unauthenticated: "登录已过期，请重新登录。",
    setup_required: "请先在服务器设置管理员密码。", locked: "尝试次数过多，请稍后再试。",
    busy: "服务正在处理其他请求，请稍后再试。", restart_pending: "服务器有待生效的设置，请先完成重启。",
    insecure_transport: "请通过安全连接打开控制台。", claim_closed: "这条连接码已失效，请检查设备状态。",
    invalid: "填写内容不符合要求，请检查后再提交。", bad_request: "填写内容不符合要求，请检查后再提交。",
    inconsistent: "设备密钥状态异常，请撤销此设备后重新添加。", not_found: "记录已不存在，请刷新列表。",
    not_revoked: "请先撤销此设备。", forbidden: "当前操作未被允许，请刷新页面后再试。",
    post_commit_error: "操作已生效，但后续保存失败。请检查服务状态并刷新后再操作。",
    claim_post_commit_error: "连接码已使用，但配置未交付。请先撤销该设备，再重新添加。",
    claim_delivery_uncertain: "领取结果未确认。请刷新查看设备状态；若设备已激活但没拿到配置，请撤销后重新添加。",
    claim_delivery_discarded: "设备已激活，但配置未显示。请撤销该设备后重新添加。",
    claim_creation_post_commit_error: "连接码已创建但未送达。请检查服务状态、刷新后重新生成。",
    write_uncertain: "保存结果不确定。请停止修改和重试，备份数据并停服，联系管理员核对。",
    storage_quarantined: "数据处于隔离状态。请停止修改和重试，备份数据并停服，联系管理员核对。"
  };
  return messages[error.kind] || (error.kind === "network" && mutation
    ? "提交结果未确认，请刷新列表检查，避免重复操作。"
    : "暂时无法完成操作，请稍后刷新。 ");
}
function setBusy(value) {
  busy = value;
  document.querySelectorAll("[data-mutation]").forEach((node) => { node.disabled = value || !!data?.status.storage_uncertain; });
  $("refresh").disabled = value || loading;
  updateSettingsFeedback();
}
function settingsChanged() {
  const saved = data?.settings?.saved;
  return !!saved && ($("endpoint").value.trim() !== (saved.endpoint || "") || Number($("claimTTL").value) !== saved.claim_ttl_minutes);
}
function updateSettingsFeedback() {
  const changed = settingsChanged();
  $("settingsSave").disabled = busy || loading || !authenticated || !!data?.status.storage_uncertain || !changed;
  $("settingsSave").textContent = settingsSaving ? "正在保存…" : "保存设置";
  $("settingsState").textContent = settingsSaving ? "正在保存设置…" : changed ? "尚未保存 · 保存后用于新领取的连接" : "仅用于之后新领取的连接";
}
function screen(which) {
  $("setup").hidden = which !== "setup";
  $("auth").hidden = which !== "login";
  $("app").hidden = which !== "app";
}
function closeDialog(id) { if ($(id).open) $(id).close(); }
function clearClaim() {
  claimEpoch++;
  claimPayload = null;
  $("claimCode").value = "";
  $("claimHost").replaceChildren();
  $("claimPin").replaceChildren();
  $("qrImg").removeAttribute("src");
  $("qrImg").hidden = true;
  $("claimTextDetails").open = false;
  $("claimSecurity").open = false;
  $("claimContent").hidden = true;
  $("claimLoading").hidden = true;
  for (const id of ["claimInstruction", "claimExpiry", "claimWarning", "claimError"]) $(id).textContent = "";
  closeDialog("claimDialog");
}
function invalidateSession(which = "login") {
  const wasAuthenticated = authenticated;
  sessionEpoch++;
  loadSequence++;
  loading = false;
  authenticated = false;
  stopWarningStream();
  warningRevision++;
  latestWarnings = null;
  $("warningStreamStatus").hidden = true;
  $("auditWarning").hidden = true;
  $("auditWarning").textContent = "";
  data = null;
  clearClaim();
  for (const dialog of document.querySelectorAll("dialog[open]")) dialog.close();
  $("pw").value = "";
  $("devName").value = "";
  $("deviceSearch").value = "";
  $("endpoint").value = "";
  $("claimTTL").value = "";
  settingsDirty = false;
  settingsSaving = false;
  selectedDevice = null;
  serviceTarget = null;
  clearServiceConnection();
  $("serviceName").textContent = "";
  $("serviceAddress").textContent = "";
  $("serviceHttp").checked = false;
  clearServiceCreate();
  for (const id of ["devices", "revokedDevices", "services", "claims", "grants", "deviceFacts", "runtimeDetails", "securityDetails"]) $(id).replaceChildren();
  $("rateWarningLatest").textContent = "";
  $("rateWarningList").replaceChildren();
  $("rateWarningHistory").open = false;
  $("rateWarnings").hidden = true;
  screen(which);
  if (which === "login" && wasAuthenticated) formError("loginError", "登录已过期，请重新登录。");
}
async function api(method, path, body) {
  const requestEpoch = sessionEpoch;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15000);
  const options = { method, credentials: "same-origin", cache: "no-store", redirect: "error", headers: { "X-LazyWolf": "1" }, signal: controller.signal };
  if (body !== undefined) { options.headers["Content-Type"] = "application/json"; options.body = JSON.stringify(body); }
  try {
    const response = await fetch(path, options);
    let result = null;
    if (response.status !== 204) { try { result = await response.json(); } catch (_) { /* Empty errors use a fixed message. */ } }
    if (!response.ok) {
      const error = new Error("request_failed");
      error.status = response.status;
      error.kind = result && result.error;
      if (requestEpoch === sessionEpoch && error.kind === "setup_required") invalidateSession("setup");
      else if (requestEpoch === sessionEpoch && response.status === 401 && path !== "/api/login") invalidateSession();
      throw error;
    }
    return result;
  } catch (error) {
    if (!error.kind && !error.status) error.kind = "network";
    throw error;
  } finally { clearTimeout(timeout); }
}
async function mutate(action, options = {}) {
  if (busy || data?.status.storage_uncertain) return false;
  const epoch = sessionEpoch;
  setBusy(true);
  message();
  if (options.error) formError(options.error);
  try {
    const result = await action();
    if (epoch !== sessionEpoch) return false;
    if (options.done) options.done(result);
    const refreshed = await load();
    if (authenticated) {
      if (!refreshed) message("操作已完成，列表刷新失败。请手动刷新查看。", true);
      else if (options.success) message(typeof options.success === "function" ? options.success() : options.success);
    }
    return true;
  } catch (error) {
    if (options.rollback) options.rollback();
    // The server has committed a change even though its follow-up write
    // failed. Refresh the visible state before prompting another action.
    if (epoch === sessionEpoch && (error.kind === "post_commit_error" || error.kind === "claim_post_commit_error" || error.kind === "claim_creation_post_commit_error")) await load();
    if (epoch === sessionEpoch) {
      const text = failureText(error, true);
      if (options.error && $(options.error).closest("dialog")?.open) formError(options.error, text);
      else message(text, true);
    }
    return false;
  } finally { setBusy(false); }
}
function dateText(value, short = false) {
  const date = new Date(value);
  if (!value || !Number.isFinite(date.getTime())) return "—";
  return date.toLocaleString("zh-CN", short ? { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" } : { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}
function renderRateWarnings(status) {
  const warnings = Array.isArray(status.rate_warnings) ? status.rate_warnings : [];
  const section = $("rateWarnings");
  const list = $("rateWarningList");
  section.hidden = !warnings.length;
  list.replaceChildren();
  $("rateWarningHistory").hidden = warnings.length < 2;
  if (!warnings.length) { $("rateWarningLatest").textContent = ""; return; }
  const text = (item) => {
    const seconds = Number(item.cooldown_seconds);
    const duration = Number.isFinite(seconds) && seconds > 0 ? (seconds % 60 === 0 ? seconds / 60 + " 分钟" : seconds + " 秒") : "一段时间";
    return dateText(item.at, true) + " · " + item.device_name + " · " + item.service_name + "：连接频繁，当时限制新连接 " + duration;
  };
  $("rateWarningLatest").textContent = text(warnings[0]);
  for (const item of warnings.slice(1)) list.append(el("li", "", text(item)));
}
function renderAuditHealth(status) {
  const health = status.audit;
  const warning = $("auditWarning");
  warning.hidden = !health || !health.degraded;
  if (warning.hidden) { warning.textContent = ""; return; }
  const dropped = Number(health.dropped);
  const redacted = Number(health.redacted_ids);
  const details = [];
  if (Number.isFinite(dropped) && dropped > 0) details.push("丢失 " + dropped + " 条记录");
  if (Number.isFinite(redacted) && redacted > 0) details.push(redacted + " 个旧标识未记录");
  warning.textContent = "审计记录不完整" + (details.length ? "：" + details.join("，") : "，请检查服务日志") + "。";
}
function stopWarningStream() {
  if (warningStream) warningStream.close();
  warningStream = null;
}
function startWarningStream() {
  if (!authenticated || warningStream) return;
  const epoch = sessionEpoch;
  const state = $("warningStreamStatus");
  if (!("EventSource" in window)) { state.textContent = "告警无法自动更新，请刷新查看"; state.hidden = false; return; }
  const stream = new EventSource("/api/warnings/events");
  warningStream = stream;
  let failures = 0;
  stream.onopen = () => {
    if (epoch !== sessionEpoch || stream !== warningStream) return;
    failures = 0; state.textContent = ""; state.hidden = true;
  };
  stream.addEventListener("warnings", (event) => {
    if (epoch !== sessionEpoch || stream !== warningStream || !authenticated) return;
    try {
      const warnings = JSON.parse(event.data);
      if (!Array.isArray(warnings) || warnings.length > 32) return;
      latestWarnings = warnings;
      warningRevision++;
      if (data) data.status.rate_warnings = warnings;
      renderRateWarnings({ rate_warnings: warnings });
    } catch (_) { /* Keep the last valid snapshot; manual refresh is available. */ }
  });
  stream.addEventListener("session", () => {
    if (epoch === sessionEpoch && stream === warningStream) invalidateSession();
  });
  stream.onerror = () => {
    if (epoch !== sessionEpoch || stream !== warningStream) return;
    state.textContent = "告警连接中断，请刷新查看"; state.hidden = false;
    if (stream.readyState === EventSource.CLOSED || ++failures >= 3) stopWarningStream();
  };
}
function deviceState(device) {
  if (device.status === "revoked") return ["已撤销", ""];
  if (device.inconsistent) return ["需要处理", "error"];
  if (device.status === "pending") return ["待领取", "pending"];
  const handshake = new Date(device.last_handshake).getTime();
  if (data?.status.engine && Number.isFinite(handshake) && Date.now() - handshake < 180000) return ["在线", "online"];
  return [device.never_handshaked ? "尚未连接" : "离线", ""];
}
function badge(text, kind = "") { return el("span", "badge " + kind, text); }
function facts(container, entries) {
  container.replaceChildren();
  for (const [label, value] of entries) { container.append(el("dt", "", label), el("dd", "", value ?? "—")); }
}
function empty(container, title, detail, action) {
  const block = el("div", "empty-state");
  block.append(el("strong", "", title));
  if (detail) block.append(el("p", "", detail));
  if (action) block.append(button("添加设备", "button secondary small", () => openName(), true));
  container.append(block);
}
function selectPage(next) {
  if (!["devices", "services", "settings"].includes(next)) return;
  page = next;
  clearClaim();
  document.querySelectorAll("[data-page]").forEach((node) => {
    const selected = node.dataset.page === next;
    node.classList.toggle("active", selected);
    if (selected) node.setAttribute("aria-current", "page"); else node.removeAttribute("aria-current");
  });
  for (const name of ["devices", "services", "settings"]) $("page-" + name).hidden = name !== next;
  $("pageTitle").textContent = { devices: "设备", services: "服务", settings: "设置" }[next];
  $("addDeviceOpen").hidden = next !== "devices";
  $("addServiceOpen").hidden = next !== "services";
}
function renderDevices() {
  if (!data) return;
  const search = $("deviceSearch").value.trim().toLocaleLowerCase();
  const active = data.devices.filter((device) => device.status !== "revoked");
  const revoked = data.devices.filter((device) => device.status === "revoked");
  for (const [id, devices] of [["devices", active], ["revokedDevices", revoked]]) {
    const container = $(id);
    container.replaceChildren();
    const matches = devices.filter((device) => !search || device.name.toLocaleLowerCase().includes(search) || device.tunnel_ip.includes(search));
    if (!matches.length) empty(container, search ? "没有匹配的设备" : "还没有设备", search ? "试试其他名称或地址。" : "添加设备后，分享连接码即可使用。", !search && id === "devices");
    for (const device of matches) {
      const row = el("article", "device-row" + (device.status === "revoked" ? " revoked" : ""));
      row.dataset.deviceId = device.id;
      const identity = el("div", "device-identity");
      const avatar = el("span", "device-avatar", Array.from(device.name)[0] || "设");
      avatar.setAttribute("aria-hidden", "true");
      const info = el("div");
      info.append(el("p", "device-name", device.name), el("p", "device-address", device.tunnel_ip));
      identity.append(avatar, info);
      const state = el("div", "state-cell");
      state.append(badge(...deviceState(device)));
      const count = data.grants.filter((grant) => grant.device_id === device.id && data.services.some((service) => service.id === grant.service_id)).length;
      const services = el("p", "device-services", device.status === "revoked" ? "权限已停用" : count + " 项服务");
      const actions = el("div", "row-action");
      actions.append(button(device.status === "pending" ? "设置连接" : "管理", "button secondary small", () => openDevice(device.id)));
      row.append(identity, state, services, actions);
      container.append(row);
    }
  }
  $("revokedSection").hidden = revoked.length === 0;
  $("revokedCount").textContent = revoked.length;
}
function renderServices() {
  const container = $("services");
  container.replaceChildren();
  if (!data.services.length) empty(container, "还没有发布服务", "添加服务后，可在设备详情中分配访问权限。");
  const activeIds = new Set(data.devices.filter((device) => device.status !== "revoked").map((device) => device.id));
  for (const service of data.services) {
    const row = el("article", "service-row");
    const content = el("div");
    const meta = el("div", "service-meta");
    meta.append(el("strong", "", service.virtual_ip + ":" + service.port + " / " + (service.http_compat ? "HTTP" : service.proto.toUpperCase())));
    const count = data.grants.filter((grant) => grant.service_id === service.id && activeIds.has(grant.device_id)).length;
    meta.append(el("span", "", count + " 台设备可用"), el("span", "", service.strict_rate_limit ? "严格限速" : "标准连接"));
    content.append(el("h3", "", service.name), meta, el("p", "service-target", "目标 · " + service.target_host + ":" + service.target_port + (service.strict_rate_limit_auto ? " · 自动限速策略" : "")));
    const actions = el("div", "service-actions");
    actions.append(button("连接", "button primary small", () => openServiceConnection(service.id)));
    if (service.proto === "tcp") actions.append(button("设置", "button secondary small", () => openService(service.id), true));
    actions.append(button("删除", "quiet-button danger-text", () => ask("删除服务？", "“" + service.name + "”将停止提供访问，相关授权也会移除。", "删除服务", () => mutate(() => api("DELETE", "/api/services/" + encodeURIComponent(service.id)), { done: () => closeDialog("confirmDialog"), success: "服务已删除。", error: "confirmError" })), true));
    row.append(content, actions);
    container.append(row);
  }
}
function serviceEndpoint(service) {
  const ip = service?.virtual_ip;
  const parts = typeof ip === "string" ? ip.split(".") : [];
  if (parts.length !== 4 || parts.some((part) => !/^(0|[1-9][0-9]{0,2})$/.test(part) || Number(part) > 255) ||
      !Number.isInteger(service.port) || service.port < 1 || service.port > 65535 || !["tcp", "udp"].includes(service.proto)) {
    throw new Error("服务地址无效，请刷新列表。");
  }
  return ip + ":" + service.port;
}
function serviceConnectionModes(service) {
  const modes = [["address", "连接地址"]];
  if (service.proto === "tcp") {
    if (service.http_compat === true) modes.push(["web", "网页"]);
    modes.push(["rdp", "远程桌面"], ["ssh", "SSH"]);
  }
  return modes;
}
function serviceConnectionInfo(service, mode, username = "") {
  const address = serviceEndpoint(service);
  if (!serviceConnectionModes(service).some(([value]) => value === mode)) throw new Error("请选择可用的连接方式。");
  if (mode === "web") return { text: "http://" + address + "/" };
  if (mode === "ssh") {
    // A quoted, restricted login name is safe in PowerShell, cmd and POSIX
    // shells, including a single DOMAIN\user separator. Never insert hostnames
    // or service names into commands or .rdp properties.
    if (!/^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}(?:\\[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63})?$/.test(username)) {
      throw new Error("请输入有效的 SSH 用户名（可用字母、数字、点、下划线、短横线或域名）。");
    }
    return { text: 'ssh -l "' + username + '" -p ' + service.port + " " + service.virtual_ip };
  }
  return { text: address, ...(mode === "rdp" ? { file: "full address:s:" + address + "\r\n" } : {}) };
}
function clearServiceConnection() {
  serviceConnectEpoch++;
  serviceConnectTarget = null;
  $("serviceConnectName").textContent = "";
  $("serviceConnectMethod").replaceChildren();
  $("serviceConnectUser").value = "";
  $("serviceConnectOutput").value = "";
  $("serviceOpenWeb").removeAttribute("href");
  formError("serviceConnectError");
}
function currentServiceConnection() {
  return authenticated ? data?.services.find((service) => service.id === serviceConnectTarget) : null;
}
function refreshServiceConnection() {
  const service = currentServiceConnection();
  if (!service) { closeDialog("serviceConnectDialog"); clearServiceConnection(); return; }
  $("serviceConnectName").textContent = service.name;
  const modes = serviceConnectionModes(service);
  const previous = $("serviceConnectMethod").value;
  $("serviceConnectMethod").replaceChildren(...modes.map(([value, label]) => {
    const option = el("option", "", label); option.value = value; return option;
  }));
  $("serviceConnectMethod").value = modes.some(([value]) => value === previous) ? previous :
    service.proto !== "tcp" ? "address" : service.http_compat === true ? "web" :
    service.target_port === 3389 ? "rdp" : service.target_port === 22 ? "ssh" : "address";
  $("serviceConnectMethodField").hidden = modes.length === 1;
  updateServiceConnection();
}
function openServiceConnection(id) {
  if (!authenticated || !data?.services.some((service) => service.id === id)) return;
  clearServiceConnection();
  serviceConnectTarget = id;
  refreshServiceConnection();
  showDialog("serviceConnectDialog");
  if ($("serviceConnectMethod").value === "ssh") $("serviceConnectUser").focus();
}
function updateServiceConnection() {
  serviceConnectEpoch++;
  const service = currentServiceConnection();
  const mode = $("serviceConnectMethod").value;
  const isSSH = mode === "ssh", isWeb = mode === "web";
  $("serviceConnectUserField").hidden = !isSSH;
  $("serviceConnectOutputLabel").textContent = isSSH ? "SSH 命令" : "连接地址";
  $("serviceConnectAction").textContent = mode === "rdp" ? "下载 .rdp 文件" : isSSH ? "复制 SSH 命令" : "复制地址";
  $("serviceConnectAction").hidden = isWeb;
  $("serviceConnectAction").disabled = true;
  $("serviceOpenWeb").hidden = true;
  $("serviceOpenWeb").removeAttribute("href");
  $("serviceConnectOutput").value = "";
  formError("serviceConnectError");
  if (!service) { closeDialog("serviceConnectDialog"); clearServiceConnection(); return null; }
  if (isSSH && !$("serviceConnectUser").value.trim()) return null;
  try {
    const info = serviceConnectionInfo(service, mode, $("serviceConnectUser").value.trim());
    $("serviceConnectOutput").value = info.text;
    $("serviceConnectAction").disabled = false;
    if (isWeb) { $("serviceOpenWeb").href = info.text; $("serviceOpenWeb").hidden = false; }
    return info;
  } catch (error) { formError("serviceConnectError", error.message); return null; }
}
async function useServiceConnection() {
  if (!$("serviceConnectDialog").open) return;
  const info = updateServiceConnection();
  if (!info) return;
  const ticket = serviceConnectEpoch;
  if (info.file) {
    let url;
    const link = el("a");
    try {
      url = URL.createObjectURL(new Blob([info.file], { type: "application/x-rdp" }));
      link.href = url;
      link.download = "lazywolf-" + info.text.replace(":", "-") + ".rdp";
      document.body.append(link); link.click();
      message("远程桌面文件已准备，请打开下载文件连接。");
    } catch (_) { formError("serviceConnectError", "浏览器无法下载，请在远程桌面中输入上方地址。"); }
    finally { link.remove(); if (url) setTimeout(() => URL.revokeObjectURL(url), 1000); }
    return;
  }
  try {
    await navigator.clipboard.writeText(info.text);
    if (ticket === serviceConnectEpoch) message("已复制。");
  } catch (_) {
    if (ticket === serviceConnectEpoch) {
      $("serviceConnectOutput").focus(); $("serviceConnectOutput").select();
      formError("serviceConnectError", "浏览器无法自动复制，请手动复制上方内容。");
    }
  }
}
function openService(id) {
  if (busy) return;
  const service = data?.services.find((item) => item.id === id && item.proto === "tcp");
  if (!service) return;
  serviceTarget = service;
  $("serviceName").textContent = service.name;
  $("serviceAddress").textContent = service.virtual_ip + ":" + service.port;
  $("serviceHttp").checked = !!service.http_compat;
  $("serviceProtection").value = service.login_protect === true ? "on" : service.login_protect === false ? "off" : "auto";
  $("serviceProtectionStatus").textContent = "当前：" + (service.strict_rate_limit ? "已开启" : "未开启") +
    (service.strict_rate_limit_auto ? "（自动：仅本机常见登录服务开启）" : "") +
    (!service.strict_rate_limit && [22, 3389, 5900, 5985, 5986].includes(service.target_port) ? "。登录服务建议开启。" : "");
  formError("serviceError");
  $("serviceDialog").showModal();
}
function serviceSettingsPayload(service, protection, httpCompat) {
  if (!["auto", "on", "off"].includes(protection)) throw new Error("invalid protection mode");
  return { name: service.name, virtual_ip: service.virtual_ip, port: service.port, proto: service.proto,
    target_host: service.target_host, target_port: service.target_port,
    login_protect: protection === "auto" ? null : protection === "on", http_compat: httpCompat };
}
function clearServiceCreate() {
  $("addServiceForm").reset();
  formError("addServiceError");
}
function openServiceCreate() {
  if (busy || !authenticated) return;
  clearServiceCreate();
  showDialog("addServiceDialog");
  $("newServiceName").focus();
}
function renderClaims() {
  const container = $("claims");
  container.replaceChildren();
  $("claimCount").textContent = data.claims.length;
  if (!data.claims.length) empty(container, "暂无领取记录", "生成的连接码会记录在这里。");
  for (const claim of data.claims) {
    const row = el("article", "history-row");
    const content = el("div");
    const meta = el("div", "history-meta");
    meta.append(el("span", "", claim.kind === "qr" ? "WireGuard 配置" : "连接码"), el("span", "", "有效至 " + dateText(claim.expires_at, true)));
    content.append(el("p", "device-name", claim.device_name), meta);
    const labels = { open: "待领取", used: "已领取", expired: "已过期", revoked: "已撤销" };
    row.append(content, badge(labels[claim.status] || "未知", claim.status === "open" ? "pending" : ""));
    const action = el("div", "row-action");
    if (claim.status === "open") action.append(button("撤销", "quiet-button danger-text", () => ask("撤销连接码？", "此连接码将立即失效。设备记录会保留。", "撤销连接码", () => mutate(() => api("DELETE", "/api/claims/" + encodeURIComponent(claim.id)), { done: () => closeDialog("confirmDialog"), success: "连接码已撤销。", error: "confirmError" })), true));
    row.append(action);
    container.append(row);
  }
}
function renderSettings() {
  const saved = data.settings.saved;
  if (!settingsDirty) { $("endpoint").value = saved.endpoint || ""; $("claimTTL").value = saved.claim_ttl_minutes; }
  const names = { listen_port: "监听端口", mtu: "MTU", device_cidr: "设备网段", service_cidr: "服务网段" };
  $("pending").hidden = !data.settings.pending_restart.length;
  $("pending").textContent = "以下设置需重启生效：" + data.settings.pending_restart.map((key) => names[key] || "网络设置").join("、");
  const running = data.settings.running || saved;
  facts($("runtimeDetails"), [["WireGuard 端口", running.listen_port], ["设备网段", running.device_cidr], ["服务网段", running.service_cidr], ["MTU", running.mtu], ["DNS 上游", data.status.dns_upstream || "未启用"], ["活动连接", data.status.flows ?? 0]]);
  const tls = data.status.tls;
  facts($("securityDetails"), tls ? [["连接加密", "TLS"], ["证书有效期", dateText(tls.not_after)], ["证书指纹", tls.cert_sha256], ["公钥指纹（SPKI）", tls.spki_sha256]] : [["控制台连接", "本机访问"]]);
  updateSettingsFeedback();
}
async function load() {
  const sequence = ++loadSequence;
  const epoch = sessionEpoch;
  const revision = warningRevision;
  loading = true;
  $("refresh").disabled = true;
  try {
    const [devices, services, grants, settings, status, claims] = await Promise.all(["devices", "services", "grants", "settings", "status", "claims"].map((name) => api("GET", "/api/" + name)));
    if (sequence !== loadSequence || epoch !== sessionEpoch) return false;
    data = { devices, services, grants, settings, status, claims };
    authenticated = true;
    screen("app");
    $("engineLabel").textContent = status.storage_uncertain ? "设备访问已受限" : (status.engine ? "服务运行中" : "隧道未启动");
    $("engineDot").className = "status-dot " + (status.engine && !status.storage_uncertain ? "running" : "stopped");
    $("onlineCount").textContent = status.peers_online ?? 0;
    $("deviceCount").textContent = devices.filter((device) => device.status !== "revoked").length;
    $("serviceCount").textContent = services.length;
    $("version").textContent = status.version || "";
    $("updatedAt").textContent = "更新于 " + new Date().toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit" });
    renderAuditHealth(status);
    $("storageWarning").hidden = !status.storage_uncertain;
    $("storageWarning").textContent = status.storage_uncertain ? "数据状态不确定，设备访问已受限。请停止修改和重试，备份数据并停服，联系管理员核对。" : "";
    if (warningRevision === revision) { latestWarnings = status.rate_warnings || []; renderRateWarnings(status); }
    else { data.status.rate_warnings = latestWarnings; renderRateWarnings(data.status); }
    startWarningStream();
    renderDevices(); renderServices(); renderClaims(); renderSettings();
    if ($("serviceConnectDialog").open) refreshServiceConnection();
    if ($("deviceDialog").open) renderDeviceDetail();
    setBusy(busy);
    return true;
  } catch (error) {
    if (epoch === sessionEpoch) message(failureText(error), true);
    return false;
  } finally { if (sequence === loadSequence) { loading = false; $("refresh").disabled = busy; updateSettingsFeedback(); } }
}
function openName(device) {
  if (busy) return;
  closeDialog("deviceDialog");
  nameTarget = device?.id || null;
  $("nameTitle").textContent = device ? "修改名称" : "添加设备";
  $("nameSubmit").textContent = device ? "保存名称" : "添加设备";
  $("devName").value = device?.name || "";
  formError("nameError");
  showDialog("nameDialog");
  $("devName").focus();
}
function openDevice(id) {
  if (!data?.devices.some((device) => device.id === id)) return;
  selectedDevice = id;
  formError("grantError");
  renderDeviceDetail();
  showDialog("deviceDialog");
}
function currentDevice() { return data?.devices.find((device) => device.id === selectedDevice); }
function renderDeviceDetail() {
  const device = currentDevice();
  if (!device) { closeDialog("deviceDialog"); return; }
  $("deviceTitle").textContent = device.name;
  $("deviceDetailStatus").replaceChildren(badge(...deviceState(device)));
  facts($("deviceFacts"), [["隧道地址", device.tunnel_ip], ["最近连接", device.last_handshake ? dateText(device.last_handshake) : "本次启动后尚未连接"], ["远端地址", device.endpoint || "—"]]);
  $("deviceClaimActions").hidden = device.status !== "pending";
  $("deviceActions").hidden = device.status === "revoked";
  $("grantSection").hidden = device.status === "revoked";
  const container = $("grants");
  container.replaceChildren();
  if (!data.services.length) container.append(el("p", "field-help", "暂无可分配的服务。"));
  for (const service of data.services) {
    const row = el("label", "grant-row");
    const name = el("span", "grant-name", service.name);
    name.append(el("small", "", service.virtual_ip + ":" + service.port + " / " + service.proto.toUpperCase()));
    const checkbox = el("input");
    checkbox.type = "checkbox";
    checkbox.setAttribute("role", "switch");
    checkbox.setAttribute("aria-label", "允许访问 " + service.name);
    checkbox.dataset.mutation = "";
    checkbox.disabled = busy || !!data?.status.storage_uncertain;
    checkbox.checked = data.grants.some((grant) => grant.device_id === device.id && grant.service_id === service.id);
    checkbox.addEventListener("change", () => {
      const desired = checkbox.checked;
      if (busy) { checkbox.checked = !desired; return; }
      mutate(() => api(desired ? "PUT" : "DELETE", "/api/grants/" + encodeURIComponent(device.id) + "/" + encodeURIComponent(service.id)), { error: "grantError", rollback: () => { checkbox.checked = !desired; }, success: desired ? "访问权限已开启。" : "访问权限已关闭。" });
    });
    row.append(name, checkbox);
    container.append(row);
  }
}
function ask(title, description, label, action, destructive = true) {
  if (busy) return;
  closeDialog("deviceDialog");
  confirmAction = action;
  $("confirmTitle").textContent = title;
  $("confirmDescription").textContent = description;
  $("confirmSubmit").textContent = label;
  $("confirmSubmit").className = "button " + (destructive ? "danger" : "primary");
  formError("confirmError");
  showDialog("confirmDialog");
}
function prepareClaim(device, mode) {
  clearClaim();
  closeDialog("deviceDialog");
  closeDialog("confirmDialog");
  claimMode = mode;
  $("claimTitle").textContent = device.name;
  $("claimEyebrow").textContent = mode === "link" ? "添加连接" : "WireGuard 配置";
  $("claimLoading").hidden = false;
  $("claimLoading").textContent = mode === "link" ? "正在生成连接码…" : "正在生成配置…";
  $("claimError").hidden = true;
  showDialog("claimDialog");
  return claimEpoch;
}
function setQR(png) {
  const valid = typeof png === "string" && png.length > 0 && /^[A-Za-z0-9+/=\r\n]+$/.test(png);
  if (valid) $("qrImg").src = "data:image/png;base64," + png;
  else $("qrImg").removeAttribute("src");
  $("qrImg").hidden = !valid;
  $("qrFallback").hidden = valid;
}
function claimHostChanged() {
  if (!claimPayload || claimMode !== "link") return;
  const choice = claimPayload.choices[Number($("claimHost").value)];
  if (!choice) return;
  $("claimCode").value = choice.uri || choice.url;
  $("copyClaim").textContent = choice.uri ? "复制连接码" : "复制领取链接";
  $("claimTextLabel").textContent = choice.uri ? "查看连接码" : "查看领取链接";
  $("copyBrowserLink").hidden = !choice.uri;
  $("claimInstruction").textContent = choice.uri ? "打开懒狼扫码，或粘贴连接码完成添加。" : "复制领取链接，在浏览器中打开并领取配置。";
  $("claimWarning").hidden = !choice.loopback;
  $("claimWarning").textContent = choice.loopback ? "此地址只能在服务器本机访问，请选择手机可访问的地址。" : "";
  setQR(choice.png);
}
function showLink(payload, ticket) {
  if (ticket !== claimEpoch || !$('claimDialog').open || document.hidden) return;
  const choices = [];
  const known = new Set();
  for (const candidate of payload.qrs || []) {
    try { const host = new URL(candidate.url).host; choices.push({ ...candidate, host }); known.add(candidate.url); } catch (_) { /* Ignore unusable choices. */ }
  }
  for (const url of payload.urls || []) {
    if (known.has(url)) continue;
    try { const parsed = new URL(url); choices.push({ url, host: parsed.host, loopback: ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname) }); } catch (_) { /* Ignore unusable choices. */ }
  }
  claimPayload = { choices };
  $("claimHost").replaceChildren();
  choices.forEach((choice, index) => { const option = el("option", "", choice.host + (choice.loopback ? " · 仅本机" : "")); option.value = index; $("claimHost").append(option); });
  let preferred = choices.findIndex((choice) => choice.uri && choice.host === location.host && !choice.loopback);
  if (preferred < 0) preferred = choices.findIndex((choice) => choice.uri && !choice.loopback);
  if (preferred < 0) preferred = choices.findIndex((choice) => choice.host === location.host && !choice.loopback);
  if (preferred < 0) preferred = choices.findIndex((choice) => !choice.loopback);
  $("claimHost").value = Math.max(0, preferred);
  $("claimHostField").hidden = false;
  $("claimExpiry").textContent = "有效至 " + dateText(payload.expires_at, true);
  $("claimSecurity").hidden = !payload.tls;
  if (payload.tls) facts($("claimPin"), [["证书指纹", payload.tls.cert_sha256], ["公钥指纹（SPKI）", payload.tls.spki_sha256]]);
  $("claimLoading").hidden = true;
  $("claimContent").hidden = !choices.length;
  if (choices.length) claimHostChanged(); else formError("claimError", "未获得可用的领取地址，请检查服务器连接设置。");
}
function generateLink(device) {
  if (busy || !device) return;
  const ticket = prepareClaim(device, "link");
  mutate(async () => { const payload = await api("POST", "/api/devices/" + encodeURIComponent(device.id) + "/claims", { kind: "link" }); showLink(payload, ticket); }, { error: "claimError", rollback: () => { $("claimLoading").hidden = true; } });
}
function generateWireGuard(device) {
  if (busy || !device) return;
  const ticket = prepareClaim(device, "qr");
  return mutate(async () => {
    const claim = await api("POST", "/api/devices/" + encodeURIComponent(device.id) + "/claims", { kind: "qr" });
    if (ticket !== claimEpoch || document.hidden) return;
    let delivered;
    try {
      delivered = await api("POST", "/api/claims/" + encodeURIComponent(claim.id) + "/deliver");
      if (!delivered || typeof delivered.config !== "string" || !delivered.config.trim()) {
        const error = new Error("invalid_claim_delivery_response");
        error.kind = "claim_delivery_uncertain";
        throw error;
      }
    } catch (error) {
      // A lost response can follow a committed one-time activation. Do not
      // retry or revoke automatically, and keep explicit server errors intact.
      const knownServerFailure = ["write_uncertain", "storage_quarantined", "claim_post_commit_error", "restart_pending", "setup_required"];
      if (error.kind === "network" || (error.status >= 500 && !knownServerFailure.includes(error.kind))) {
        error.kind = "claim_delivery_uncertain";
      }
      throw error;
    }
    if (ticket !== claimEpoch || !$('claimDialog').open || document.hidden) {
      // The one-time secret is deliberately discarded when the page loses
      // focus or the dialog closes. Tell the same session how to recover;
      // mutate suppresses the notice if the login session has changed.
      const error = new Error("claim_delivery_discarded");
      error.kind = "claim_delivery_discarded";
      throw error;
    }
    claimPayload = { config: delivered.config };
    $("claimHostField").hidden = true;
    $("claimSecurity").hidden = true;
    $("copyBrowserLink").hidden = true;
    $("claimWarning").hidden = true;
    $("claimInstruction").textContent = delivered.qr?.available ? "使用 WireGuard 扫码，或复制完整配置。" : "复制完整配置后导入 WireGuard。";
    $("claimExpiry").textContent = "设备已激活，请保存好这份配置。";
    $("claimCode").value = delivered.config;
    $("copyClaim").textContent = "复制配置";
    $("claimTextLabel").textContent = "查看完整配置";
    setQR(delivered.qr?.available ? delivered.qr_png_base64 : null);
    $("claimLoading").hidden = true;
    $("claimContent").hidden = false;
  }, { error: "claimError", rollback: () => { $("claimLoading").hidden = true; } });
}
async function copyClaim(browserLink = false) {
  if (!claimPayload) return;
  const choice = claimPayload.choices?.[Number($("claimHost").value)];
  const text = claimMode === "qr" ? claimPayload.config : (browserLink ? choice?.url : choice?.uri || choice?.url);
  if (!text) return;
  const ticket = claimEpoch;
  try {
    await navigator.clipboard.writeText(text);
    if (ticket === claimEpoch) message(browserLink ? "领取链接已复制。" : "连接信息已复制。");
  } catch (_) {
    if (ticket === claimEpoch) {
      $("claimCode").value = text;
      $("claimTextLabel").textContent = claimMode === "qr" ? "查看完整配置" : (browserLink || !choice?.uri ? "查看领取链接" : "查看连接码");
      $("claimTextDetails").open = true;
      $("claimCode").focus();
      $("claimCode").select();
      formError("claimError", "浏览器无法自动复制，请手动复制下方连接信息。");
    }
  }
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[data-page]").forEach((node) => node.addEventListener("click", () => selectPage(node.dataset.page)));
  document.querySelector(".brand").addEventListener("click", (event) => { event.preventDefault(); selectPage("devices"); });
  document.querySelectorAll("[data-close]").forEach((node) => node.addEventListener("click", () => closeDialog(node.dataset.close)));
  document.querySelectorAll("dialog").forEach((dialog) => dialog.addEventListener("close", placeNotice));
  $("claimDialog").addEventListener("close", () => { if (!$("claimDialog").open) clearClaim(); });
  $("claimDialog").addEventListener("cancel", () => clearClaim());
  $("nameDialog").addEventListener("close", () => { $("devName").value = ""; nameTarget = null; formError("nameError"); });
  $("confirmDialog").addEventListener("close", () => { confirmAction = null; formError("confirmError"); });
  $("deviceDialog").addEventListener("close", () => { selectedDevice = null; });
  $("serviceDialog").addEventListener("close", () => { serviceTarget = null; formError("serviceError"); });
  $("serviceConnectDialog").addEventListener("close", clearServiceConnection);
  $("serviceConnectMethod").addEventListener("change", updateServiceConnection);
  $("serviceConnectUser").addEventListener("input", updateServiceConnection);
  $("serviceConnectAction").addEventListener("click", useServiceConnection);
  $("serviceOpenWeb").addEventListener("click", (event) => {
    if (!$("serviceConnectDialog").open || $("serviceConnectMethod").value !== "web" || !updateServiceConnection()) event.preventDefault();
  });
  $("addServiceDialog").addEventListener("close", clearServiceCreate);
  $("addServiceOpen").addEventListener("click", openServiceCreate);
  $("addServiceForm").addEventListener("submit", (event) => {
    event.preventDefault();
    if (busy || !authenticated) return;
    const name = $("newServiceName").value.trim();
    const targetHost = $("newServiceHost").value.trim();
    const port = Number($("newServicePort").value);
    const proto = $("newServiceProto").value;
    if (!name || !targetHost || /[\s/]/.test(targetHost) || !Number.isInteger(port) || port < 1 || port > 65535 || !["tcp", "udp"].includes(proto)) {
      formError("addServiceError", "请填写名称、目标主机地址和有效端口。");
      return;
    }
    // The server allocates the VIP. Publication never grants device access.
    const next = { name, target_host: targetHost, target_port: port, port, proto };
    mutate(() => api("POST", "/api/services", next), {
      error: "addServiceError", done: () => closeDialog("addServiceDialog"), success: "服务已添加，可在设备详情中分配访问权限。"
    });
  });
  $("serviceForm").addEventListener("submit", (event) => {
    event.preventDefault();
    if (busy || !serviceTarget) return;
    const service = serviceTarget;
    const next = serviceSettingsPayload(service, $("serviceProtection").value, $("serviceHttp").checked);
    mutate(() => api("PUT", "/api/services/" + encodeURIComponent(service.id), next), {
      error: "serviceError", done: () => closeDialog("serviceDialog"), success: "服务设置已保存。"
    });
  });
  $("login").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    formError("loginError");
    const password = $("pw").value;
    $("pw").value = "";
    try { await api("POST", "/api/login", { password }); sessionEpoch++; loadSequence++; message(); await load(); }
    catch (error) { formError("loginError", failureText(error)); }
    finally { $("pw").value = ""; setBusy(false); }
  });
  $("logout").addEventListener("click", async () => {
    if (busy) return;
    clearClaim();
    setBusy(true);
    try { await api("POST", "/api/logout"); invalidateSession(); formError("loginError"); message(); }
    catch (error) { message(failureText(error), true); }
    finally { setBusy(false); }
  });
  $("refresh").addEventListener("click", () => { if (!busy && !loading) { message(); load(); } });
  $("setupRefresh").addEventListener("click", () => load());
  $("deviceSearch").addEventListener("input", renderDevices);
  $("addDeviceOpen").addEventListener("click", () => openName());
  $("nameForm").addEventListener("submit", (event) => {
    event.preventDefault();
    const id = nameTarget;
    const name = $("devName").value.trim();
    if (!name) return;
    mutate(() => api(id ? "PATCH" : "POST", id ? "/api/devices/" + encodeURIComponent(id) : "/api/devices", { name }), {
      error: "nameError", done: (result) => { closeDialog("nameDialog"); selectedDevice = result.id; },
      success: id ? "设备名称已更新。" : "设备已添加，打开管理即可分配服务并生成连接码。"
    }).then((ok) => { if (ok && authenticated && selectedDevice) openDevice(selectedDevice); });
  });
  $("confirmForm").addEventListener("submit", (event) => { event.preventDefault(); if (!busy && confirmAction) confirmAction(); });
  $("deviceRename").addEventListener("click", () => { const device = currentDevice(); if (device) openName(device); });
  $("deviceRevoke").addEventListener("click", () => {
    const device = currentDevice();
    if (device) ask("撤销设备？", "“" + device.name + "”的连接会立即断开，之后无法继续访问服务。", "撤销设备", () => mutate(() => api("POST", "/api/devices/" + encodeURIComponent(device.id) + "/revoke"), { done: () => closeDialog("confirmDialog"), error: "confirmError", success: "设备已撤销。" }));
  });
  $("deviceClaim").addEventListener("click", () => generateLink(currentDevice()));
  $("deviceWireGuard").addEventListener("click", () => {
    const device = currentDevice();
    if (device) ask("使用 WireGuard 连接", "生成后设备会立即激活，完整配置只显示一次。请在关闭前完成导入。", "生成配置", () => generateWireGuard(device), false);
  });
  $("claimHide").addEventListener("click", clearClaim);
  $("claimHost").addEventListener("change", claimHostChanged);
  $("copyClaim").addEventListener("click", () => copyClaim());
  $("copyBrowserLink").addEventListener("click", () => copyClaim(true));
  for (const id of ["endpoint", "claimTTL"]) $(id).addEventListener("input", () => { settingsDirty = true; settingsRevision++; updateSettingsFeedback(); });
  $("claimSettings").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy || loading || !authenticated || !data || !settingsChanged()) return;
    const revision = settingsRevision;
    const next = { ...data.settings.saved, endpoint: $("endpoint").value.trim(), claim_ttl_minutes: Number($("claimTTL").value) };
    settingsSaving = true;
    try {
      await mutate(() => api("PUT", "/api/settings", next), {
        done: (result) => {
          // Keep the acknowledged settings even if the following list refresh fails.
          if (result?.saved && Array.isArray(result.pending_restart)) data.settings = result;
          if (revision === settingsRevision) settingsDirty = false;
          renderSettings();
        },
        success: () => settingsChanged() ? "本次设置已保存，仍有修改尚未保存。" : "连接设置已保存。"
      });
    } finally { settingsSaving = false; updateSettingsFeedback(); }
  });
  document.addEventListener("visibilitychange", () => { if (document.hidden) { clearClaim(); $("pw").value = ""; } });
  window.addEventListener("pagehide", () => { stopWarningStream(); clearClaim(); closeDialog("serviceConnectDialog"); clearServiceConnection(); $("pw").value = ""; });
  window.addEventListener("pageshow", () => { if (authenticated) startWarningStream(); });
  load();
});
