const guide = document.getElementById("guide");
// Fade only the thumb. Native scrolling, keyboard navigation and dragging stay intact.
let idleTimer;
function revealScrollbars() {
  clearTimeout(idleTimer);
  document.documentElement.classList.remove("scroll-idle");
  idleTimer = setTimeout(() => document.documentElement.classList.add("scroll-idle"), 1300);
}
for (const event of ["pointermove", "pointerdown", "keydown", "scroll", "wheel", "focus", "pageshow"]) {
  window.addEventListener(event, revealScrollbars, { capture: true, passive: true });
}
revealScrollbars();
const back = guide.querySelector("[data-back]");
const userAgent = navigator.userAgent;
const onAndroid = /Android/i.test(userAgent);
const onWindows = /Windows NT/i.test(userAgent);
const onLinux = !onAndroid && /Linux (x86_64|amd64)/i.test(userAgent);
const defaultDevice = onAndroid ? "android" : "windows";
const titles = {
  setup: "Windows 安装时怎么选",
  host: "家庭主机指南",
  guest: "连接指南",
  relay: "中继指南",
};

function show(dialog) {
  dialog.showModal();
  dialog.scrollTop = 0;
  revealScrollbars();
}

function bindChoices(option, panel, onSelect, inactive = "hidden") {
  const buttons = document.querySelectorAll("[" + option + "]");
  const sections = document.querySelectorAll("[" + panel + "]");
  function select(value) {
    for (const button of buttons) {
      button.setAttribute("aria-pressed", String(button.getAttribute(option) === value));
    }
    for (const section of sections) section.toggleAttribute(inactive, section.getAttribute(panel) !== value);
    onSelect?.(value);
  }
  for (const button of buttons) button.addEventListener("click", () => select(button.getAttribute(option)));
  return select;
}
const selectDevice = bindChoices("data-device", "data-instructions", () => zoomPreview(false));
const selectRelay = bindChoices("data-relay-os", "data-relay-guide");
const selectProtection = bindChoices("data-protect", "data-protection");
// Effects never gate navigation or the live region. Replaying replaces a previous run.
const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");
function playOnce(element) {
  if (reducedMotion.matches) return;
  if (element.classList.contains("playing")) {
    element.classList.remove("playing");
    void element.offsetWidth; // Restart even if the same example was selected again.
  }
  element.classList.add("playing");
}

const hill = document.querySelector(".landscape");
const heroImage = hill.querySelector("img");
const replay = hill.querySelector("[data-replay]");
replay.hidden = false;
replay.addEventListener("click", () => playOnce(hill));
if (heroImage.complete) playOnce(hill);
else heroImage.addEventListener("load", () => playOnce(hill), { once: true });
for (const link of document.querySelectorAll(".start a")) {
  link.addEventListener("click", event => {
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    playOnce(document.getElementById(link.hash.slice(1)));
  });
}

const muse = document.getElementById("muse");
const selectExample = bindChoices("data-example", "data-answer", topic => {
  for (const panel of document.querySelectorAll("#agent [data-setup-for]")) {
    panel.hidden = panel.dataset.setupFor !== topic;
  }
  const prompt = muse.querySelector("[data-answer]:not([inert]) .question").textContent;
  document.getElementById("agent-sample").textContent = "「" + prompt + "」";
}, "inert");
selectExample("file");

// Wait until the example is in view when arriving from the banner.
const demo = muse.querySelector(".conversation");
const onArrival = "IntersectionObserver" in window ? new IntersectionObserver(entries => {
  if (entries.some(entry => entry.intersectionRatio >= .35)) {
    onArrival.disconnect();
    playOnce(muse);
  }
}, { threshold: .35 }) : null;
onArrival?.observe(demo);
muse.querySelector(".examples").addEventListener("click", event => {
  if (!event.target.closest("[data-example]")) return;
  onArrival?.disconnect();
  playOnce(muse);
});
document.querySelector('.copy a[href="#muse"]').addEventListener("click", () => {
  selectExample("file");
  onArrival?.observe(demo);
});

const historyStack = [];
function showGuide(mode, device = defaultDevice, trigger) {
  const title = guide.querySelector("h2");
  if (!guide.open) {
    historyStack.length = 0;
    for (const item of guide.querySelectorAll("details")) item.open = false;
  } else if (trigger) {
    historyStack.push({ mode: trigger.closest("[data-guide]").dataset.guide, trigger, top: guide.scrollTop });
  }
  back.hidden = historyStack.length === 0;
  title.textContent = titles[mode];
  for (const page of guide.querySelectorAll("[data-guide]")) page.hidden = page.dataset.guide !== mode;
  if (mode === "guest") selectDevice(device);
  if (mode === "relay") selectRelay(device === "linux" ? "linux" : "windows");
  if (!guide.open) show(guide);
  else {
    title.focus({ preventScroll: true });
    guide.scrollTop = 0;
  }
}

function goBack() {
  const { mode, trigger, top } = historyStack.pop();
  showGuide(mode);
  trigger.focus({ preventScroll: true });
  guide.scrollTop = top;
}
back.addEventListener("click", goBack);
guide.addEventListener("cancel", event => {
  if (!historyStack.length) return;
  event.preventDefault();
  goBack();
});
const zoom = document.getElementById("zoom");
const frame = zoom.parentElement;
let drag;
let moved = false;
function zoomPreview(enlarge) {
  zoom.setAttribute("aria-pressed", String(enlarge));
  document.getElementById("zoom-hint").textContent = enlarge ? "可拖动查看，点图缩小" : "点图放大";
  if (!enlarge) frame.scrollTo(0, 0);
}
// Touch screens scroll this region natively. Mouse dragging needs to pan the image too.
zoom.addEventListener("pointerdown", event => {
  moved = false;
  if (event.pointerType !== "mouse" || event.button !== 0 || zoom.getAttribute("aria-pressed") !== "true") return;
  zoom.setPointerCapture(event.pointerId);
  drag = { x: event.clientX, y: event.clientY, left: frame.scrollLeft, top: frame.scrollTop };
});
zoom.addEventListener("pointermove", event => {
  if (!drag || !zoom.hasPointerCapture(event.pointerId)) return;
  const dx = event.clientX - drag.x, dy = event.clientY - drag.y;
  if (!moved && Math.hypot(dx, dy) < 5) return;
  moved = true;
  frame.scrollTo(drag.left - dx, drag.top - dy);
});
zoom.addEventListener("lostpointercapture", () => { drag = null; });
zoom.addEventListener("click", event => {
  if (moved && event.detail) return;
  const rect = zoom.getBoundingClientRect();
  const enlarge = zoom.getAttribute("aria-pressed") === "false";
  zoomPreview(enlarge);
  if (enlarge) {
    const x = event.detail ? (event.clientX - rect.left) / rect.width : 0.5;
    const y = event.detail ? (event.clientY - rect.top) / rect.height : 0.5;
    frame.scrollLeft = x * zoom.offsetWidth - frame.clientWidth / 2;
    frame.scrollTop = y * zoom.offsetHeight - frame.clientHeight / 2;
  }
});
guide.addEventListener("close", () => zoomPreview(false));
for (const link of document.querySelectorAll("[data-role]")) {
  link.addEventListener("click", () => {
    const fromInstaller = link.closest('[data-guide="setup"]');
    showGuide(link.dataset.role, onLinux && !fromInstaller ? "linux" : "windows", link);
  });
}
for (const link of document.querySelectorAll("[data-show]")) {
  link.addEventListener("click", () => {
    const dialog = document.getElementById(link.dataset.show);
    if (dialog.id === "privacy") selectProtection(link.dataset.start ?? "phone");
    for (const details of dialog.querySelectorAll("details")) details.open = false;
    show(dialog);
  });
}
for (const dialog of document.querySelectorAll("dialog")) {
  dialog.querySelector("[data-close]").addEventListener("click", () => dialog.close());
  dialog.addEventListener("click", event => {
    if (event.target !== dialog) return;
    const r = dialog.getBoundingClientRect();
    if (event.clientX < r.left || event.clientX > r.right || event.clientY < r.top || event.clientY > r.bottom) dialog.close();
  });
}

// Load the same plain text as the download, and only when readers ask for it.
document.querySelector('[data-show="license"]').hidden = false;
const notices = document.getElementById("notices");
notices.addEventListener("toggle", async () => {
  const body = notices.querySelector("pre");
  if (!notices.open || !body.hidden || notices.hasAttribute("aria-busy")) return;
  const status = notices.querySelector('[role="status"]');
  const fallback = notices.querySelector("a");
  notices.setAttribute("aria-busy", "true");
  status.textContent = "正在读取声明…";
  fallback.hidden = true;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);
  try {
    const response = await fetch(document.querySelector("#license a[download]").href, {
      credentials: "omit", redirect: "error", cache: "no-cache", signal: controller.signal,
    });
    if (!response.ok || response.headers.get("content-type")?.includes("text/html")) throw new Error();
    const text = await response.text();
    if (!text.trim()) throw new Error();
    body.textContent = text;
    body.hidden = false;
    status.textContent = "";
  } catch {
    status.textContent = "暂时无法读取，重新展开可重试。";
    fallback.hidden = false;
  } finally {
    clearTimeout(timeout);
    notices.removeAttribute("aria-busy");
  }
});

// Keep the native disclosures on small screens and when JavaScript is off.
// Move the answers, including their guide buttons, so both layouts share one source.
function setupFAQ() {
  const faq = document.getElementById("faq");
  const list = faq.querySelector(".faq-list");
  const topics = faq.querySelector(".faq-topics");
  const reader = faq.querySelector(".faq-reader");
  const pages = reader.querySelector(".faq-pages");
  const scene = reader.querySelector(".faq-scene");
  const wide = matchMedia("(min-width: 960px)");
  let selected = 0;
  const entries = Array.from(list.querySelectorAll("details"), (item, i) => {
    const summary = item.querySelector("summary");
    const answer = item.querySelector(".faq-answer");
    const title = document.createElement("h3");
    title.textContent = summary.querySelector("span").textContent;
    const tab = document.createElement("button");
    tab.type = "button";
    tab.id = "faq-tab-" + i;
    tab.setAttribute("role", "tab");
    answer.id = "faq-page-" + i;
    tab.setAttribute("aria-controls", answer.id);
    tab.append(summary.querySelector("svg").cloneNode(true), summary.dataset.topic);
    tab.addEventListener("click", () => select(i));
    topics.append(tab);
    item.addEventListener("toggle", () => {
      if (!wide.matches && item.open) selected = i;
    });
    return { item, summary, answer, title, tab };
  });

  function select(index) {
    const changed = index !== selected;
    selected = index;
    entries.forEach(({ tab, answer }, i) => {
      const active = i === selected;
      tab.setAttribute("aria-selected", String(active));
      tab.tabIndex = active ? 0 : -1;
      answer.toggleAttribute("inert", !active);
    });
    if (changed) playOnce(scene);
  }
  topics.addEventListener("keydown", event => {
    const n = entries.length;
    const next = {
      ArrowRight: selected + 1, ArrowLeft: selected - 1,
      ArrowDown: selected + 3, ArrowUp: selected - 3, Home: 0, End: n - 1,
    }[event.key];
    if (next === undefined || event.altKey || event.ctrlKey || event.metaKey) return;
    event.preventDefault();
    select((next + n) % n);
    entries[selected].tab.focus();
  });

  function layout() {
    const focused = document.activeElement;
    const current = entries.findIndex(({ item, tab, answer }) =>
      item.contains(focused) || tab === focused || answer.contains(focused));
    if (current >= 0) selected = current;
    list.hidden = wide.matches;
    topics.hidden = reader.hidden = !wide.matches;
    entries.forEach(({ item, answer, title, tab }, i) => {
      if (wide.matches) {
        pages.append(answer);
        answer.prepend(title);
        answer.setAttribute("role", "tabpanel");
        answer.setAttribute("aria-labelledby", tab.id);
        answer.tabIndex = 0;
      } else {
        title.remove();
        answer.removeAttribute("role");
        answer.removeAttribute("aria-labelledby");
        answer.removeAttribute("tabindex");
        answer.removeAttribute("inert");
        item.append(answer);
        item.open = i === selected;
      }
    });
    if (wide.matches) select(selected);
    if (current >= 0) {
      const { tab, summary, answer } = entries[current];
      const target = focused !== answer && answer.contains(focused) ? focused : wide.matches ? tab : summary;
      target.focus({ preventScroll: true });
    }
  }
  if (wide.matches) layout();
  wide.addEventListener("change", layout);
}
setupFAQ();

const platform = onAndroid ? "android" : onWindows ? "windows" : onLinux ? "linux" : "";
if (onAndroid) {
  const guest = document.querySelector('[data-role-card="guest"]');
  guest.parentElement.prepend(guest);
  document.querySelector("#steps p").textContent = "安卓版用来连接；搭建家庭主机需要 Windows 电脑。";
}
const note = document.querySelector(".platform-note");
if (!platform || onLinux) {
  note.textContent = onLinux ? "Linux x64 版仅用于中继。"
    : /iPhone|iPad|Macintosh/i.test(userAgent) ? "暂时没有 iPhone、iPad 和 Mac 版；可以用 Windows 电脑或安卓手机。"
    : "家庭主机需要 Windows。手机端支持安卓，中继支持 Windows 和 Linux x64。";
  note.hidden = false;
}

const instructions = {
  host: { windows: "下一步：打开安装包，选「提供家里的应用」" },
  guest: {
    windows: "下一步：打开懒狼，点「粘贴邀请」",
    android: "下一步：安装后打开懒狼，扫码或粘贴邀请",
  },
  relay: {
    windows: "下一步：打开安装包，选「搭建中继服务器」",
    linux: "下一步：请在 Linux x64 服务器上按指南启动中继",
  },
};
for (const card of document.querySelectorAll("[data-role-card]")) {
  const role = card.dataset.roleCard;
  const receipt = card.querySelector(".receipt");
  const links = card.querySelectorAll("a[data-package]");
  let selected = Object.hasOwn(instructions[role], platform) ? platform : "windows";
  if (selected === "android") receipt.textContent = "下一步：手机用懒狼扫码或粘贴邀请";
  if (selected === "linux") receipt.textContent = "下一步：Linux x64 版只需按指南启动";
  for (const link of links) {
    const system = link.dataset.package;
    const name = card.querySelector("h3").textContent;
    const systemName = link.querySelector("span").textContent.trim().replace(/^下载 /, "");
    link.setAttribute("aria-label", name + "，下载 " + systemName + "，" + link.querySelector("small").textContent);
    if (system === platform) {
      link.classList.add("recommended");
      link.parentElement.prepend(link);
    }
    link.addEventListener("click", event => {
      if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || event.defaultPrevented) return;
      selected = system;
      // Highlight the user's choice rather than the initial OS suggestion.
      // The site knows which guide to show, but cannot confirm a saved file.
      for (const option of links) option.setAttribute("aria-current", String(option === link));
      receipt.textContent = instructions[role][system];
      card.classList.add("picked");
      playOnce(link.parentElement);
    });
  }
  card.querySelector(".guide-link").addEventListener("click", () => showGuide(role, selected));
}
