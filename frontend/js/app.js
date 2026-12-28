// Main application router, sidebar builder, API health check, and keyboard controls.
import { apiGet, clear, el, makeCopyButton, showError, svgIcon } from "./api.js";
import { ALL_TOOLS, NAV_GROUPS, currentToolId, takeHandoff } from "./state.js";
import { renderCipherTool } from "./ciphers.js";
import { renderBreakCaesar, renderBreakRsa } from "./attacks.js";
import { renderAvalanche, renderEcbDemo, renderSignature } from "./demos.js";
import { renderOtp, renderStego } from "./labs.js";

const navTree = document.getElementById("navTree");
const toolHeader = document.getElementById("toolHeader");
const toolBody = document.getElementById("toolBody");
const sidebar = document.getElementById("sidebar");
const menuToggle = document.getElementById("menuToggle");
const drawerBackdrop = document.getElementById("drawerBackdrop");
const apiStatus = document.getElementById("apiStatus");

let activeCleanup = null;

function buildNav() {
  clear(navTree);
  for (const group of NAV_GROUPS) {
    const list = el("ul", { class: "nav-list" });
    for (const tool of group.tools) {
      const link = el("a", {
        href: "#" + tool.id,
        class: "nav-link",
        dataset: { tool: tool.id },
      }, [
        el("span", { class: "nav-link-left" }, [
          svgIcon(tool.icon, 15),
          el("span", {}, tool.name),
        ]),
        el("span", { class: "nav-tag" }, tool.tag),
      ]);
      link.addEventListener("click", () => setDrawerOpen(false));
      list.append(el("li", {}, link));
    }
    navTree.append(
      el("section", { class: "nav-group", "aria-label": group.label }, [
        el("div", { class: "nav-group-title" }, group.label),
        list,
      ])
    );
  }
}

function setDrawerOpen(open) {
  sidebar.classList.toggle("open", open);
  drawerBackdrop.hidden = !open;
  menuToggle.setAttribute("aria-expanded", String(open));
}

menuToggle.addEventListener("click", () => {
  setDrawerOpen(!sidebar.classList.contains("open"));
});
drawerBackdrop.addEventListener("click", () => setDrawerOpen(false));

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && sidebar.classList.contains("open")) {
    setDrawerOpen(false);
    menuToggle.focus();
    return;
  }
  const tag = document.activeElement?.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
  if (e.key === "[" || e.key === "]") {
    const idx = ALL_TOOLS.findIndex((t) => t.id === currentToolId());
    if (idx === -1) return;
    const next = e.key === "]"
      ? ALL_TOOLS[(idx + 1) % ALL_TOOLS.length]
      : ALL_TOOLS[(idx - 1 + ALL_TOOLS.length) % ALL_TOOLS.length];
    window.location.hash = "#" + next.id;
  }
});

function renderCurrentRoute() {
  if (activeCleanup) {
    activeCleanup();
    activeCleanup = null;
  }
  const cleanups = [];
  const onCleanup = (fn) => { if (typeof fn === "function") cleanups.push(fn); };
  activeCleanup = () => {
    for (const fn of cleanups) {
      try { fn(); } catch { /* ignore */ }
    }
  };

  const id = currentToolId();
  const toolMeta = ALL_TOOLS.find((t) => t.id === id);
  document.title = `${toolMeta ? toolMeta.name : "Workbench"} — Cipher Tool`;

  for (const link of navTree.querySelectorAll(".nav-link")) {
    if (link.dataset.tool === id) {
      link.setAttribute("aria-current", "page");
    } else {
      link.removeAttribute("aria-current");
    }
  }

  clear(toolHeader);
  clear(toolBody);
  const handoff = takeHandoff(id);

  switch (id) {
    case "caesar":
    case "playfair":
    case "hill":
    case "des":
    case "aes":
    case "rsa":
    case "sha256":
      renderCipherTool(id, toolHeader, toolBody, handoff, onCleanup);
      break;
    case "break-caesar":
      renderBreakCaesar(toolHeader, toolBody, handoff, onCleanup);
      break;
    case "break-rsa":
      renderBreakRsa(toolHeader, toolBody, handoff, onCleanup);
      break;
    case "avalanche":
      renderAvalanche(toolHeader, toolBody, handoff, onCleanup);
      break;
    case "ecb":
      renderEcbDemo(toolHeader, toolBody, handoff, onCleanup);
      break;
    case "signature":
      renderSignature(toolHeader, toolBody, handoff, onCleanup);
      break;
    case "otp":
      renderOtp(toolHeader, toolBody, handoff, onCleanup);
      break;
    case "stego":
      renderStego(toolHeader, toolBody, handoff, onCleanup);
      break;
  }

  attachSourceViewer(id);
}

function attachSourceViewer(toolId) {
  let actions = toolHeader.querySelector(".tool-actions");
  if (!actions) {
    actions = el("div", { class: "tool-actions" });
    toolHeader.append(actions);
  }

  let loadedCode = null;
  const pathBadge = el("span", { class: "badge badge-cyan" }, "backend/...");
  const linesBadge = el("span", { class: "badge" }, "");
  const codePre = el("pre", { class: "code-view", dir: "ltr" }, "");
  const errBox = el("div", { hidden: true });
  const closeBtn = el("button", { type: "button", class: "btn-sm btn-ghost" }, "Hide");
  const copyBtn = makeCopyButton(() => loadedCode || "", "Copy code");

  const panel = el("div", { class: "panel stack source-panel", hidden: true }, [
    el("div", { class: "panel-head" }, [
      el("div", { class: "row" }, [
        el("span", { class: "panel-title" }, "Backend Python Source"),
        pathBadge,
        linesBadge,
      ]),
      el("div", { class: "row" }, [copyBtn, closeBtn]),
    ]),
    errBox,
    codePre,
  ]);

  const toggleBtn = el("button", { type: "button", class: "btn-sm btn-ghost" }, "View Python code");

  async function toggle() {
    if (!panel.hidden) {
      panel.hidden = true;
      toggleBtn.textContent = "View Python code";
      return;
    }
    panel.hidden = false;
    toggleBtn.textContent = "Hide Python code";
    if (loadedCode !== null) return;
    codePre.textContent = "Loading source...";
    showError(errBox, null);
    try {
      const data = await apiGet(`/api/source/${encodeURIComponent(toolId)}`);
      loadedCode = data.code;
      pathBadge.textContent = data.path;
      linesBadge.textContent = `${data.lines} lines`;
      codePre.textContent = data.code;
    } catch (e) {
      codePre.textContent = "";
      showError(errBox, e);
    }
  }

  toggleBtn.addEventListener("click", toggle);
  closeBtn.addEventListener("click", toggle);
  actions.append(toggleBtn);
  toolBody.prepend(panel);
}

async function checkHealth() {
  const label = apiStatus.querySelector(".status-label");
  try {
    const res = await apiGet("/api/health");
    if (res?.status === "ok") {
      apiStatus.className = "status-pill online";
      label.textContent = "API ONLINE";
      return;
    }
  } catch { /* fall through */ }
  apiStatus.className = "status-pill offline";
  label.textContent = "API OFFLINE";
}

buildNav();
window.addEventListener("hashchange", renderCurrentRoute);
if (!window.location.hash) {
  window.history.replaceState(null, "", "#caesar");
}
renderCurrentRoute();
checkHealth();
