// API helpers, safe DOM constructors (never innerHTML for text), and shared UI utils.

export const API_URL = "";
export const MAX_UPLOAD_BYTES = 4 * 1000 * 1000; // 4 MB (leaves headroom under Vercel's 4.5 MB limit)

export function validateUploadFile(file, extraBytes = 0) {
  if (!file) return;
  if (file.size === 0) {
    throw new Error("The selected file is empty.");
  }
  if (file.size + extraBytes > MAX_UPLOAD_BYTES) {
    const mb = (file.size / (1000 * 1000)).toFixed(2);
    throw new Error(`Image is too large (${mb} MB). The upload limit is 4 MB.`);
  }
}

export function prefersReducedMotion() {
  return window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

async function parseResponse(res) {
  let data = null;
  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    data = await res.json();
  } else {
    const txt = await res.text();
    if (res.status === 413) {
      throw new Error("Upload is too large for the server (limit is 4 MB).");
    }
    throw new Error(res.ok ? txt : `Server error (${res.status})`);
  }
  if (!res.ok) {
    const detail = typeof data?.detail === "string"
      ? data.detail
      : Array.isArray(data?.detail)
        ? data.detail.map((e) => e.msg || JSON.stringify(e)).join("; ")
        : `Request failed (${res.status})`;
    throw new Error(detail);
  }
  return data;
}

export async function apiGet(path) {
  const res = await fetch(API_URL + path);
  return parseResponse(res);
}

export async function apiPostJson(path, body) {
  const res = await fetch(API_URL + path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return parseResponse(res);
}

export async function apiPostForm(path, formData) {
  const res = await fetch(API_URL + path, {
    method: "POST",
    body: formData,
  });
  return parseResponse(res);
}

/**
 * Create a DOM element safely. String/number children are inserted as TextNodes,
 * never parsed as HTML.
 */
export function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === "class" || k === "className") {
        node.className = v;
      } else if (k === "dataset") {
        for (const [dk, dv] of Object.entries(v)) node.dataset[dk] = dv;
      } else if (k.startsWith("on") && typeof v === "function") {
        node.addEventListener(k.slice(2).toLowerCase(), v);
      } else if (k === "disabled" || k === "checked" || k === "selected" || k === "readOnly" || k === "hidden") {
        node[k] = Boolean(v);
      } else if (k === "value") {
        node.value = v;
      } else {
        node.setAttribute(k, v === true ? "" : String(v));
      }
    }
  }
  appendChildren(node, children);
  return node;
}

export function appendChildren(parent, children) {
  const list = Array.isArray(children) ? children : [children];
  for (const child of list) {
    if (child === null || child === undefined || child === false) continue;
    if (Array.isArray(child)) {
      appendChildren(parent, child);
    } else if (child instanceof Node) {
      parent.appendChild(child);
    } else {
      parent.appendChild(document.createTextNode(String(child)));
    }
  }
}

export function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

export function svgIcon(paths, size = 15) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", String(size));
  svg.setAttribute("height", String(size));
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.8");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  svg.classList.add("nav-icon");
  for (const d of paths) {
    const p = document.createElementNS(ns, "path");
    p.setAttribute("d", d);
    svg.appendChild(p);
  }
  return svg;
}

export function showError(box, err) {
  clear(box);
  if (!err) {
    box.hidden = true;
    return;
  }
  box.hidden = false;
  box.className = "alert alert-error";
  box.setAttribute("role", "alert");
  box.textContent = typeof err === "string" ? err : err.message || "Unexpected error";
}

export function makeCopyButton(getText, label = "Copy") {
  const btn = el("button", { type: "button", class: "btn-sm" }, label);
  btn.addEventListener("click", async () => {
    const text = getText();
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = "Copied";
    } catch {
      btn.textContent = "Select manually";
    }
    setTimeout(() => { btn.textContent = label; }, 1200);
  });
  return btn;
}

export function hexToBits(hex) {
  const bits = [];
  const clean = (hex || "").trim();
  for (let i = 0; i + 1 < clean.length; i += 2) {
    const byte = parseInt(clean.slice(i, i + 2), 16);
    for (let b = 7; b >= 0; b--) {
      bits.push((byte >> b) & 1);
    }
  }
  return bits;
}

export function utf8ByteLength(str) {
  return new TextEncoder().encode(str || "").length;
}
