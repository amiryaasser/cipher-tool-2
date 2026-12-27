// More labs group: One-Time Pad (with Key Reuse / Crib-Dragging) and LSB Steganography.
import {
  apiGet,
  apiPostForm,
  apiPostJson,
  clear,
  el,
  makeCopyButton,
  showError,
  utf8ByteLength,
  validateUploadFile,
} from "./api.js";

export function renderOtp(headerEl, bodyEl) {
  let mode = "cipher"; // "cipher" | "reuse"

  const tabCipher = el("button", { type: "button", class: "tab-btn", role: "tab", "aria-selected": "true" }, "Encrypt / Decrypt");
  const tabReuse = el("button", { type: "button", class: "tab-btn", role: "tab", "aria-selected": "false" }, "Key Reuse & Crib-Dragging");

  const cipherPane = el("div", { class: "stack" });
  const reusePane = el("div", { class: "stack", hidden: true });

  // ----- Pane 1: Encrypt / Decrypt -----
  const msgArea = el("textarea", {
    id: "otpText",
    dir: "auto",
    placeholder: "Enter Unicode text (encrypt) or Hex ciphertext (decrypt)...",
  });
  const keyArea = el("textarea", {
    id: "otpKey",
    dir: "ltr",
    rows: "2",
    style: "min-height:54px",
    placeholder: "Hex key (at least as many bytes as the message)...",
  });
  const byteBadge = el("span", { class: "badge" }, "0 bytes");
  const err1 = el("div", { hidden: true });
  const out1 = el("div", { class: "output-box empty", dir: "auto" }, "Encrypt or decrypt a payload to inspect hex bytes and key usage.");
  const meta1 = el("div", { class: "stats-row", hidden: true });

  function updateByteBadge() {
    const len = utf8ByteLength(msgArea.value);
    byteBadge.textContent = `${len} UTF-8 bytes`;
  }
  msgArea.addEventListener("input", updateByteBadge);

  async function genKey() {
    showError(err1, null);
    const needed = Math.max(16, utf8ByteLength(msgArea.value));
    try {
      const d = await apiGet(`/api/labs/otp/key?length=${needed}`);
      keyArea.value = d.key;
    } catch (e) {
      showError(err1, e);
    }
  }

  async function doEncrypt() {
    showError(err1, null);
    try {
      const d = await apiPostJson("/api/labs/otp/encrypt", { text: msgArea.value, key: keyArea.value });
      out1.textContent = d.ciphertext;
      out1.dir = "ltr";
      out1.classList.remove("empty");
      meta1.hidden = false;
      clear(meta1);
      for (const [k, v] of [["Message Bytes", String(d.bytes)], ["Plain Hex", d.plain_hex], ["Key Used", d.key_used]]) {
        meta1.append(el("div", { class: "stat-cell" }, [
          el("div", { class: "stat-label" }, k),
          el("div", { class: "stat-val" }, v),
        ]));
      }
    } catch (e) {
      showError(err1, e);
    }
  }

  async function doDecrypt() {
    showError(err1, null);
    try {
      const d = await apiPostJson("/api/labs/otp/decrypt", { ciphertext: msgArea.value, key: keyArea.value });
      out1.textContent = d.text;
      out1.dir = "auto";
      out1.classList.remove("empty");
      meta1.hidden = false;
      clear(meta1);
      for (const [k, v] of [
        ["Ciphertext Bytes", String(d.bytes)],
        ["Valid UTF-8", d.valid_utf8 ? "Yes" : "No (raw bytes replaced)"],
        ["Recovered Hex", d.plain_hex],
      ]) {
        meta1.append(el("div", { class: "stat-cell" }, [
          el("div", { class: "stat-label" }, k),
          el("div", { class: "stat-val" }, v),
        ]));
      }
    } catch (e) {
      showError(err1, e);
    }
  }

  cipherPane.append(
    el("div", { class: "panel stack" }, [
      el("div", { class: "field" }, [
        el("div", { class: "row", style: "justify-content:space-between;margin-bottom:6px" }, [
          el("label", { for: "otpText", style: "margin:0" }, "Plaintext (UTF-8) or Ciphertext (Hex)"),
          byteBadge,
        ]),
        msgArea,
      ]),
      el("div", { class: "field" }, [
        el("div", { class: "row", style: "justify-content:space-between;margin-bottom:6px" }, [
          el("label", { for: "otpKey", style: "margin:0" }, "Random Key (Hex)"),
          el("button", { type: "button", class: "btn-sm btn-cyan", onClick: genKey }, "Generate random key (secrets)"),
        ]),
        keyArea,
      ]),
      el("div", { class: "row" }, [
        el("button", { type: "button", class: "btn-primary", onClick: doEncrypt }, "Encrypt"),
        el("button", { type: "button", onClick: doDecrypt }, "Decrypt"),
      ]),
      err1,
    ]),
    el("div", { class: "panel stack" }, [
      el("div", { class: "panel-head" }, [
        el("span", { class: "panel-title" }, "Result"),
        el("div", { class: "row" }, [
          makeCopyButton(() => (out1.classList.contains("empty") ? "" : out1.textContent), "Copy"),
          el("button", {
            type: "button",
            class: "btn-sm btn-ghost",
            onClick: () => {
              if (!out1.classList.contains("empty")) {
                msgArea.value = out1.textContent;
                updateByteBadge();
              }
            },
          }, "Move to input"),
        ]),
      ]),
      out1,
      meta1,
    ])
  );

  // ----- Pane 2: Key Reuse & Crib-Dragging -----
  const m1Input = el("input", { id: "otpM1", type: "text", dir: "auto", value: "attack at dawn!" });
  const m2Input = el("input", { id: "otpM2", type: "text", dir: "auto", value: "meet me at nine" });
  const reuseErr = el("div", { hidden: true });
  const reuseOut = el("div", { class: "stack", hidden: true });
  const reuseStats = el("div", { class: "stack" });
  const xorInput = el("input", { id: "otpXor", type: "text", dir: "ltr", placeholder: "c1 XOR c2 hex..." });
  const cribInput = el("input", { id: "otpCrib", type: "text", dir: "auto", value: "attack" });
  const cribErr = el("div", { hidden: true });
  const cribBody = el("tbody");
  const cribTableWrap = el("div", { class: "table-wrap", style: "max-height:260px", hidden: true });

  async function runReuse() {
    showError(reuseErr, null);
    try {
      const d = await apiPostJson("/api/labs/otp/reuse", { m1: m1Input.value, m2: m2Input.value });
      reuseOut.hidden = false;
      xorInput.value = d.c1_xor_c2;
      clear(reuseStats);
      for (const [label, val] of [
        ["Shared Random Key (Hex)", d.key],
        ["c1 = m1 XOR k", d.c1],
        ["c2 = m2 XOR k", d.c2],
        ["c1 XOR c2 (equals m1 XOR m2)", d.c1_xor_c2],
      ]) {
        reuseStats.append(el("div", { class: "stat-cell" }, [
          el("div", { class: "stat-label" }, label),
          el("div", { class: "stat-val" }, val),
        ]));
      }
      await runCrib();
    } catch (e) {
      showError(reuseErr, e);
    }
  }

  async function runCrib() {
    showError(cribErr, null);
    if (!xorInput.value.trim()) return;
    try {
      const d = await apiPostJson("/api/labs/otp/crib", { xor: xorInput.value, crib: cribInput.value });
      cribTableWrap.hidden = false;
      clear(cribBody);
      for (const row of d.positions) {
        const good = row.score >= 0.85;
        cribBody.append(el("tr", { class: good ? "row-ok" : "" }, [
          el("td", {}, String(row.position)),
          el("td", { class: "bidi" }, row.text),
          el("td", {}, `${Math.round(row.score * 100)}%`),
        ]));
      }
    } catch (e) {
      showError(cribErr, e);
    }
  }

  reusePane.append(
    el("div", { class: "alert alert-warn" },
      "Why reuse breaks OTP: If k is reused, c1 XOR c2 = (m1 XOR k) XOR (m2 XOR k) = m1 XOR m2. The key disappears completely."),
    el("div", { class: "panel stack" }, [
      el("div", { class: "panel-head" }, [el("span", { class: "panel-title" }, "1. Encrypt Two Messages Under the Same Key")]),
      el("div", { class: "grid-2" }, [
        el("div", { class: "field" }, [el("label", { for: "otpM1" }, "Message 1"), m1Input]),
        el("div", { class: "field" }, [el("label", { for: "otpM2" }, "Message 2"), m2Input]),
      ]),
      el("div", { class: "row" }, [
        el("button", { type: "button", class: "btn-primary", onClick: runReuse }, "Encrypt both with same key"),
      ]),
      reuseErr,
      reuseOut,
    ])
  );

  reuseOut.append(
    reuseStats,
    el("div", { class: "panel stack" }, [
      el("div", { class: "panel-head" }, [el("span", { class: "panel-title" }, "2. Crib-Dragging Workbench")]),
      el("div", { class: "grid-2" }, [
        el("div", { class: "field" }, [el("label", { for: "otpXor" }, "c1 XOR c2 (Hex)"), xorInput]),
        el("div", { class: "field" }, [el("label", { for: "otpCrib" }, "Guessed Word (Crib)"), cribInput]),
      ]),
      el("div", { class: "row" }, [
        el("button", { type: "button", class: "btn-cyan", onClick: runCrib }, "Slide crib across all positions"),
      ]),
      cribErr,
      cribTableWrap,
    ])
  );

  cribTableWrap.append(
    el("table", { class: "data-table" }, [
      el("thead", {}, el("tr", {}, [
        el("th", {}, "Byte Offset"),
        el("th", {}, "Recovered Text (Other Message)"),
        el("th", {}, "ASCII Score"),
      ])),
      cribBody,
    ])
  );

  function setMode(next) {
    mode = next;
    tabCipher.setAttribute("aria-selected", String(next === "cipher"));
    tabReuse.setAttribute("aria-selected", String(next === "reuse"));
    cipherPane.hidden = next !== "cipher";
    reusePane.hidden = next !== "reuse";
  }

  tabCipher.addEventListener("click", () => setMode("cipher"));
  tabReuse.addEventListener("click", () => setMode("reuse"));

  headerEl.append(
    el("div", { class: "tool-title-block" }, [
      el("div", { class: "tool-kicker" }, "More Labs // Perfect Secrecy"),
      el("h1", { class: "tool-title" }, "One-Time Pad"),
      el("p", { class: "tool-desc" }, "Generates cryptographically random keys via Python secrets, XORs UTF-8 bytes, and demonstrates the two-time pad attack via crib-dragging."),
    ]),
    el("div", { class: "tool-actions" }, [
      el("button", {
        type: "button",
        onClick: async () => {
          if (mode === "cipher") {
            msgArea.value = "Secret message: مرحبا 👋";
            updateByteBadge();
            await genKey();
          } else {
            m1Input.value = "attack at dawn!";
            m2Input.value = "meet me at nine";
            cribInput.value = "attack";
            await runReuse();
          }
        },
      }, "Load example"),
    ])
  );

  bodyEl.append(
    el("div", { class: "tabs", role: "tablist", "aria-label": "One-Time Pad modes", style: "margin-bottom:14px" }, [tabCipher, tabReuse]),
    cipherPane,
    reusePane
  );
}

export function renderStego(headerEl, bodyEl, _handoff, onCleanup) {
  let activeTab = "hide";
  let coverPreviewUrl = null;
  let lastStegoDataUrl = null;

  onCleanup(() => {
    if (coverPreviewUrl) { URL.revokeObjectURL(coverPreviewUrl); coverPreviewUrl = null; }
  });

  const tabHide = el("button", { type: "button", class: "tab-btn", role: "tab", "aria-selected": "true" }, "Hide Message");
  const tabExtract = el("button", { type: "button", class: "tab-btn", role: "tab", "aria-selected": "false" }, "Extract Message");

  const hidePane = el("div", { class: "stack" });
  const extractPane = el("div", { class: "stack", hidden: true });

  // ----- Hide Pane -----
  const coverInput = el("input", { id: "stCover", type: "file", accept: "image/png,image/bmp,image/jpeg" });
  const capBadge = el("span", { class: "badge" }, "NO IMAGE SELECTED");
  const msgInput = el("textarea", { id: "stMsg", dir: "auto", placeholder: "Secret message to hide in pixel LSBs..." });
  const msgLenBadge = el("span", { class: "badge" }, "0 bytes");
  const passInput = el("input", { id: "stPass", type: "password", dir: "ltr", placeholder: "Optional password (encrypts payload with AES before hiding)" });
  const hideErr = el("div", { hidden: true });
  const hideBtn = el("button", { type: "button", class: "btn-primary" }, "Hide in Image (Output PNG)");

  const hideResults = el("div", { class: "stack", hidden: true });
  const hideStats = el("div", { class: "stats-row" });
  const hideImages = el("div", { class: "grid-3" });
  const pixelBody = el("tbody");
  const downloadBtn = el("a", { class: "badge badge-amber", download: "stego-output.png", style: "text-decoration:none;padding:6px 11px" }, "Download PNG");
  const sendToExtractBtn = el("button", { type: "button", class: "btn-sm btn-cyan" }, "Test in Extract ->");
  sendToExtractBtn.addEventListener("click", async () => {
    if (!lastStegoDataUrl) return;
    const blob = await (await fetch(lastStegoDataUrl)).blob();
    const file = new File([blob], "stego-output.png", { type: "image/png" });
    const dt = new DataTransfer();
    dt.items.add(file);
    stegoInput.files = dt.files;
    extPassInput.value = passInput.value;
    setTab("extract");
    runExtract();
  });

  function updateMsgBytes() {
    msgLenBadge.textContent = `${utf8ByteLength(msgInput.value)} UTF-8 bytes`;
  }
  msgInput.addEventListener("input", updateMsgBytes);

  coverInput.addEventListener("change", async () => {
    showError(hideErr, null);
    if (coverPreviewUrl) { URL.revokeObjectURL(coverPreviewUrl); coverPreviewUrl = null; }
    const file = coverInput.files?.[0];
    if (!file) {
      capBadge.textContent = "NO IMAGE SELECTED";
      capBadge.className = "badge";
      return;
    }
    coverPreviewUrl = URL.createObjectURL(file);
    capBadge.textContent = "CHECKING CAPACITY...";
    capBadge.className = "badge badge-amber";
    try {
      validateUploadFile(file);
      const fd = new FormData();
      fd.append("file", file);
      const d = await apiPostForm("/api/labs/stego/capacity", fd);
      capBadge.textContent = `${d.width}x${d.height} — Capacity: ${d.capacity.toLocaleString()} bytes`
        + (d.resized_from ? ` (scaled from ${d.resized_from[0]}x${d.resized_from[1]})` : "");
      capBadge.className = "badge badge-green";
    } catch (e) {
      capBadge.textContent = "INVALID IMAGE";
      capBadge.className = "badge badge-crimson";
      showError(hideErr, e);
    }
  });

  async function runHide() {
    showError(hideErr, null);
    hideBtn.disabled = true;
    hideBtn.textContent = "Embedding bits...";
    try {
      const fd = new FormData();
      if (coverInput.files?.[0]) {
        validateUploadFile(coverInput.files[0], utf8ByteLength(msgInput.value) + utf8ByteLength(passInput.value));
        fd.append("file", coverInput.files[0]);
      }
      fd.append("message", msgInput.value);
      fd.append("password", passInput.value);
      const d = await apiPostForm("/api/labs/stego/hide", fd);

      hideResults.hidden = false;
      clear(hideStats);
      for (const [k, v, cls] of [
        ["Image Size", `${d.width} x ${d.height}`, ""],
        ["Capacity", `${d.capacity.toLocaleString()} B`, ""],
        ["Payload", `${d.payload_bytes} B${d.encrypted ? " (AES)" : ""}`, "cyan"],
        ["Changed Bits", `${d.changed_bits} / ${d.used_bits}`, "amber"],
        ["Changed Pixels", String(d.changed_pixels), "crimson"],
      ]) {
        hideStats.append(el("div", { class: "stat-cell" }, [
          el("div", { class: "stat-label" }, k),
          el("div", { class: `stat-val ${cls}` }, v),
        ]));
      }

      clear(hideImages);
      if (coverPreviewUrl) {
        hideImages.append(el("div", { class: "img-stage" }, [
          el("span", { class: "panel-title" }, "Original Cover"),
          el("img", { src: coverPreviewUrl, alt: "Original cover image" }),
        ]));
      }
      hideImages.append(
        el("div", { class: "img-stage" }, [
          el("span", { class: "panel-title" }, "Stego Output (PNG)"),
          el("img", { src: d.image, alt: "Stego PNG image" }),
        ]),
        el("div", { class: "img-stage" }, [
          el("span", { class: "panel-title" }, "Amplified Pixel Diff"),
          el("img", { src: d.diff, alt: "Amplified view of changed pixels" }),
        ])
      );

      lastStegoDataUrl = d.image;
      downloadBtn.href = d.image;

      clear(pixelBody);
      for (const px of d.pixels || []) {
        const formatRgb = (arr, other) => arr.map((val, idx) => {
          const changed = other && val !== other[idx];
          const bin = val.toString(2).padStart(8, "0");
          return el("span", { style: "margin-right:6px" }, [
            `${val}(${bin.slice(0, 7)}`,
            el("span", { class: "lsb-bit" + (changed ? " changed" : "") }, bin.slice(7)),
            ")",
          ]);
        });
        pixelBody.append(el("tr", {}, [
          el("td", {}, `(${px.x}, ${px.y})`),
          el("td", {}, formatRgb(px.before, null)),
          el("td", {}, formatRgb(px.after, px.before)),
        ]));
      }
    } catch (e) {
      showError(hideErr, e);
    } finally {
      hideBtn.disabled = false;
      hideBtn.textContent = "Hide in Image (Output PNG)";
    }
  }

  hideBtn.addEventListener("click", runHide);

  // Sample cover generator in browser (only generates a clean PNG file to feed the real backend upload)
  async function loadGeneratedCoverExample() {
    const canvas = document.createElement("canvas");
    canvas.width = 160;
    canvas.height = 120;
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "#16202a";
    ctx.fillRect(0, 0, 160, 120);
    ctx.fillStyle = "#f5a623";
    ctx.fillRect(24, 24, 52, 72);
    ctx.fillStyle = "#2dd4bf";
    ctx.beginPath();
    ctx.arc(112, 60, 30, 0, Math.PI * 2);
    ctx.fill();

    const blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/png"));
    const file = new File([blob], "sample-cover.png", { type: "image/png" });
    const dt = new DataTransfer();
    dt.items.add(file);
    coverInput.files = dt.files;
    coverInput.dispatchEvent(new Event("change"));
    msgInput.value = "Hidden intel: meeting moved to 21:00 UTC.";
    updateMsgBytes();
  }

  hideResults.append(
    hideStats,
    el("div", { class: "panel stack" }, [
      el("div", { class: "panel-head" }, [
        el("span", { class: "panel-title" }, "Visual Comparison & Amplified LSB Diff"),
        el("div", { class: "row" }, [sendToExtractBtn, downloadBtn]),
      ]),
      hideImages,
    ]),
    el("div", { class: "panel stack" }, [
      el("div", { class: "panel-head" }, [el("span", { class: "panel-title" }, "First 8 Pixels — LSB Modification Detail")]),
      el("div", { class: "table-wrap" }, [
        el("table", { class: "data-table" }, [
          el("thead", {}, el("tr", {}, [
            el("th", {}, "Pixel (x,y)"),
            el("th", {}, "Before RGB (8-bit)"),
            el("th", {}, "After RGB (LSB highlighted)"),
          ])),
          pixelBody,
        ]),
      ]),
    ])
  );

  hidePane.append(
    el("div", { class: "panel stack" }, [
      el("div", { class: "file-drop" }, [
        el("div", { class: "field", style: "flex:1" }, [
          el("label", { for: "stCover" }, "Cover Image (PNG, BMP, or JPG — Output is always PNG)"),
          coverInput,
        ]),
        capBadge,
      ]),
      el("div", { class: "field" }, [
        el("div", { class: "row", style: "justify-content:space-between;margin-bottom:6px" }, [
          el("label", { for: "stMsg", style: "margin:0" }, "Hidden Message"),
          msgLenBadge,
        ]),
        msgInput,
      ]),
      el("div", { class: "field" }, [
        el("label", { for: "stPass" }, "Optional AES Password"),
        passInput,
      ]),
      el("div", { class: "row" }, [hideBtn]),
      hideErr,
    ]),
    hideResults
  );

  // ----- Extract Pane -----
  const stegoInput = el("input", { id: "stExtractFile", type: "file", accept: "image/png,image/bmp,image/jpeg" });
  const extPassInput = el("input", { id: "stExtPass", type: "password", dir: "ltr", placeholder: "Password if payload was AES-encrypted..." });
  const extErr = el("div", { hidden: true });
  const extBtn = el("button", { type: "button", class: "btn-primary" }, "Extract Hidden Message");
  const extResult = el("div", { class: "panel stack", hidden: true });
  const extStatus = el("div", { class: "alert" });
  const extOut = el("div", { class: "output-box", dir: "auto" });

  async function runExtract() {
    showError(extErr, null);
    extBtn.disabled = true;
    extBtn.textContent = "Scanning LSBs...";
    try {
      const fd = new FormData();
      if (stegoInput.files?.[0]) {
        validateUploadFile(stegoInput.files[0], utf8ByteLength(extPassInput.value));
        fd.append("file", stegoInput.files[0]);
      }
      fd.append("password", extPassInput.value);
      const d = await apiPostForm("/api/labs/stego/extract", fd);
      extResult.hidden = false;
      if (!d.found) {
        extStatus.className = "alert alert-warn";
        extStatus.textContent = d.detail || "No hidden message found.";
        extOut.hidden = true;
      } else {
        extStatus.className = "alert alert-ok";
        extStatus.textContent = `Extracted ${d.payload_bytes} bytes from ${d.width}x${d.height} image`
          + (d.encrypted ? " (decrypted with AES password)." : ".");
        extOut.hidden = false;
        extOut.textContent = d.message;
      }
    } catch (e) {
      showError(extErr, e);
    } finally {
      extBtn.disabled = false;
      extBtn.textContent = "Extract Hidden Message";
    }
  }

  extBtn.addEventListener("click", runExtract);

  extractPane.append(
    el("div", { class: "panel stack" }, [
      el("div", { class: "field" }, [
        el("label", { for: "stExtractFile" }, "Stego Image (PNG recommended; JPG destroys LSBs)"),
        stegoInput,
      ]),
      el("div", { class: "field" }, [
        el("label", { for: "stExtPass" }, "Password (if used when hiding)"),
        extPassInput,
      ]),
      el("div", { class: "row" }, [extBtn]),
      extErr,
    ]),
    extResult
  );

  extResult.append(
    el("div", { class: "panel-head" }, [
      el("span", { class: "panel-title" }, "Extraction Result"),
      makeCopyButton(() => (extOut.hidden ? "" : extOut.textContent), "Copy message"),
    ]),
    extStatus,
    extOut
  );

  function setTab(next) {
    activeTab = next;
    tabHide.setAttribute("aria-selected", String(next === "hide"));
    tabExtract.setAttribute("aria-selected", String(next === "extract"));
    hidePane.hidden = next !== "hide";
    extractPane.hidden = next !== "extract";
  }

  tabHide.addEventListener("click", () => setTab("hide"));
  tabExtract.addEventListener("click", () => setTab("extract"));

  headerEl.append(
    el("div", { class: "tool-title-block" }, [
      el("div", { class: "tool-kicker" }, "More Labs // LSB Steganography"),
      el("h1", { class: "tool-title" }, "Hide in Image"),
      el("p", { class: "tool-desc" }, "Embeds a magic header, length, and UTF-8 message (optionally encrypted with AES) into the least significant bits of RGB pixels, outputting lossless PNG."),
    ]),
    el("div", { class: "tool-actions" }, [
      el("button", {
        type: "button",
        onClick: () => {
          setTab("hide");
          loadGeneratedCoverExample();
        },
      }, "Load sample cover"),
    ])
  );

  bodyEl.append(
    el("div", { class: "tabs", role: "tablist", "aria-label": "Steganography modes", style: "margin-bottom:14px" }, [tabHide, tabExtract]),
    hidePane,
    extractPane
  );
}
