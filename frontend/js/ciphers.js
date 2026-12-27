// Ciphers group: Caesar, Playfair, Hill, DES, AES, RSA, SHA-256.
import { apiGet, apiPostJson, clear, el, makeCopyButton, prefersReducedMotion, showError } from "./api.js";
import { sendToTool } from "./state.js";

const CIPHER_META = {
  caesar: {
    title: "Caesar Cipher",
    desc: "Shifts English letters A-Z by a whole-number offset while preserving case and punctuation.",
    keyLabel: "Shift (integer)",
    keyPlaceholder: "3",
    hintAr: "رقم الإزاحة، مثال: 3 أو -3",
    example: { text: "Meet me near the old bridge after sunset.", key: "7" },
    noKey: false,
  },
  playfair: {
    title: "Playfair Cipher",
    desc: "Digraph substitution on a 5x5 key square (J is merged into I; duplicate pairs split with X).",
    keyLabel: "Keyword",
    keyPlaceholder: "MONARCHY",
    hintAr: "كلمة (حروف إنجليزي)",
    example: { text: "INSTRUMENTS", key: "MONARCHY" },
    noKey: false,
  },
  hill: {
    title: "Hill Cipher",
    desc: "Matrix multiplication mod 26 using a 2x2 or 3x3 invertible key matrix (or 4/9-letter keyword).",
    keyLabel: "Matrix / Keyword",
    keyPlaceholder: "3 3 2 5",
    hintAr: "4 أرقام (2x2) أو 9 أرقام (3x3) أو كلمة 4/9 حروف مثل GYBNQKURP",
    example: { text: "ACT", key: "GYBNQKURP" },
    noKey: false,
  },
  des: {
    title: "DES (64-bit ECB)",
    desc: "Classic 16-round Feistel block cipher with PKCS#7 padding. Output is uppercase hex.",
    keyLabel: "8-byte Key",
    keyPlaceholder: "12345678",
    hintAr: "8 حروف بالظبط. الـ Decrypt بياخد النص المشفر Hex",
    example: { text: "Hello DES!", key: "12345678" },
    noKey: false,
  },
  aes: {
    title: "AES (CBC Mode)",
    desc: "FIPS-197 AES-128/192/256 in CBC mode with a random 16-byte IV prepended to the hex ciphertext.",
    keyLabel: "16 / 24 / 32-byte Key",
    keyPlaceholder: "0123456789abcdef",
    hintAr: "16 أو 24 أو 32 حرف (AES-128/192/256). الناتج Hex (أول 16 byte هما الـ IV العشوائي). الـ Decrypt بياخد Hex",
    example: { text: "Confidential payload: مرحبا", key: "0123456789abcdef" },
    noKey: false,
  },
  rsa: {
    title: "RSA (Educational)",
    desc: "Asymmetric cipher with public key (e,n) to encrypt and private key (d,n) to decrypt.",
    keyLabel: "Key (e,n or d,n)",
    keyPlaceholder: "7,3233",
    hintAr: "اكتب p و q (أعداد أولية) واضغط Generate keys أو Random primes. الـ Encrypt بالـ Public key (e,n) والـ Decrypt بالـ Private key (d,n). الناتج أرقام بينها مسافات",
    example: { text: "Hello RSA", key: "7,3233", p: "61", q: "53" },
    noKey: false,
  },
  sha256: {
    title: "SHA-256 Hashing",
    desc: "One-way cryptographic hash (FIPS 180-4) producing a fixed 64-character hex digest.",
    keyLabel: "",
    keyPlaceholder: "",
    hintAr: "الـ SHA-256 مفيش ليه مفتاح ولا Decrypt (one-way hash)",
    example: { text: "abc", key: "" },
    noKey: true,
  },
};

export function renderCipherTool(algoId, headerEl, bodyEl, handoff, onCleanup) {
  const meta = CIPHER_META[algoId];
  let animTimer = null;
  let lastOutput = "";
  let lastKeys = null;

  onCleanup(() => {
    if (animTimer) clearInterval(animTimer);
  });

  // Inputs
  const textArea = el("textarea", {
    id: "cipherText",
    dir: "auto",
    placeholder: algoId === "sha256" ? "Enter text to hash (supports English & Arabic)..." : "Enter plaintext or ciphertext...",
  });
  const keyInput = el("textarea", {
    id: "cipherKey",
    dir: "ltr",
    rows: "2",
    style: "min-height:46px",
    autocomplete: "off",
    spellcheck: "false",
    placeholder: meta.keyPlaceholder,
  });

  if (handoff) {
    if (handoff.text !== undefined) textArea.value = handoff.text;
    if (handoff.key !== undefined) keyInput.value = handoff.key;
  }

  const errBox = el("div", { hidden: true });
  const outBox = el("div", { class: "output-box empty", id: "cipherOut", dir: "ltr" }, "Run an operation to see output here.");
  const statusTag = el("span", { class: "badge" }, "IDLE");

  // Caesar live shift visualizer
  const shiftPanel = el("div", { class: "panel", hidden: true });
  const shiftStrip = el("div", { class: "shift-strip" });
  const skipShiftBtn = el("button", { type: "button", class: "btn-sm btn-ghost", hidden: true }, "Skip");
  shiftPanel.append(
    el("div", { class: "panel-head" }, [
      el("span", { class: "panel-title" }, "Letter Shift Trace"),
      skipShiftBtn,
    ]),
    shiftStrip
  );

  // Handoff action strip
  const handoffRow = el("div", { class: "row" });

  function updateHandoffs() {
    clear(handoffRow);
    if (algoId === "caesar" && lastOutput) {
      handoffRow.append(
        el("button", {
          type: "button",
          class: "btn-sm btn-cyan",
          onClick: () => sendToTool("break-caesar", { text: lastOutput }),
        }, "Send to Break Caesar ->")
      );
    }
    if (algoId === "rsa" && (lastKeys || keyInput.value.includes(","))) {
      const pub = lastKeys?.public || keyInput.value.trim();
      handoffRow.append(
        el("button", {
          type: "button",
          class: "btn-sm btn-cyan",
          onClick: () => sendToTool("break-rsa", { publicKey: pub, ciphertext: lastOutput }),
        }, "Break public key ->")
      );
      if (lastKeys) {
        handoffRow.append(
          el("button", {
            type: "button",
            class: "btn-sm btn-cyan",
            onClick: () => sendToTool("signature", {
              publicKey: lastKeys.public,
              privateKey: lastKeys.private,
              message: textArea.value,
            }),
          }, "Use keys in Signature ->")
        );
      }
    }
    if (algoId === "des" || algoId === "aes" || algoId === "sha256") {
      handoffRow.append(
        el("button", {
          type: "button",
          class: "btn-sm btn-cyan",
          onClick: () => sendToTool("avalanche", {
            algorithm: algoId,
            text: textArea.value || meta.example.text,
            key: keyInput.value || meta.example.key,
          }),
        }, "Inspect in Avalanche ->")
      );
    }
    if (algoId === "aes") {
      handoffRow.append(
        el("button", {
          type: "button",
          class: "btn-sm btn-cyan",
          onClick: () => sendToTool("ecb", { key: keyInput.value || meta.example.key }),
        }, "Compare ECB vs CBC ->")
      );
    }
  }

  // RSA key generation controls
  let rsaSection = null;
  const pInput = el("input", { id: "rp", type: "text", dir: "ltr", inputmode: "numeric", placeholder: "p  e.g. 61" });
  const qInput = el("input", { id: "rq", type: "text", dir: "ltr", inputmode: "numeric", placeholder: "q  e.g. 53" });
  const pubArea = el("textarea", { id: "pub", dir: "ltr", readOnly: true, rows: "1", style: "min-height:42px" });
  const prvArea = el("textarea", { id: "prv", dir: "ltr", readOnly: true, rows: "1", style: "min-height:42px" });
  const rsaInfo = el("div", { class: "stats-row" });
  const rsaKeysWrap = el("div", { class: "stack", hidden: true });

  async function generateRsaKeys(random) {
    showError(errBox, null);
    try {
      const qs = random
        ? ""
        : `?p=${encodeURIComponent(pInput.value.trim())}&q=${encodeURIComponent(qInput.value.trim())}`;
      const d = await apiGet("/api/rsa/keygen" + qs);
      lastKeys = d;
      pInput.value = d.p;
      qInput.value = d.q;
      pubArea.value = d.public;
      prvArea.value = d.private;
      clear(rsaInfo);
      for (const [k, v] of [["n", d.n], ["phi(n)", d.phi], ["e", d.e], ["d", d.d]]) {
        rsaInfo.append(el("div", { class: "stat-cell" }, [
          el("div", { class: "stat-label" }, k),
          el("div", { class: "stat-val" }, String(v)),
        ]));
      }
      rsaKeysWrap.hidden = false;
      if (!keyInput.value.trim()) keyInput.value = d.public;
      updateHandoffs();
    } catch (e) {
      showError(errBox, e);
    }
  }

  if (algoId === "rsa") {
    rsaKeysWrap.append(
      rsaInfo,
      el("div", { class: "grid-2" }, [
        el("div", { class: "field" }, [
          el("label", { for: "pub" }, "Public Key (e,n) -> Encrypt"),
          pubArea,
          el("div", { class: "row", style: "margin-top:6px" }, [
            el("button", { type: "button", class: "btn-sm", onClick: () => { keyInput.value = pubArea.value; } }, "Use public"),
            makeCopyButton(() => pubArea.value, "Copy public"),
          ]),
        ]),
        el("div", { class: "field" }, [
          el("label", { for: "prv" }, "Private Key (d,n) -> Decrypt"),
          prvArea,
          el("div", { class: "row", style: "margin-top:6px" }, [
            el("button", { type: "button", class: "btn-sm", onClick: () => { keyInput.value = prvArea.value; } }, "Use private"),
            makeCopyButton(() => prvArea.value, "Copy private"),
          ]),
        ]),
      ])
    );

    rsaSection = el("div", { class: "panel stack" }, [
      el("div", { class: "panel-head" }, [
        el("span", { class: "panel-title" }, "RSA Key Generator (p, q primes)"),
        el("span", { class: "badge" }, "MAX PRIME < 10^12"),
      ]),
      el("div", { class: "grid-2" }, [
        el("div", { class: "field" }, [el("label", { for: "rp" }, "Prime p"), pInput]),
        el("div", { class: "field" }, [el("label", { for: "rq" }, "Prime q"), qInput]),
      ]),
      el("div", { class: "row" }, [
        el("button", { type: "button", onClick: () => generateRsaKeys(false) }, "Generate keys"),
        el("button", { type: "button", class: "btn-cyan", onClick: () => generateRsaKeys(true) }, "Random primes"),
      ]),
      rsaKeysWrap,
    ]);
  }

  function renderShiftAnimation(inputText, outputText) {
    if (animTimer) { clearInterval(animTimer); animTimer = null; }
    const pairs = [];
    for (let i = 0; i < Math.min(inputText.length, outputText.length, 32); i++) {
      if (/[A-Za-z]/.test(inputText[i])) {
        pairs.push([inputText[i], outputText[i]]);
      }
    }
    if (!pairs.length) {
      shiftPanel.hidden = true;
      return;
    }
    shiftPanel.hidden = false;
    clear(shiftStrip);
    const cells = pairs.map(([a, b]) => {
      const outSpan = el("span", { class: "out-ch" }, prefersReducedMotion() ? b : "?");
      const cell = el("div", { class: "shift-cell" }, [
        el("span", { class: "in-ch" }, a),
        el("span", { class: "arr" }, "↓"),
        outSpan,
      ]);
      shiftStrip.append(cell);
      return { cell, outSpan, target: b };
    });
    if (prefersReducedMotion()) {
      skipShiftBtn.hidden = true;
      return;
    }
    let idx = 0;
    skipShiftBtn.hidden = false;
    const finish = () => {
      if (animTimer) { clearInterval(animTimer); animTimer = null; }
      cells.forEach(({ cell, outSpan, target }) => {
        cell.classList.remove("active");
        outSpan.textContent = target;
      });
      skipShiftBtn.hidden = true;
    };
    skipShiftBtn.onclick = finish;
    animTimer = setInterval(() => {
      if (idx > 0) cells[idx - 1].cell.classList.remove("active");
      if (idx >= cells.length) { finish(); return; }
      cells[idx].cell.classList.add("active");
      cells[idx].outSpan.textContent = cells[idx].target;
      idx++;
    }, 38);
  }

  const encBtn = el("button", { type: "button", class: "btn-primary", onClick: () => run("encrypt") }, meta.noKey ? "Hash" : "Encrypt");
  const decBtn = meta.noKey
    ? null
    : el("button", { type: "button", onClick: () => run("decrypt") }, "Decrypt");

  async function run(op) {
    showError(errBox, null);
    encBtn.disabled = true;
    if (decBtn) decBtn.disabled = true;
    statusTag.textContent = "RUNNING";
    statusTag.className = "badge badge-amber";
    try {
      const res = await apiPostJson(`/api/${op}`, {
        algorithm: algoId,
        text: textArea.value,
        key: meta.noKey ? "" : keyInput.value,
      });
      lastOutput = res.result;
      outBox.textContent = res.result;
      outBox.classList.remove("empty");
      statusTag.textContent = op === "encrypt" ? (meta.noKey ? "HASHED" : "ENCRYPTED") : "DECRYPTED";
      statusTag.className = "badge badge-green";
      if (algoId === "caesar") renderShiftAnimation(textArea.value, res.result);
      updateHandoffs();
    } catch (e) {
      statusTag.textContent = "ERROR";
      statusTag.className = "badge badge-crimson";
      showError(errBox, e);
    } finally {
      encBtn.disabled = false;
      if (decBtn) decBtn.disabled = false;
    }
  }

  // Header
  headerEl.append(
    el("div", { class: "tool-title-block" }, [
      el("div", { class: "tool-kicker" }, "Ciphers // Classic & Modern"),
      el("h1", { class: "tool-title" }, meta.title),
      el("p", { class: "tool-desc" }, meta.desc),
    ]),
    el("div", { class: "tool-actions" }, [
      el("button", {
        type: "button",
        onClick: () => {
          textArea.value = meta.example.text;
          if (!meta.noKey) keyInput.value = meta.example.key;
          if (algoId === "rsa" && meta.example.p) {
            pInput.value = meta.example.p;
            qInput.value = meta.example.q;
            generateRsaKeys(false);
          }
          showError(errBox, null);
        },
      }, "Load example"),
      el("button", {
        type: "button",
        class: "btn-ghost",
        onClick: () => {
          textArea.value = "";
          if (!meta.noKey) keyInput.value = "";
          lastOutput = "";
          outBox.textContent = "Run an operation to see output here.";
          outBox.classList.add("empty");
          shiftPanel.hidden = true;
          showError(errBox, null);
          statusTag.textContent = "IDLE";
          statusTag.className = "badge";
          updateHandoffs();
        },
      }, "Clear"),
    ])
  );

  // Main form panel
  const formPanel = el("div", { class: "panel stack" }, [
    el("div", { class: "field" }, [
      el("label", { for: "cipherText" }, meta.noKey ? "Input Text" : "Payload (Plaintext / Ciphertext)"),
      textArea,
    ]),
  ]);

  if (!meta.noKey) {
    formPanel.append(
      el("div", { class: "field" }, [
        el("label", { for: "cipherKey" }, meta.keyLabel),
        keyInput,
        el("div", { class: "hint", dir: "rtl" }, meta.hintAr),
      ])
    );
  } else {
    formPanel.append(el("div", { class: "hint", dir: "rtl" }, meta.hintAr));
  }

  formPanel.append(
    el("div", { class: "row" }, [encBtn, decBtn]),
    errBox
  );

  const outPanel = el("div", { class: "panel stack" }, [
    el("div", { class: "panel-head" }, [
      el("span", { class: "panel-title" }, "Output"),
      el("div", { class: "row" }, [
        statusTag,
        makeCopyButton(() => lastOutput, "Copy output"),
        !meta.noKey && lastOutput !== null
          ? el("button", {
            type: "button",
            class: "btn-sm btn-ghost",
            onClick: () => { if (lastOutput) textArea.value = lastOutput; },
          }, "Move to input")
          : null,
      ]),
    ]),
    outBox,
    handoffRow,
  ]);

  bodyEl.append(formPanel);
  if (rsaSection) bodyEl.append(rsaSection);
  bodyEl.append(shiftPanel, outPanel);
  updateHandoffs();
}
