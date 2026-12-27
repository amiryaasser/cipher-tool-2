// Demos group: Avalanche Effect, ECB vs CBC, Digital Signature.
import {
  apiGet,
  apiPostForm,
  apiPostJson,
  clear,
  el,
  hexToBits,
  makeCopyButton,
  prefersReducedMotion,
  showError,
  utf8ByteLength,
  validateUploadFile,
} from "./api.js";
import { sendToTool } from "./state.js";

export function renderAvalanche(headerEl, bodyEl, handoff, onCleanup) {
  let playTimer = null;
  let currentData = null;
  let roundIdx = 0;
  let selectedBit = 0;

  onCleanup(() => {
    if (playTimer) clearInterval(playTimer);
  });

  const algoSel = el("select", { id: "avAlgo" }, [
    el("option", { value: "des" }, "DES (64-bit block, 16 rounds)"),
    el("option", { value: "aes" }, "AES (128-bit block, 10-14 rounds)"),
    el("option", { value: "sha256" }, "SHA-256 (256-bit digest, 64 rounds)"),
  ]);
  const targetSel = el("select", { id: "avTarget" }, [
    el("option", { value: "plaintext" }, "Plaintext / Input bit"),
    el("option", { value: "key" }, "Key bit"),
  ]);
  const textInput = el("input", { id: "avText", type: "text", dir: "auto", value: "Hello!" });
  const keyInput = el("input", { id: "avKey", type: "text", dir: "ltr", value: "12345678" });
  const keyWrap = el("div", { class: "field" }, [el("label", { for: "avKey" }, "Key"), keyInput]);

  if (handoff) {
    if (handoff.algorithm && ["des", "aes", "sha256"].includes(handoff.algorithm)) algoSel.value = handoff.algorithm;
    if (handoff.text !== undefined) textInput.value = handoff.text;
    if (handoff.key !== undefined) keyInput.value = handoff.key;
  }

  const bitSelectorGrid = el("div", { class: "bit-selector" });
  const bitCountHint = el("span", { class: "badge" }, "Bit 0");
  const errBox = el("div", { hidden: true });
  const runBtn = el("button", { type: "button", class: "btn-primary" }, "Run Avalanche Trace");

  const emptyBox = el("div", { class: "empty-state" }, "Pick a bit to flip and run the trace to watch differences propagate round by round.");
  const resultsWrap = el("div", { class: "stack", hidden: true });

  const noteBanner = el("div", { class: "alert", hidden: true });
  const summaryStats = el("div", { class: "stats-row" });
  const roundLabel = el("span", { class: "panel-title" }, "Round 0");
  const roundDiffBadge = el("span", { class: "badge badge-amber" }, "0 bits changed");
  const roundProgressFill = el("div", { class: "round-bar-fill", style: "width:0%" });
  const roundSlider = el("input", { type: "range", min: "0", max: "0", value: "0", "aria-label": "Round scrubber" });
  const playBtn = el("button", { type: "button", class: "btn-sm" }, "Play");
  const stepBtn = el("button", { type: "button", class: "btn-sm" }, "Step");
  const skipBtn = el("button", { type: "button", class: "btn-sm btn-ghost" }, "Final round");

  const gridA = el("div", { class: "bit-grid" });
  const gridB = el("div", { class: "bit-grid" });
  const finalA = el("div", { class: "output-box", dir: "ltr" });
  const finalB = el("div", { class: "output-box", dir: "ltr" });

  function expectedInputBits() {
    const algo = algoSel.value;
    if (targetSel.value === "key") {
      if (algo === "des") return 64;
      const kb = utf8ByteLength(keyInput.value);
      return [16, 24, 32].includes(kb) ? kb * 8 : 128;
    }
    if (algo === "des") return 64;
    if (algo === "aes") return 128;
    const b = Math.min(55, Math.max(1, utf8ByteLength(textInput.value)));
    return b * 8;
  }

  function rebuildBitSelector() {
    const total = expectedInputBits();
    if (selectedBit >= total) selectedBit = 0;
    clear(bitSelectorGrid);
    bitSelectorGrid.className = total >= 128 ? "bit-selector cols-16" : "bit-selector";
    const isDesKey = algoSel.value === "des" && targetSel.value === "key";

    for (let i = 0; i < total; i++) {
      const parity = isDesKey && i % 8 === 7;
      const btn = el("button", {
        type: "button",
        class: "bit-btn" + (parity ? " parity" : "") + (i === selectedBit ? " selected" : ""),
        title: parity ? `Bit ${i} (DES parity bit — ignored by key schedule)` : `Flip bit ${i}`,
        onClick: () => {
          selectedBit = i;
          rebuildBitSelector();
        },
      }, String(i));
      bitSelectorGrid.append(btn);
    }
    bitCountHint.textContent = isDesKey && selectedBit % 8 === 7
      ? `Bit ${selectedBit} (DES parity)`
      : `Bit ${selectedBit} of 0..${total - 1}`;
  }

  function syncAlgorithmFields() {
    const algo = algoSel.value;
    const isSha = algo === "sha256";
    keyWrap.hidden = isSha;
    if (isSha) {
      targetSel.value = "plaintext";
      targetSel.disabled = true;
    } else {
      targetSel.disabled = false;
    }
    if (algo === "des" && utf8ByteLength(keyInput.value) !== 8) {
      keyInput.value = "12345678";
    } else if (algo === "aes" && ![16, 24, 32].includes(utf8ByteLength(keyInput.value))) {
      keyInput.value = "0123456789abcdef";
    }
    rebuildBitSelector();
  }

  function stopPlayback() {
    if (playTimer) { clearInterval(playTimer); playTimer = null; }
    playBtn.textContent = "Play";
  }

  function renderBitPair(containerA, containerB, hexA, hexB) {
    clear(containerA);
    clear(containerB);
    const bitsA = hexToBits(hexA);
    const bitsB = hexToBits(hexB);
    for (let i = 0; i < bitsA.length; i++) {
      const diff = bitsA[i] !== bitsB[i];
      const clsA = "bit-cell" + (bitsA[i] ? " one" : "") + (diff ? " diff" : "");
      const clsB = "bit-cell" + (bitsB[i] ? " one" : "") + (diff ? " diff" : "");
      containerA.append(el("span", { class: clsA }, String(bitsA[i])));
      containerB.append(el("span", { class: clsB }, String(bitsB[i])));
    }
  }

  function showRound(idx) {
    if (!currentData) return;
    roundIdx = Math.max(0, Math.min(idx, currentData.rounds.length - 1));
    const r = currentData.rounds[roundIdx];
    const totalBits = currentData.total;
    const pct = totalBits ? ((100 * r.changed) / totalBits).toFixed(1) : "0.0";
    roundLabel.textContent = roundIdx === 0 ? "Initial State (Round 0)" : `Round ${r.round} of ${currentData.rounds.length - 1}`;
    roundDiffBadge.textContent = `${r.changed} / ${totalBits} bits (${pct}%)`;
    roundDiffBadge.className = r.changed === 0 ? "badge" : "badge badge-amber";
    roundProgressFill.style.width = `${pct}%`;
    roundSlider.value = String(roundIdx);
    renderBitPair(gridA, gridB, r.a, r.b);
  }

  function togglePlay() {
    if (playTimer) { stopPlayback(); return; }
    if (!currentData) return;
    if (roundIdx >= currentData.rounds.length - 1) roundIdx = 0;
    playBtn.textContent = "Pause";
    const intervalMs = currentData.rounds.length > 24 ? 75 : 170;
    playTimer = setInterval(() => {
      if (roundIdx >= currentData.rounds.length - 1) { stopPlayback(); return; }
      showRound(roundIdx + 1);
    }, intervalMs);
  }

  playBtn.addEventListener("click", togglePlay);
  stepBtn.addEventListener("click", () => { stopPlayback(); showRound(roundIdx + 1); });
  skipBtn.addEventListener("click", () => {
    stopPlayback();
    if (currentData) showRound(currentData.rounds.length - 1);
  });
  roundSlider.addEventListener("input", () => {
    stopPlayback();
    showRound(Number(roundSlider.value));
  });

  algoSel.addEventListener("change", syncAlgorithmFields);
  targetSel.addEventListener("change", rebuildBitSelector);
  keyInput.addEventListener("input", rebuildBitSelector);
  textInput.addEventListener("input", () => {
    if (algoSel.value === "sha256") rebuildBitSelector();
  });

  async function runDemo() {
    showError(errBox, null);
    stopPlayback();
    runBtn.disabled = true;
    runBtn.textContent = "Tracing...";
    try {
      const data = await apiPostJson("/api/demos/avalanche", {
        algorithm: algoSel.value,
        target: targetSel.value,
        bit: selectedBit,
        text: textInput.value,
        key: keyInput.value,
      });
      currentData = data;
      emptyBox.hidden = true;
      resultsWrap.hidden = false;

      if (data.note) {
        noteBanner.hidden = false;
        noteBanner.className = data.parity_bit ? "alert alert-warn" : "alert alert-info";
        noteBanner.textContent = data.note;
      } else {
        noteBanner.hidden = true;
      }

      clear(summaryStats);
      for (const [k, v, cls] of [
        ["Changed Bits", `${data.changed} / ${data.total}`, data.changed ? "crimson" : ""],
        ["Avalanche %", `${data.percent}%`, data.changed ? "amber" : ""],
        ["Rounds", String(data.rounds.length - 1), "cyan"],
        ["Flipped Bit", `#${data.bit} (${data.target})`, ""],
      ]) {
        summaryStats.append(el("div", { class: "stat-cell" }, [
          el("div", { class: "stat-label" }, k),
          el("div", { class: `stat-val ${cls}` }, v),
        ]));
      }

      finalA.textContent = data.output_a;
      finalB.textContent = data.output_b;
      roundSlider.max = String(data.rounds.length - 1);

      if (prefersReducedMotion()) {
        showRound(data.rounds.length - 1);
      } else {
        showRound(0);
        togglePlay();
      }
    } catch (e) {
      showError(errBox, e);
    } finally {
      runBtn.disabled = false;
      runBtn.textContent = "Run Avalanche Trace";
    }
  }

  runBtn.addEventListener("click", runDemo);
  syncAlgorithmFields();

  headerEl.append(
    el("div", { class: "tool-title-block" }, [
      el("div", { class: "tool-kicker" }, "Demos // Diffusion & Confusion"),
      el("h1", { class: "tool-title" }, "Avalanche Effect"),
      el("p", { class: "tool-desc" }, "Flips a single bit in the input block or key and tracks how the difference spreads round by round in DES, AES, and SHA-256."),
    ]),
    el("div", { class: "tool-actions" }, [
      el("button", {
        type: "button",
        onClick: () => {
          algoSel.value = "aes";
          targetSel.value = "plaintext";
          textInput.value = "Avalanche effect";
          keyInput.value = "0123456789abcdef";
          selectedBit = 0;
          syncAlgorithmFields();
          showError(errBox, null);
        },
      }, "Load AES example"),
      el("button", {
        type: "button",
        class: "btn-sm btn-ghost",
        onClick: () => {
          algoSel.value = "des";
          targetSel.value = "key";
          textInput.value = "Hi DES!";
          keyInput.value = "12345678";
          selectedBit = 7;
          syncAlgorithmFields();
          showError(errBox, null);
        },
      }, "DES parity bit demo"),
    ])
  );

  resultsWrap.append(
    noteBanner,
    summaryStats,
    el("div", { class: "panel stack" }, [
      el("div", { class: "panel-head" }, [
        roundLabel,
        el("div", { class: "row" }, [roundDiffBadge, playBtn, stepBtn, skipBtn]),
      ]),
      roundSlider,
      el("div", { class: "round-bar" }, [roundProgressFill]),
      el("div", { class: "grid-2" }, [
        el("div", { class: "stack" }, [el("span", { class: "field-label" }, "Original Run State"), gridA]),
        el("div", { class: "stack" }, [el("span", { class: "field-label" }, "1-Bit Flipped Run State"), gridB]),
      ]),
    ]),
    el("div", { class: "panel stack" }, [
      el("div", { class: "panel-head" }, [
        el("span", { class: "panel-title" }, "Final Outputs (Hex)"),
      ]),
      el("div", { class: "grid-2" }, [
        el("div", { class: "field" }, [el("label", {}, "Original Output"), finalA]),
        el("div", { class: "field" }, [el("label", {}, "Flipped Output"), finalB]),
      ]),
    ])
  );

  bodyEl.append(
    el("div", { class: "panel stack" }, [
      el("div", { class: "grid-2" }, [
        el("div", { class: "field" }, [el("label", { for: "avAlgo" }, "Algorithm"), algoSel]),
        el("div", { class: "field" }, [el("label", { for: "avTarget" }, "Flip Bit In"), targetSel]),
      ]),
      el("div", { class: "grid-2" }, [
        el("div", { class: "field" }, [el("label", { for: "avText" }, "Input Text"), textInput]),
        keyWrap,
      ]),
      el("div", { class: "field" }, [
        el("div", { class: "row", style: "justify-content:space-between;margin-bottom:6px" }, [
          el("label", { style: "margin:0" }, "Choose Bit to Flip (DES parity bits marked P)"),
          bitCountHint,
        ]),
        bitSelectorGrid,
      ]),
      el("div", { class: "row" }, [runBtn]),
      errBox,
    ]),
    emptyBox,
    resultsWrap
  );
}

export function renderEcbDemo(headerEl, bodyEl, handoff) {
  const keyInput = el("input", { id: "ecbKey", type: "text", dir: "ltr", value: handoff?.key || "YELLOW SUBMARINE" });
  const sizeSel = el("select", { id: "ecbSize" }, [
    el("option", { value: "64" }, "64 px (fast)"),
    el("option", { value: "96", selected: true }, "96 px (balanced)"),
    el("option", { value: "128" }, "128 px (detailed)"),
  ]);
  const fileInput = el("input", { id: "ecbFile", type: "file", accept: "image/png,image/bmp,image/jpeg" });
  const clearFileBtn = el("button", { type: "button", class: "btn-sm btn-ghost" }, "Use built-in sample");
  clearFileBtn.addEventListener("click", () => { fileInput.value = ""; });

  const imgErr = el("div", { hidden: true });
  const imgBtn = el("button", { type: "button", class: "btn-primary" }, "Encrypt Image (ECB vs CBC)");
  const imgResults = el("div", { class: "stack", hidden: true });
  const imgStats = el("div", { class: "stats-row" });
  const imgGrid = el("div", { class: "grid-3" });

  // Text mode
  const textArea = el("textarea", {
    id: "ecbText",
    dir: "auto",
    placeholder: "Enter repeated 16-byte blocks to inspect ECB leakage...",
  }, "YELLOW SUBMARINEYELLOW SUBMARINEYELLOW SUBMARINE0123456789abcdef");
  const txtErr = el("div", { hidden: true });
  const txtBtn = el("button", { type: "button", class: "btn-cyan" }, "Compare Text Blocks");
  const txtResults = el("div", { class: "stack", hidden: true });
  const txtGrid = el("div", { class: "grid-3" });

  async function runImageDemo() {
    showError(imgErr, null);
    imgBtn.disabled = true;
    imgBtn.textContent = "Encrypting pixels...";
    try {
      const fd = new FormData();
      if (fileInput.files && fileInput.files[0]) {
        validateUploadFile(fileInput.files[0]);
        fd.append("file", fileInput.files[0]);
      }
      fd.append("key", keyInput.value);
      fd.append("size", sizeSel.value);
      const data = await apiPostForm("/api/demos/ecb/image", fd);

      imgResults.hidden = false;
      clear(imgStats);
      for (const [k, v, cls] of [
        ["Dimensions", `${data.width} x ${data.height}`, ""],
        ["16-byte Blocks", String(data.blocks), ""],
        ["Distinct Plain Blocks", String(data.distinct_plain), ""],
        ["Distinct ECB Blocks", String(data.distinct_ecb), "crimson"],
        ["Distinct CBC Blocks", String(data.distinct_cbc), "green"],
        ["Elapsed", `${data.seconds}s`, "cyan"],
      ]) {
        imgStats.append(el("div", { class: "stat-cell" }, [
          el("div", { class: "stat-label" }, k),
          el("div", { class: `stat-val ${cls}` }, v),
        ]));
      }

      clear(imgGrid);
      for (const [title, src, badgeText, badgeCls] of [
        ["Original", data.original, data.source.toUpperCase(), "badge"],
        ["AES-ECB (Pattern Leaks)", data.ecb, `${data.distinct_ecb} unique`, "badge badge-crimson"],
        ["AES-CBC (Random IV)", data.cbc, `${data.distinct_cbc} unique`, "badge badge-green"],
      ]) {
        imgGrid.append(
          el("div", { class: "img-stage" }, [
            el("div", { class: "row", style: "width:100%;justify-content:space-between" }, [
              el("span", { class: "panel-title" }, title),
              el("span", { class: badgeCls }, badgeText),
            ]),
            el("img", { src, alt: `${title} image` }),
          ])
        );
      }
    } catch (e) {
      showError(imgErr, e);
    } finally {
      imgBtn.disabled = false;
      imgBtn.textContent = "Encrypt Image (ECB vs CBC)";
    }
  }

  async function runTextDemo() {
    showError(txtErr, null);
    txtBtn.disabled = true;
    try {
      const data = await apiPostJson("/api/demos/ecb/text", { text: textArea.value, key: keyInput.value });
      txtResults.hidden = false;
      clear(txtGrid);

      function buildCol(title, items, groups, isPlain) {
        const list = el("div", { class: "block-list" });
        items.forEach((item, idx) => {
          const g = groups[idx];
          const cls = g > 0 ? `block-chip rep-${((g - 1) % 5) + 1}` : "block-chip";
          const label = isPlain ? `${item.text} (${item.hex.slice(0, 8)}…)` : item;
          list.append(el("div", { class: cls }, [
            el("span", {}, label),
            g > 0 ? el("span", { class: "badge" }, `REP #${g}`) : null,
          ]));
        });
        return el("div", { class: "panel stack" }, [
          el("div", { class: "panel-head" }, [el("span", { class: "panel-title" }, title)]),
          list,
        ]);
      }

      txtGrid.append(
        buildCol("Plaintext Blocks (16B)", data.plain, data.plain_groups, true),
        buildCol("AES-ECB Blocks", data.ecb, data.ecb_groups, false),
        buildCol("AES-CBC Blocks", data.cbc, data.cbc_groups, false)
      );
    } catch (e) {
      showError(txtErr, e);
    } finally {
      txtBtn.disabled = false;
    }
  }

  imgBtn.addEventListener("click", runImageDemo);
  txtBtn.addEventListener("click", runTextDemo);

  headerEl.append(
    el("div", { class: "tool-title-block" }, [
      el("div", { class: "tool-kicker" }, "Demos // Block Cipher Modes"),
      el("h1", { class: "tool-title" }, "ECB vs CBC Mode"),
      el("p", { class: "tool-desc" }, "Demonstrates why Electronic Codebook (ECB) leaks structure across identical 16-byte blocks while Cipher Block Chaining (CBC) hides patterns."),
    ]),
    el("div", { class: "tool-actions" }, [
      el("button", {
        type: "button",
        onClick: () => {
          keyInput.value = "YELLOW SUBMARINE";
          fileInput.value = "";
          textArea.value = "YELLOW SUBMARINEYELLOW SUBMARINEYELLOW SUBMARINE0123456789abcdef";
          runImageDemo();
          runTextDemo();
        },
      }, "Load & run example"),
    ])
  );

  imgResults.append(imgStats, imgGrid);
  txtResults.append(txtGrid);

  bodyEl.append(
    el("div", { class: "panel stack" }, [
      el("div", { class: "panel-head" }, [
        el("span", { class: "panel-title" }, "1. Visual Image Encryption (AES-ECB vs AES-CBC)"),
        el("span", { class: "badge" }, "PURE PYTHON AES"),
      ]),
      el("div", { class: "grid-2" }, [
        el("div", { class: "field" }, [el("label", { for: "ecbKey" }, "AES Key (16 / 24 / 32 chars)"), keyInput]),
        el("div", { class: "field" }, [el("label", { for: "ecbSize" }, "Downscale Size"), sizeSel]),
      ]),
      el("div", { class: "file-drop" }, [
        el("div", { class: "field", style: "flex:1" }, [
          el("label", { for: "ecbFile" }, "Upload PNG / BMP / JPG (optional — defaults to built-in padlock)"),
          fileInput,
        ]),
        clearFileBtn,
      ]),
      el("div", { class: "row" }, [imgBtn]),
      imgErr,
      imgResults,
    ]),
    el("div", { class: "panel stack" }, [
      el("div", { class: "panel-head" }, [
        el("span", { class: "panel-title" }, "2. Text Block Repetition View"),
      ]),
      el("div", { class: "field" }, [
        el("label", { for: "ecbText" }, "Text Payload"),
        textArea,
      ]),
      el("div", { class: "row" }, [txtBtn]),
      txtErr,
      txtResults,
    ])
  );
}

export function renderSignature(headerEl, bodyEl, handoff) {
  const pubInput = el("input", { id: "sigPub", type: "text", dir: "ltr", placeholder: "e,n  e.g. 7,3233" });
  const prvInput = el("input", { id: "sigPrv", type: "text", dir: "ltr", placeholder: "d,n  e.g. 1783,3233" });
  const msgInput = el("textarea", {
    id: "sigMsg",
    dir: "auto",
    placeholder: "Message to hash with SHA-256 and sign...",
  }, "Pay Maria 100 credits on Tuesday.");
  const sigInput = el("textarea", {
    id: "sigVal",
    dir: "ltr",
    rows: "2",
    style: "min-height:60px",
    placeholder: "Signed chunk integers appear here (or paste to verify)...",
  });

  if (handoff) {
    if (handoff.publicKey) pubInput.value = handoff.publicKey;
    if (handoff.privateKey) prvInput.value = handoff.privateKey;
    if (handoff.message) msgInput.value = handoff.message;
  }

  const keyInfo = el("span", { class: "badge" }, "NO KEYS GENERATED YET");
  const errBox = el("div", { hidden: true });
  const signBtn = el("button", { type: "button", class: "btn-primary" }, "Sign Message");
  const verifyBtn = el("button", { type: "button", class: "btn-cyan" }, "Verify Signature");
  const tamperMsgBtn = el("button", { type: "button", class: "btn-sm btn-danger" }, "Tamper message");
  const tamperSigBtn = el("button", { type: "button", class: "btn-sm btn-danger" }, "Tamper signature");

  const signResult = el("div", { class: "stack", hidden: true });
  const digestBox = el("div", { class: "output-box", dir: "ltr" });
  const verifyResult = el("div", { class: "stack", hidden: true });
  const verifyBanner = el("div", { class: "alert" });
  const verifyTableBody = el("tbody");

  async function genKeys() {
    showError(errBox, null);
    try {
      const k = await apiGet("/api/rsa/keygen");
      pubInput.value = k.public;
      prvInput.value = k.private;
      keyInfo.textContent = `p=${k.p}, q=${k.q}, n=${k.n}`;
      keyInfo.className = "badge badge-green";
    } catch (e) {
      showError(errBox, e);
    }
  }

  async function signMessage() {
    showError(errBox, null);
    signBtn.disabled = true;
    try {
      const data = await apiPostJson("/api/demos/signature/sign", {
        message: msgInput.value,
        private_key: prvInput.value,
      });
      sigInput.value = data.signature;
      digestBox.textContent = `SHA-256: ${data.digest}  (${data.chunks.length} chunks x ${data.chunk_bytes} byte(s) < n)`;
      signResult.hidden = false;
      verifyResult.hidden = true;
    } catch (e) {
      showError(errBox, e);
    } finally {
      signBtn.disabled = false;
    }
  }

  async function verifySignature() {
    showError(errBox, null);
    verifyBtn.disabled = true;
    try {
      const data = await apiPostJson("/api/demos/signature/verify", {
        message: msgInput.value,
        signature: sigInput.value,
        public_key: pubInput.value,
      });
      verifyResult.hidden = false;
      verifyBanner.className = data.valid ? "alert alert-ok" : "alert alert-error";
      verifyBanner.textContent = data.valid
        ? `VALID SIGNATURE — All ${data.chunks.length} SHA-256 digest chunks match.`
        : `VERIFICATION FAILED — ${data.reason}`;

      clear(verifyTableBody);
      data.chunks.forEach((c, idx) => {
        verifyTableBody.append(el("tr", { class: c.match ? "row-ok" : "row-bad" }, [
          el("td", {}, String(idx + 1)),
          el("td", {}, c.expected),
          el("td", {}, c.recovered ?? "(out of range)"),
          el("td", {}, c.match ? "MATCH" : "MISMATCH"),
        ]));
      });
    } catch (e) {
      showError(errBox, e);
    } finally {
      verifyBtn.disabled = false;
    }
  }

  signBtn.addEventListener("click", signMessage);
  verifyBtn.addEventListener("click", verifySignature);
  tamperMsgBtn.addEventListener("click", () => {
    msgInput.value = msgInput.value.includes("100")
      ? msgInput.value.replace("100", "900")
      : msgInput.value + "!";
    verifySignature();
  });
  tamperSigBtn.addEventListener("click", () => {
    const parts = sigInput.value.trim().split(/\s+/).filter(Boolean);
    if (!parts.length) return;
    parts[0] = String((Number(parts[0]) || 0) + 1);
    sigInput.value = parts.join(" ");
    verifySignature();
  });

  headerEl.append(
    el("div", { class: "tool-title-block" }, [
      el("div", { class: "tool-kicker" }, "Demos // Authentication & Integrity"),
      el("h1", { class: "tool-title" }, "Digital Signature"),
      el("p", { class: "tool-desc" }, "Hashes the message with SHA-256, signs the full digest in chunks below n using the RSA private key, and verifies with the public key."),
    ]),
    el("div", { class: "tool-actions" }, [
      el("button", {
        type: "button",
        onClick: async () => {
          await genKeys();
          msgInput.value = "Pay Maria 100 credits on Tuesday.";
          await signMessage();
        },
      }, "Load & sign example"),
      el("button", {
        type: "button",
        class: "btn-sm btn-cyan",
        onClick: () => {
          if (pubInput.value.trim()) sendToTool("break-rsa", { publicKey: pubInput.value.trim() });
        },
      }, "Break public key ->"),
    ])
  );

  signResult.append(
    el("div", { class: "panel stack" }, [
      el("div", { class: "panel-head" }, [
        el("span", { class: "panel-title" }, "Message Digest (SHA-256)"),
        makeCopyButton(() => sigInput.value, "Copy signature"),
      ]),
      digestBox,
    ])
  );

  verifyResult.append(
    verifyBanner,
    el("div", { class: "panel stack" }, [
      el("div", { class: "panel-head" }, [el("span", { class: "panel-title" }, "Chunk-by-Chunk Verification")]),
      el("div", { class: "table-wrap", style: "max-height:260px" }, [
        el("table", { class: "data-table" }, [
          el("thead", {}, el("tr", {}, [
            el("th", {}, "Chunk"),
            el("th", {}, "Expected Hash Bytes"),
            el("th", {}, "Recovered (s^e mod n)"),
            el("th", {}, "Status"),
          ])),
          verifyTableBody,
        ]),
      ]),
    ])
  );

  bodyEl.append(
    el("div", { class: "alert alert-info" },
      "Teaching scheme notice: Because this educational RSA uses small moduli (n < 2^256), the full 256-bit SHA-256 digest is split into chunks smaller than n rather than truncated or reduced mod n. Real-world signatures use large moduli and standardized padding such as RSA-PSS."),
    el("div", { class: "panel stack" }, [
      el("div", { class: "panel-head" }, [
        el("span", { class: "panel-title" }, "Step 1: RSA Keypair"),
        el("div", { class: "row" }, [
          keyInfo,
          el("button", { type: "button", class: "btn-sm", onClick: genKeys }, "Generate keys"),
        ]),
      ]),
      el("div", { class: "grid-2" }, [
        el("div", { class: "field" }, [el("label", { for: "sigPrv" }, "Private Key (d,n) — Signing"), prvInput]),
        el("div", { class: "field" }, [el("label", { for: "sigPub" }, "Public Key (e,n) — Verifying"), pubInput]),
      ]),
    ]),
    el("div", { class: "panel stack" }, [
      el("div", { class: "field" }, [el("label", { for: "sigMsg" }, "Step 2: Message"), msgInput]),
      el("div", { class: "field" }, [el("label", { for: "sigVal" }, "Step 3: Signature"), sigInput]),
      el("div", { class: "row" }, [signBtn, verifyBtn, tamperMsgBtn, tamperSigBtn]),
      errBox,
    ]),
    signResult,
    verifyResult
  );
}
