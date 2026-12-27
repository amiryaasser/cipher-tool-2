// Attacks group: Break Caesar and Break RSA.
import { apiGet, apiPostJson, clear, el, makeCopyButton, prefersReducedMotion, showError } from "./api.js";
import { sendToTool } from "./state.js";

const LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ".split("");

export function renderBreakCaesar(headerEl, bodyEl, handoff, onCleanup) {
  let sweepTimer = null;
  let currentData = null;
  let selectedShift = null;
  let sortMode = "rank"; // "rank" | "shift"

  onCleanup(() => {
    if (sweepTimer) clearInterval(sweepTimer);
  });

  const textArea = el("textarea", {
    id: "bcText",
    dir: "auto",
    placeholder: "Paste Caesar-encrypted English text here...",
  });
  if (handoff?.text) textArea.value = handoff.text;

  const errBox = el("div", { hidden: true });
  const runBtn = el("button", { type: "button", class: "btn-primary" }, "Break Cipher");
  const skipBtn = el("button", { type: "button", class: "btn-sm btn-ghost", hidden: true }, "Skip sweep");
  const sweepStatus = el("span", { class: "badge" }, "IDLE");

  const resultsWrap = el("div", { class: "stack", hidden: true });
  const emptyBox = el("div", { class: "empty-state" }, "Enter ciphertext above or load an example to test all 26 shifts.");

  const summaryBanner = el("div", { class: "alert" });
  const bestBox = el("div", { class: "output-box", dir: "auto" });
  const bestMeta = el("div", { class: "stats-row" });
  const chartContainer = el("div", { class: "freq-chart", role: "img", "aria-label": "Letter frequency comparison chart" });
  const chartTitle = el("span", { class: "panel-title" }, "Letter Frequency vs Standard English");
  const tableBody = el("tbody");
  const sortBtn = el("button", { type: "button", class: "btn-sm" }, "Order: Ranked");
  const openCaesarBtn = el("button", { type: "button", class: "btn-sm btn-cyan" }, "Open in Caesar ->");

  function renderChart(english, candFreq, shiftNum) {
    clear(chartContainer);
    chartTitle.textContent = `Letter Frequency: Shift ${shiftNum} vs English`;
    const maxVal = Math.max(14, ...english, ...candFreq);
    for (let i = 0; i < 26; i++) {
      const eH = Math.max(1, Math.round((english[i] / maxVal) * 100));
      const cH = Math.max(1, Math.round((candFreq[i] / maxVal) * 100));
      chartContainer.append(
        el("div", {
          class: "freq-col",
          title: `${LETTERS[i]}: Candidate ${candFreq[i]}% | English ${english[i]}%`,
        }, [
          el("div", { class: "freq-bars" }, [
            el("div", { class: "freq-bar-eng", style: `height:${eH}%` }),
            el("div", { class: "freq-bar-cand", style: `height:${cH}%` }),
          ]),
          el("span", { class: "freq-lbl" }, LETTERS[i]),
        ])
      );
    }
  }

  function selectCandidate(shift) {
    if (!currentData) return;
    selectedShift = shift;
    const cand = currentData.candidates[shift];
    bestBox.textContent = cand.text;
    renderChart(currentData.english, cand.freq, shift);
    for (const tr of tableBody.querySelectorAll("tr")) {
      const s = Number(tr.dataset.shift);
      tr.classList.toggle("row-best", s === currentData.best);
      tr.classList.toggle("row-testing", s === shift && s !== currentData.best);
    }
    openCaesarBtn.onclick = () => sendToTool("caesar", { text: cand.text, key: String(shift) });
  }

  function renderTable(data) {
    clear(tableBody);
    const order = sortMode === "rank" ? data.ranking : data.candidates.map((c) => c.shift);
    for (const s of order) {
      const c = data.candidates[s];
      const rankPos = data.ranking.indexOf(s) + 1;
      const tr = el("tr", {
        class: "clickable" + (s === data.best ? " row-best" : ""),
        dataset: { shift: String(s) },
        tabIndex: "0",
        onClick: () => selectCandidate(s),
        onKeydown: (e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            selectCandidate(s);
          }
        },
      }, [
        el("td", {}, `#${rankPos}`),
        el("td", {}, String(c.shift)),
        el("td", {}, String(c.score)),
        el("td", {}, String(c.chi2)),
        el("td", {}, `${Math.round(c.words * 100)}%`),
        el("td", { class: "bidi", dir: "auto" }, c.text.slice(0, 90) + (c.text.length > 90 ? "…" : "")),
      ]);
      tableBody.append(tr);
    }
  }

  function finishSweep(data) {
    if (sweepTimer) { clearInterval(sweepTimer); sweepTimer = null; }
    skipBtn.hidden = true;
    sweepStatus.textContent = `BEST SHIFT: ${data.best}`;
    sweepStatus.className = data.confidence === "high"
      ? "badge badge-green"
      : data.confidence === "medium"
        ? "badge badge-amber"
        : "badge badge-crimson";
    selectCandidate(data.best);
  }

  function startSweep(data) {
    if (sweepTimer) { clearInterval(sweepTimer); sweepTimer = null; }
    if (prefersReducedMotion()) {
      finishSweep(data);
      return;
    }
    let idx = 0;
    skipBtn.hidden = false;
    skipBtn.onclick = () => finishSweep(data);
    sweepTimer = setInterval(() => {
      if (idx >= 26) {
        finishSweep(data);
        return;
      }
      const c = data.candidates[idx];
      sweepStatus.textContent = `TESTING SHIFT ${c.shift}/25 (SCORE ${c.score})`;
      sweepStatus.className = "badge badge-cyan";
      bestBox.textContent = c.text;
      renderChart(data.english, c.freq, c.shift);
      for (const tr of tableBody.querySelectorAll("tr")) {
        tr.classList.toggle("row-testing", Number(tr.dataset.shift) === c.shift);
      }
      idx++;
    }, 45);
  }

  sortBtn.addEventListener("click", () => {
    if (!currentData) return;
    sortMode = sortMode === "rank" ? "shift" : "rank";
    sortBtn.textContent = sortMode === "rank" ? "Order: Ranked" : "Order: Shift 0-25";
    renderTable(currentData);
    if (selectedShift !== null) selectCandidate(selectedShift);
  });

  async function runAttack() {
    showError(errBox, null);
    if (sweepTimer) { clearInterval(sweepTimer); sweepTimer = null; }
    runBtn.disabled = true;
    sweepStatus.textContent = "SCORING 26 SHIFTS";
    sweepStatus.className = "badge badge-amber";
    try {
      const data = await apiPostJson("/api/attacks/caesar", { text: textArea.value });
      currentData = data;
      emptyBox.hidden = true;
      resultsWrap.hidden = false;

      const confClass = data.confidence === "high"
        ? "alert alert-ok"
        : data.confidence === "medium"
          ? "alert alert-warn"
          : "alert alert-error";
      summaryBanner.className = confClass;
      summaryBanner.textContent = `Confidence: ${data.confidence.toUpperCase()} — ${data.note}`;

      const best = data.candidates[data.best];
      clear(bestMeta);
      for (const [k, v, cls] of [
        ["Best Shift", String(data.best), "amber"],
        ["Letters Analyzed", String(data.letters), ""],
        ["Chi-Squared", String(best.chi2), "cyan"],
        ["Common Words", `${Math.round(best.words * 100)}%`, ""],
      ]) {
        bestMeta.append(el("div", { class: "stat-cell" }, [
          el("div", { class: "stat-label" }, k),
          el("div", { class: `stat-val ${cls}` }, v),
        ]));
      }

      renderTable(data);
      startSweep(data);
    } catch (e) {
      sweepStatus.textContent = "ERROR";
      sweepStatus.className = "badge badge-crimson";
      showError(errBox, e);
    } finally {
      runBtn.disabled = false;
    }
  }

  runBtn.addEventListener("click", runAttack);

  headerEl.append(
    el("div", { class: "tool-title-block" }, [
      el("div", { class: "tool-kicker" }, "Attacks // Frequency Analysis"),
      el("h1", { class: "tool-title" }, "Break Caesar"),
      el("p", { class: "tool-desc" }, "Tests all 26 shifts, scores letter distributions against English with chi-squared plus common words, and warns when input is too short or non-English."),
    ]),
    el("div", { class: "tool-actions" }, [
      el("button", {
        type: "button",
        onClick: () => {
          textArea.value = "Pa dhz aol ilza vm aptlz, pa dhz aol dvyza vm aptlz, pa dhz aol hnl vm dpzkvt, pa dhz aol hnl vm mvvsprozuzz.";
          showError(errBox, null);
        },
      }, "Load example"),
      el("button", {
        type: "button",
        class: "btn-sm btn-ghost",
        onClick: () => {
          textArea.value = "Khoor";
          showError(errBox, null);
        },
      }, "Short text example"),
    ])
  );

  resultsWrap.append(
    summaryBanner,
    bestMeta,
    el("div", { class: "panel stack" }, [
      el("div", { class: "panel-head" }, [
        el("span", { class: "panel-title" }, "Selected Plaintext Candidate"),
        el("div", { class: "row" }, [
          sweepStatus,
          skipBtn,
          makeCopyButton(() => bestBox.textContent, "Copy"),
          openCaesarBtn,
        ]),
      ]),
      bestBox,
    ]),
    el("div", { class: "panel stack" }, [
      el("div", { class: "panel-head" }, [
        chartTitle,
        el("div", { class: "chart-legend" }, [
          el("span", {}, [el("span", { class: "legend-dot", style: "background:#f5a623" }), "Candidate %"]),
          el("span", {}, [el("span", { class: "legend-dot", style: "background:#3b4754" }), "Standard English %"]),
        ]),
      ]),
      chartContainer,
    ]),
    el("div", { class: "panel stack" }, [
      el("div", { class: "panel-head" }, [
        el("span", { class: "panel-title" }, "All 26 Candidates (click any row to inspect)"),
        sortBtn,
      ]),
      el("div", { class: "table-wrap", style: "max-height:320px" }, [
        el("table", { class: "data-table" }, [
          el("thead", {}, el("tr", {}, [
            el("th", {}, "Rank"),
            el("th", {}, "Shift"),
            el("th", {}, "Score"),
            el("th", {}, "Chi²"),
            el("th", {}, "Words"),
            el("th", {}, "Preview"),
          ])),
          tableBody,
        ]),
      ]),
    ])
  );

  bodyEl.append(
    el("div", { class: "panel stack" }, [
      el("div", { class: "field" }, [
        el("label", { for: "bcText" }, "Caesar Ciphertext"),
        textArea,
      ]),
      el("div", { class: "row" }, [runBtn]),
      errBox,
    ]),
    emptyBox,
    resultsWrap
  );
}

export function renderBreakRsa(headerEl, bodyEl, handoff, onCleanup) {
  let traceTimer = null;
  let traceRows = [];
  let traceIdx = 0;

  onCleanup(() => {
    if (traceTimer) clearInterval(traceTimer);
  });

  const pubInput = el("input", { id: "brPub", type: "text", dir: "ltr", placeholder: "e,n  e.g. 11,100890919" });
  const ctInput = el("textarea", {
    id: "brCt",
    dir: "ltr",
    rows: "2",
    style: "min-height:54px",
    placeholder: "Optional ciphertext (space-separated integers)...",
  });
  const trialChk = el("input", { id: "brTrial", type: "checkbox", checked: true });

  if (handoff) {
    if (handoff.publicKey) pubInput.value = handoff.publicKey;
    if (handoff.ciphertext) ctInput.value = handoff.ciphertext;
  }

  const errBox = el("div", { hidden: true });
  const runBtn = el("button", { type: "button", class: "btn-primary" }, "Factor n & Recover Key");
  const emptyBox = el("div", { class: "empty-state" }, "Enter a public key (e,n) to factor n with Pollard's rho (Brent's variant).");
  const resultsWrap = el("div", { class: "stack", hidden: true });

  const factorNotice = el("div", { class: "alert" });
  const keyStats = el("div", { class: "stats-row" });
  const compareGrid = el("div", { class: "grid-2" });
  const plainPanel = el("div", { class: "panel stack", hidden: true });
  const plainBox = el("div", { class: "output-box", dir: "auto" });
  const decryptBtn = el("button", { type: "button", class: "btn-sm btn-cyan" }, "Open in RSA ->");

  // Trace playback controls
  const traceBody = el("tbody");
  const traceProgress = el("span", { class: "badge" }, "0 / 0");
  const playBtn = el("button", { type: "button", class: "btn-sm" }, "Play trace");
  const stepBtn = el("button", { type: "button", class: "btn-sm" }, "Step");
  const skipBtn = el("button", { type: "button", class: "btn-sm btn-ghost" }, "Show all");

  function stopTrace() {
    if (traceTimer) { clearInterval(traceTimer); traceTimer = null; }
    playBtn.textContent = "Play trace";
  }

  function renderTraceUpTo(limit) {
    clear(traceBody);
    const slice = traceRows.slice(0, limit);
    for (let i = 0; i < slice.length; i++) {
      const r = slice[i];
      const found = r.gcd !== "1";
      const tr = el("tr", { class: found ? "row-ok" : i === slice.length - 1 ? "row-testing" : "" }, [
        el("td", {}, String(i + 1)),
        el("td", {}, String(r.c)),
        el("td", {}, String(r.r)),
        el("td", {}, String(r.iterations)),
        el("td", {}, String(r.x)),
        el("td", {}, String(r.y)),
        el("td", {}, found ? `gcd = ${r.gcd}` : "1"),
      ]);
      traceBody.append(tr);
    }
    traceProgress.textContent = `${slice.length} / ${traceRows.length} checkpoints`;
  }

  function playTrace() {
    if (traceTimer) { stopTrace(); return; }
    if (!traceRows.length) return;
    if (traceIdx >= traceRows.length) traceIdx = 0;
    playBtn.textContent = "Pause";
    traceTimer = setInterval(() => {
      traceIdx++;
      renderTraceUpTo(traceIdx);
      if (traceIdx >= traceRows.length) stopTrace();
    }, 180);
  }

  playBtn.addEventListener("click", playTrace);
  stepBtn.addEventListener("click", () => {
    stopTrace();
    if (traceIdx < traceRows.length) traceIdx++;
    renderTraceUpTo(traceIdx);
  });
  skipBtn.addEventListener("click", () => {
    stopTrace();
    traceIdx = traceRows.length;
    renderTraceUpTo(traceIdx);
  });

  async function loadRandomExample() {
    showError(errBox, null);
    try {
      const k = await apiGet("/api/rsa/keygen");
      const enc = await apiPostJson("/api/encrypt", { algorithm: "rsa", text: "Attack at dawn", key: k.public });
      pubInput.value = k.public;
      ctInput.value = enc.result;
    } catch (e) {
      showError(errBox, e);
    }
  }

  async function runAttack() {
    showError(errBox, null);
    stopTrace();
    runBtn.disabled = true;
    runBtn.textContent = "Factoring...";
    try {
      const data = await apiPostJson("/api/attacks/rsa", {
        public_key: pubInput.value,
        ciphertext: ctInput.value,
        compare_trial: trialChk.checked,
      });

      emptyBox.hidden = true;
      resultsWrap.hidden = false;

      if (data.factored) {
        factorNotice.className = "alert alert-ok";
        factorNotice.textContent = `Factored n (${data.bits} bits, ${data.digits} digits) into p = ${data.p} and q = ${data.q} in ${data.seconds}s.`;
      } else {
        factorNotice.className = "alert alert-warn";
        factorNotice.textContent = data.message || "Could not factor n within the time limit.";
      }

      clear(keyStats);
      if (data.factored) {
        for (const [k, v, cls] of [
          ["Prime p", data.p, "amber"],
          ["Prime q", data.q, "amber"],
          ["phi(n)", data.phi, ""],
          ["Private d", data.d, "cyan"],
          ["Private Key", data.private, "green"],
        ]) {
          keyStats.append(el("div", { class: "stat-cell" }, [
            el("div", { class: "stat-label" }, k),
            el("div", { class: `stat-val ${cls}` }, v),
          ]));
        }
        decryptBtn.onclick = () => sendToTool("rsa", { key: data.private, text: ctInput.value });
      }

      clear(compareGrid);
      const rho = data.rho;
      compareGrid.append(
        el("div", { class: "panel stack" }, [
          el("div", { class: "panel-head" }, [
            el("span", { class: "panel-title" }, "Pollard's Rho (Brent)"),
            el("span", { class: rho.factor ? "badge badge-green" : "badge badge-crimson" }, rho.factor ? "FACTORED" : "TIMED OUT"),
          ]),
          el("div", { class: "stats-row" }, [
            el("div", { class: "stat-cell" }, [el("div", { class: "stat-label" }, "Iterations"), el("div", { class: "stat-val cyan" }, Number(rho.iterations).toLocaleString())]),
            el("div", { class: "stat-cell" }, [el("div", { class: "stat-label" }, "GCD calls"), el("div", { class: "stat-val" }, Number(rho.gcds).toLocaleString())]),
            el("div", { class: "stat-cell" }, [el("div", { class: "stat-label" }, "Elapsed"), el("div", { class: "stat-val" }, `${rho.seconds}s`)]),
          ]),
        ])
      );

      if (data.trial) {
        const t = data.trial;
        compareGrid.append(
          el("div", { class: "panel stack" }, [
            el("div", { class: "panel-head" }, [
              el("span", { class: "panel-title" }, "Trial Division (1M cap)"),
              el("span", { class: t.gave_up ? "badge badge-crimson" : "badge badge-green" }, t.gave_up ? "GAVE UP" : "FOUND"),
            ]),
            el("div", { class: "stats-row" }, [
              el("div", { class: "stat-cell" }, [el("div", { class: "stat-label" }, "Divisors tried"), el("div", { class: "stat-val" }, Number(t.tried).toLocaleString())]),
              el("div", { class: "stat-cell" }, [el("div", { class: "stat-label" }, "Checked up to"), el("div", { class: "stat-val" }, t.checked_up_to)]),
              el("div", { class: "stat-cell" }, [el("div", { class: "stat-label" }, "Elapsed"), el("div", { class: "stat-val" }, `${t.seconds}s`)]),
            ]),
          ])
        );
      }

      if (data.plaintext !== undefined || data.decrypt_error) {
        plainPanel.hidden = false;
        if (data.plaintext !== undefined) {
          plainBox.textContent = data.plaintext;
          plainBox.classList.remove("empty");
        } else {
          plainBox.textContent = "Decrypt error: " + data.decrypt_error;
        }
      } else {
        plainPanel.hidden = true;
      }

      traceRows = rho.trace || [];
      if (prefersReducedMotion()) {
        traceIdx = traceRows.length;
        renderTraceUpTo(traceIdx);
      } else {
        traceIdx = Math.min(1, traceRows.length);
        renderTraceUpTo(traceIdx);
        if (traceRows.length > 1) playTrace();
      }
    } catch (e) {
      showError(errBox, e);
    } finally {
      runBtn.disabled = false;
      runBtn.textContent = "Factor n & Recover Key";
    }
  }

  runBtn.addEventListener("click", runAttack);

  headerEl.append(
    el("div", { class: "tool-title-block" }, [
      el("div", { class: "tool-kicker" }, "Attacks // Integer Factorization"),
      el("h1", { class: "tool-title" }, "Break RSA"),
      el("p", { class: "tool-desc" }, "Factors small RSA moduli n using Pollard's rho (Brent's variant), recovers phi(n) and private exponent d, and optionally decrypts ciphertext."),
    ]),
    el("div", { class: "tool-actions" }, [
      el("button", {
        type: "button",
        onClick: () => {
          pubInput.value = "7,3233";
          ctInput.value = "1087 3071 1877 1877 3183 2935";
          showError(errBox, null);
        },
      }, "Load example (3233)"),
      el("button", {
        type: "button",
        class: "btn-cyan",
        onClick: loadRandomExample,
      }, "Generate random target"),
    ])
  );

  plainPanel.append(
    el("div", { class: "panel-head" }, [
      el("span", { class: "panel-title" }, "Recovered Plaintext"),
      el("div", { class: "row" }, [makeCopyButton(() => plainBox.textContent, "Copy"), decryptBtn]),
    ]),
    plainBox
  );

  resultsWrap.append(
    factorNotice,
    keyStats,
    compareGrid,
    plainPanel,
    el("div", { class: "panel stack" }, [
      el("div", { class: "panel-head" }, [
        el("span", { class: "panel-title" }, "Pollard's Rho (Brent) Real Step Trace"),
        el("div", { class: "row" }, [traceProgress, playBtn, stepBtn, skipBtn]),
      ]),
      el("div", { class: "table-wrap", style: "max-height:280px" }, [
        el("table", { class: "data-table" }, [
          el("thead", {}, el("tr", {}, [
            el("th", {}, "#"),
            el("th", {}, "c"),
            el("th", {}, "r"),
            el("th", {}, "Iters"),
            el("th", {}, "x"),
            el("th", {}, "y"),
            el("th", {}, "gcd"),
          ])),
          traceBody,
        ]),
      ]),
    ]),
    el("div", { class: "alert alert-info" },
      "Why this works here and fails on real RSA: Pollard's rho needs roughly sqrt(p) steps, where p is the smaller prime. Here primes are at most 10^12 (at most ~10^6 steps, under a second). A 2048-bit RSA key uses 1024-bit primes (~2^1024), requiring ~2^512 steps—far beyond all computers on Earth.")
  );

  bodyEl.append(
    el("div", { class: "panel stack" }, [
      el("div", { class: "field" }, [
        el("label", { for: "brPub" }, "Target Public Key (e,n)"),
        pubInput,
      ]),
      el("div", { class: "field" }, [
        el("label", { for: "brCt" }, "Ciphertext to Decrypt (optional)"),
        ctInput,
      ]),
      el("label", { class: "row", style: "text-transform:none;letter-spacing:0;cursor:pointer" }, [
        trialChk,
        el("span", {}, "Compare against Trial Division (capped at 1,000,000 divisors)"),
      ]),
      el("div", { class: "row" }, [runBtn]),
      errBox,
    ]),
    emptyBox,
    resultsWrap
  );
}
