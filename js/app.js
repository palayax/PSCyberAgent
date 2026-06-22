/* ============================================================================
 * PSCyberAgent — UI controller. Wires DOM <-> engine events.
 * Adds: interactive timeline that filters the findings table to any instant,
 * per-finding state history, and before/after (old vs fixed) values.
 * ==========================================================================*/
(function () {
  const D = window.PSCA_DATA;
  const STAGES = window.PSCA_STAGES;
  const $ = (s) => document.querySelector(s);
  const $$ = (s) => Array.from(document.querySelectorAll(s));

  const engine = new window.PSCA_Engine();
  let tl, elapsedTimer = null;
  let scrubT = null;      // null = live; otherwise reconstruct state at this ts
  let sevFilter = null;   // null or a severity name

  const SEV_W = { Critical: 4, High: 3, Medium: 2, Low: 1 };
  const EVENT_COLOR = { discovered: "#ffd23f", fixed: "#34d97b", failed: "#ff3b5c", drift: "#ff8c42", revealed: "#b78cff", reduced: "#3ad1ff", human: "#b78cff" };

  /* ---------------- config UI ---------------- */
  function buildToolsets() {
    const wrap = $("#toolsetList"); wrap.innerHTML = "";
    D.TOOLSETS.forEach((t, i) => {
      const sel = i < 3;
      const div = document.createElement("label");
      div.className = "tool" + (sel ? " sel" : "");
      div.innerHTML = `
        <input type="checkbox" value="${t.id}" ${sel ? "checked" : ""}/>
        <div>
          <div class="tname">${t.name} <span class="tcat">${t.category}</span></div>
          <div class="tdesc">${t.desc}</div>
          <a href="${t.payloadRef}" target="_blank" rel="noopener">↗ payload ref</a>
        </div>`;
      const cb = div.querySelector("input");
      cb.addEventListener("change", () => div.classList.toggle("sel", cb.checked));
      div.querySelector("a").addEventListener("click", (e) => e.stopPropagation());
      wrap.appendChild(div);
    });
  }
  function buildModels() {
    const sel = $("#modelSelect");
    sel.innerHTML = D.MODELS.map((m) => `<option value="${m.id}">${m.name} — ${m.vendor} (${m.hosting})</option>`).join("");
    sel.addEventListener("change", renderModelMeta); renderModelMeta();
  }
  function renderModelMeta() {
    const m = D.MODELS.find((x) => x.id === $("#modelSelect").value);
    $("#modelMeta").innerHTML = `<span class="tag">ctx ${(m.ctx / 1000)}k</span><span class="tag">in $${m.in}/M</span><span class="tag">out $${m.out}/M</span><span class="tag">${m.hosting === "local" ? "🔒 local / free" : "☁ cloud"}</span>`;
  }
  function buildStepper() {
    $("#stepper").innerHTML = STAGES.map((s, i) => `<div class="step" data-stage="${s.id}"><span class="sidx">${String(i).padStart(2, "0")}</span><span class="slabel">${s.label}</span></div>`).join("");
  }

  /* ---------------- console ---------------- */
  const ICONS = { info: "›", ok: "✓", warn: "!", err: "✗", cmd: "$", find: "◆" };
  function pushLog({ ts, level, msg }) {
    const c = $("#console");
    const line = document.createElement("div");
    line.className = "logline " + level;
    line.innerHTML = `<span class="lt">${new Date(ts).toLocaleTimeString("en-GB")}</span><span class="lv">${ICONS[level] || "·"}</span><span class="lm"></span>`;
    line.querySelector(".lm").textContent = msg;
    c.appendChild(line); c.scrollTop = c.scrollHeight;
    if (c.children.length > 600) c.removeChild(c.firstChild);
  }

  /* ---------------- metrics ---------------- */
  function refreshMetrics() {
    const c = engine.counts();
    $("#mCrit").textContent = c.Critical; $("#mHigh").textContent = c.High;
    $("#mFixed").textContent = c.fixed; $("#mHuman").textContent = c.human;
    $("#tsRisk").textContent = engine.riskScore();
    const data = [
      { label: "Critical", value: c.Critical, color: "#ff3b5c" },
      { label: "High", value: c.High, color: "#ff8c42" },
      { label: "Medium", value: c.Medium, color: "#ffd23f" },
      { label: "Low", value: c.Low, color: "#3ad1ff" },
      { label: "Fixed", value: c.fixed, color: "#34d97b" },
    ];
    window.PSCA_Charts.donut("#donut", data);
    $("#donutLegend").innerHTML = data.map((d) => `<span><i style="background:${d.color}"></i>${d.label} ${d.value}</span>`).join("");
  }

  /* ---------------- findings table (live + historical) ---------------- */
  const statClass = (s) => "stat " + s.replace(/-/g, "");
  const statLabel = (s) => ({ open: "open", triaged: "triaged", reopened: "reopened", "mitigation-ready": "mitig.", "applied-pending": "applying", fixed: "fixed", "needs-human": "needs human" }[s] || s);

  // entries: [{f, status, severity, iter, note}]
  function currentEntries() {
    return engine.findings.map((f) => {
      const h = (f.history || [])[f.history.length - 1] || {};
      return { f, status: f.status, severity: f.severity, iter: h.iter, note: h.note };
    });
  }
  function renderTable() {
    let entries = scrubT != null ? engine.stateAt(scrubT) : currentEntries();
    if (sevFilter) entries = entries.filter((e) => e.severity === sevFilter);
    entries.sort((a, b) => {
      const af = a.status === "fixed", bf = b.status === "fixed";
      if (af !== bf) return af ? 1 : -1;
      return (SEV_W[b.severity] || 0) - (SEV_W[a.severity] || 0);
    });
    const body = $("#findBody");
    body.innerHTML = entries.map((e) => `
      <tr>
        <td class="fid">${e.f.id}</td>
        <td><span class="sev ${e.severity}">${e.severity}</span></td>
        <td>${e.f.title}</td>
        <td class="attck">${e.f.attack}</td>
        <td><code style="font-size:11px;color:var(--muted)">${e.f.asset}</code></td>
        <td><span class="${statClass(e.status)}">${statLabel(e.status)}</span>${e.iter ? `<span class="iter-tag">i${e.iter}</span>` : ""}</td>
        <td><button class="linkbtn" data-fid="${e.f.id}">view</button></td>
      </tr>`).join("");
    $$("#findBody .linkbtn").forEach((b) => b.addEventListener("click", () => openDrawer(b.dataset.fid)));
    $("#findCount").textContent = entries.length + (scrubT != null || sevFilter ? " shown" : "");
  }

  function setScrub(t) {
    scrubT = t;
    $("#scrubBanner").hidden = false;
    $("#scrubTime").textContent = ((t - engine.startTs) / 1000).toFixed(1) + "s";
    const st = engine.stateAt(t);
    const it = st.reduce((m, e) => Math.max(m, e.iter || 0), 0);
    $("#scrubIter").textContent = "iter " + (it || 1);
    renderTable();
  }
  function clearScrub() { scrubT = null; tl.clearSelection(); $("#scrubBanner").hidden = true; renderTable(); }

  /* ---------------- drawer (before/after + history + artifacts) ---------------- */
  let drawerFinding = null, drawerTab = "remediation";
  const DTABS = [
    { id: "remediation", label: "PS Remediation" }, { id: "sigma", label: "Sigma" },
    { id: "yara", label: "YARA" }, { id: "nuclei", label: "Nuclei" }, { id: "attackPath", label: "Attack Path ⚔" },
  ];
  function openDrawer(fid) {
    const f = engine.findings.find((x) => x.id === fid); if (!f) return;
    drawerFinding = f; drawerTab = "remediation";
    $("#drawerTitle").textContent = `${f.id} — ${f.title}`;
    $("#drawerMeta").innerHTML =
      `<span class="sev ${f.severity}">${f.severity}</span> · <span class="k">${f.toolset}</span> · ATT&CK <span class="attck">${f.attack}</span> · behavior <span class="k">${f.behavior}</span><br>
       <b>Asset:</b> ${f.asset}<br><b>Status:</b> ${statLabel(f.status)}${f.mitigation.kb ? ` · <b>Patch:</b> ${f.mitigation.kb}` : ""}<br>
       <span style="color:var(--muted)">${f.desc}</span>`;

    const isFixed = f.status === "fixed";
    $("#drawerDiff").innerHTML = `
      <div class="diff-col bad">
        <div class="diff-head">⚠ Vulnerable value (before)</div>
        <pre>${escapeHtml(f.oldValue || "—")}</pre>
      </div>
      <div class="diff-arrow">→</div>
      <div class="diff-col ${isFixed ? "good" : "pending"}">
        <div class="diff-head">${isFixed ? "✓ Applied value (after)" : "◷ Remediation target"}</div>
        <pre>${escapeHtml(f.fixedValue || "—")}</pre>
      </div>`;

    $("#drawerHistory").innerHTML = (f.history || []).map((h) =>
      `<div class="hist-item">
         <span class="${statClass(h.status)}">${statLabel(h.status)}</span>
         <span class="hist-t">i${h.iter} · ${((h.t - engine.startTs) / 1000).toFixed(1)}s</span>
         ${h.note ? `<span class="hist-note">${escapeHtml(h.note)}</span>` : ""}
       </div>`).join("") || `<span class="hist-note">no transitions recorded yet</span>`;

    $("#drawerTabs").innerHTML = DTABS.map((t) => `<button class="dtab ${t.id === drawerTab ? "active" : ""}" data-dtab="${t.id}">${t.label}</button>`).join("");
    $$("#drawerTabs .dtab").forEach((b) => b.addEventListener("click", () => { drawerTab = b.dataset.dtab; renderDrawerCode(); $$("#drawerTabs .dtab").forEach((x) => x.classList.toggle("active", x === b)); }));
    renderDrawerCode();
    $("#drawer").classList.add("open"); $("#overlay").classList.add("show");
  }
  function renderDrawerCode() { $("#drawerCode").textContent = drawerFinding.mitigation[drawerTab] || "—"; }
  function closeDrawer() { $("#drawer").classList.remove("open"); $("#overlay").classList.remove("show"); }
  function escapeHtml(s) { return String(s).replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c])); }

  /* ---------------- timeline helpers ---------------- */
  function pushTimeline() {
    const t = Date.now();
    tl.push("risk", t, engine.riskScore());
    tl.push("open", t, engine.counts().open);
    tl.push("tokens", t, Math.round((engine.tokens.in + engine.tokens.out) / 1000));
  }
  function appendRaw(s) { const p = $("#rawPane"); p.textContent += s; p.scrollTop = p.scrollHeight; }
  function fmt(n) { return n >= 1000 ? (n / 1000).toFixed(1) + "k" : String(n); }

  /* ---------------- engine wiring ---------------- */
  function wire() {
    engine.on("start", () => {
      $("#statusPill").className = "status-pill running"; $("#statusText").textContent = "Running";
      $("#findBody").innerHTML = ""; $("#console").innerHTML = ""; $("#rawPane").textContent = ""; $("#promptPane").textContent = "";
      tl.clear(); clearScrub(); sevFilter = null; $("#filterClear").hidden = true;
      $("#runBtn").disabled = true; $("#pauseBtn").disabled = false; $("#abortBtn").disabled = false;
      engine.startTs = Date.now(); clearInterval(elapsedTimer);
      elapsedTimer = setInterval(() => { $("#tsElapsed").textContent = Math.round((Date.now() - engine.startTs) / 1000) + "s"; }, 250);
    });
    engine.on("log", pushLog);
    engine.on("stage", ({ stage, status }) => {
      $$(".step").forEach((s) => { if (s.dataset.stage === stage) { s.classList.toggle("running", status === "running"); s.classList.toggle("done", status === "done"); } });
      $("#tsStage").textContent = (STAGES.find((s) => s.id === stage) || {}).label || stage;
      const order = ["recon", "analyze", "mitigate", "apply", "rescan"]; const idx = order.indexOf(stage);
      if (idx >= 0) { const pct = Math.round(((idx + (status === "done" ? 1 : 0.5)) / order.length) * 100); $("#iterBar").style.width = pct + "%"; $("#iterPct").textContent = pct + "%"; }
    });
    engine.on("tokens", ({ in: i, out: o, cost }) => { $("#tsTokens").textContent = `${fmt(i)} / ${fmt(o)}`; $("#tsCost").textContent = "$" + cost.toFixed(4); pushTimeline(); });
    engine.on("iteration", ({ iter, max, ts }) => { $("#tsIter").textContent = `${iter}/${max}`; tl.setBands(engine.iterStarts); });
    engine.on("weaponized", ({ toolset, module }) => appendRaw(`# ${module}  ->  wraps ${toolset.entry}\n#   payload ref: ${toolset.payloadRef}\n`));
    engine.on("raw-output", ({ text }) => appendRaw("\n" + text + "\n"));
    engine.on("prompt", (p) => { $("#promptPane").textContent = p; });
    engine.on("insight", () => { if (scrubT == null) renderTable(); pushTimeline(); });
    engine.on("finding-update", () => { if (scrubT == null) renderTable(); refreshMetrics(); });
    engine.on("finding-event", ({ t, kind }) => { if (EVENT_COLOR[kind]) tl.addMarker(t, EVENT_COLOR[kind], kind); pushTimeline(); });
    engine.on("rescan-done", () => { refreshMetrics(); if (scrubT == null) renderTable(); pushTimeline(); });
    engine.on("paused", (p) => { $("#statusPill").className = "status-pill " + (p ? "paused" : "running"); $("#statusText").textContent = p ? "Paused" : "Running"; $("#pauseBtn").textContent = p ? "▶ Resume" : "⏸ Pause"; });
    engine.on("human-required", () => { $("#statusPill").className = "status-pill paused"; $("#statusText").textContent = "Human needed"; });
    engine.on("complete", () => {
      clearInterval(elapsedTimer); const c = engine.counts();
      $("#statusPill").className = "status-pill " + (c.open === 0 ? "done" : "paused");
      $("#statusText").textContent = c.open === 0 ? "Remediated" : (c.human ? "Human needed" : "Halted");
      $("#runBtn").disabled = false; $("#pauseBtn").disabled = true; $("#abortBtn").disabled = true;
      $("#iterBar").style.width = "100%"; $("#iterPct").textContent = "100%";
      pushLog({ ts: Date.now(), level: "ok", msg: `Session finished — iterations: ${engine.iteration}, tokens: ${fmt(engine.tokens.in + engine.tokens.out)}, est. cost $${engine.cost.toFixed(4)}.` });
      if (scrubT == null) renderTable();
    });
  }

  /* ---------------- controls ---------------- */
  function gatherConfig() {
    return {
      toolsets: $$("#toolsetList input:checked").map((i) => i.value),
      model: D.MODELS.find((m) => m.id === $("#modelSelect").value),
      maxIter: +$("#maxIter").value, redteam: $("#redteam").checked, autoapply: $("#autoapply").checked,
    };
  }
  function init() {
    buildToolsets(); buildModels(); buildStepper();
    tl = new window.PSCA_Charts.Timeline("#timeline");
    tl.addSeries("risk", "#ff3b5c", "left").addSeries("open", "#ffd23f", "left").addSeries("tokens", "#3ad1ff", "right");
    tl.onSelect = (t) => setScrub(t);
    refreshMetrics(); wire();

    $("#maxIter").addEventListener("input", (e) => $("#maxIterOut").textContent = e.target.value);
    $("#runBtn").addEventListener("click", () => { const cfg = gatherConfig(); if (!cfg.toolsets.length) { alert("Select at least one PowerShell toolset."); return; } engine.run(cfg); });
    $("#pauseBtn").addEventListener("click", () => engine.paused ? engine.resume() : engine.pause());
    $("#abortBtn").addEventListener("click", () => engine.abort());
    $("#scrubLive").addEventListener("click", clearScrub);
    $("#drawerClose").addEventListener("click", closeDrawer);
    $("#overlay").addEventListener("click", closeDrawer);
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") { closeDrawer(); } });

    // severity filter via metric cards
    [["#mCrit", "Critical"], ["#mHigh", "High"], ["#mFixed", null]].forEach(([sel, sev]) => {
      const card = $(sel) && $(sel).closest(".card"); if (!card || sev === null) return;
      card.style.cursor = "pointer";
      card.addEventListener("click", () => { sevFilter = sevFilter === sev ? null : sev; $("#filterClear").hidden = !sevFilter; $("#filterClear").textContent = sevFilter ? `${sevFilter} filter ✕` : ""; renderTable(); });
    });
    $("#filterClear").addEventListener("click", () => { sevFilter = null; $("#filterClear").hidden = true; renderTable(); });

    $$(".ctab").forEach((b) => b.addEventListener("click", () => {
      $$(".ctab").forEach((x) => x.classList.toggle("active", x === b));
      $$(".tab-pane").forEach((p) => p.classList.toggle("active", p.dataset.pane === b.dataset.tab));
    }));
  }
  document.addEventListener("DOMContentLoaded", init);
})();
