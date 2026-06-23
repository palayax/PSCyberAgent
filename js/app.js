/* ============================================================================
 * PSCyberAgent — UI controller. Wires DOM <-> engine events.
 * - Merged Workflow + Timeline: a clickable stage strip (shows each stage's
 *   processes) above a pure time-axis scrubber.
 * - Unified, time-aware Console; per-finding history + before/after values.
 * - Findings table with search / severity / status / toolset filters + sortable
 *   columns.
 * ==========================================================================*/
(function () {
  const D = window.PSCA_DATA;
  const STAGES = window.PSCA_STAGES;
  const $ = (s) => document.querySelector(s);
  const $$ = (s) => Array.from(document.querySelectorAll(s));

  const engine = new window.PSCA_Engine();
  let tf, elapsedTimer = null;
  let scrubT = null;                 // null = live; else reconstruct at this ts
  let consoleFilter = "all";
  let consoleEvents = [];
  let currentStage = "init", viewedStage = "init", pinned = false;

  const filter = { search: "", severity: "", status: "", toolset: "", sortKey: "severity", sortDir: "desc", userSorted: false };

  const SEV_W = { Critical: 4, High: 3, Medium: 2, Low: 1 };
  const STATUS_ORDER = ["open", "triaged", "reopened", "mitigation-ready", "applied-pending", "needs-human", "fixed"];
  const EVENT_COLOR = { discovered: "#ffd23f", fixed: "#34d97b", failed: "#ff3b5c", drift: "#ff8c42", revealed: "#b78cff", reduced: "#3ad1ff", human: "#b78cff" };
  const ICONS = { info: "›", ok: "✓", warn: "!", err: "✗", cmd: "$", find: "◆" };
  const LINE_TYPES = new Set(["info", "ok", "warn", "err", "cmd", "find"]);
  const CHIPS = STAGES.concat([{ id: "__end", label: "Exit" }]);
  const DEFAULT_PROMPTS = {
    system: `You are PSCyberAgent, an autonomous AD security remediation agent for {domain}.\nFor each finding return JSON: { risk, business_impact, powershell_remediation, detections:{sigma,yara,nuclei}, attack_path }.\nPrefer idempotent, least-privilege fixes; never weaken existing controls.`,
    analysis: `Analyze the weaponized toolset output. Identify misconfigurations and vulnerabilities, rate risk (Critical/High/Medium/Low), and map each to a MITRE ATT&CK technique.`,
    mitigation: `For every finding generate Sigma, YARA and Nuclei detections plus an idempotent PowerShell remediation. Include a red-team attack path for evaluation only.`,
  };
  let toolsetsBuilt = false, customCount = 0; const pendingCheck = new Set();

  function escapeHtml(s) { return String(s).replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c])); }
  function fmt(n) { return n >= 1000 ? (n / 1000).toFixed(1) + "k" : String(n); }

  /* ---------------- config UI ---------------- */
  function buildToolsets() {
    const wrap = $("#toolsetList");
    const prev = new Set($$("#toolsetList input:checked").map((i) => i.value));
    wrap.innerHTML = "";
    D.TOOLSETS.forEach((t, i) => {
      const sel = toolsetsBuilt ? (prev.has(t.id) || pendingCheck.has(t.id)) : i < 3;
      const div = document.createElement("label");
      div.className = "tool" + (sel ? " sel" : "");
      const ref = t.payloadRef && t.payloadRef !== "#" ? `<a href="${t.payloadRef}" target="_blank" rel="noopener">↗ payload ref</a>` : `<span class="tdesc" style="color:var(--accent)">uploaded module</span>`;
      div.innerHTML = `
        <input type="checkbox" value="${t.id}" ${sel ? "checked" : ""}/>
        <div>
          <div class="tname">${t.name} <span class="tcat">${t.category}</span></div>
          <div class="tdesc">${t.desc}</div>
          ${ref}
        </div>`;
      const cb = div.querySelector("input");
      cb.addEventListener("change", () => div.classList.toggle("sel", cb.checked));
      const a = div.querySelector("a"); if (a) a.addEventListener("click", (e) => e.stopPropagation());
      wrap.appendChild(div);
    });
    pendingCheck.clear(); toolsetsBuilt = true;
    const fsel = $("#fToolset");
    if (fsel) { const cur = fsel.value; fsel.innerHTML = `<option value="">All toolsets</option>` + D.TOOLSETS.map((t) => `<option value="${t.name}">${t.name}</option>`).join(""); fsel.value = cur; }
  }
  function addCustomToolset(fileName) {
    customCount++;
    const id = "custom_" + customCount;
    const base = (fileName || ("Custom" + customCount)).replace(/\.(ps1|psm1|psd1)$/i, "");
    const tag = "CUS" + customCount;
    D.FINDINGS_DB[id] = [
      { id: `${tag}-01`, title: `Hardcoded secret in ${fileName}`, severity: "High", attack: "T1552.001", asset: fileName,
        desc: "Static analysis of the uploaded script flagged an embedded plaintext credential.", resolution: "auto", behavior: "auto",
        oldValue: `$cred = 'P@ssw0rd2024'   # plaintext in ${fileName}`, fixedValue: "credential resolved via Microsoft.PowerShell.SecretManagement vault" },
      { id: `${tag}-02`, title: `Unsafe Invoke-Expression in ${fileName}`, severity: "Medium", attack: "T1059.001", asset: fileName,
        desc: "The uploaded script passes external input to Invoke-Expression (code-injection risk).", resolution: "auto", behavior: "flaky",
        oldValue: "iex $userSuppliedInput", fixedValue: "replaced with parameter binding + allow-list validation" },
    ];
    D.RAW_OUTPUT_SAMPLES[id] = `[*] ${base}  (uploaded custom module)\n[+] PSScriptAnalyzer + secret-scan: 2 findings`;
    D.TOOLSETS.push({ id, name: base, category: "Custom (uploaded)", lang: "PowerShell", payloadRef: "#", entry: `Invoke-${base.replace(/[^A-Za-z0-9]/g, "")}`, desc: `Uploaded script: ${fileName}`, findingsKey: id });
    pendingCheck.add(id); buildToolsets();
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

  /* ---------------- stage strip (merged workflow) ---------------- */
  function buildStageStrip() {
    $("#stageStrip").innerHTML =
      CHIPS.map((s) => `<button class="stage-chip${s.id === "__end" ? " sc-end" : ""}" data-stage="${s.id}"><span class="sc-dot"></span><span class="sc-label">${s.label}</span></button>`).join("") +
      `<span class="stage-iter" id="stageIter">↻ idle</span>`;
    $$("#stageStrip .stage-chip").forEach((c) => c.addEventListener("click", () => selectStage(c.dataset.stage)));
    renderStageDetail();
  }
  function setStageActive(id, status) {
    const c = $(`#stageStrip .stage-chip[data-stage="${id}"]`); if (!c) return;
    if (status === "running") { c.classList.add("running"); c.classList.remove("done"); }
    else if (status === "done") { c.classList.remove("running"); c.classList.add("done"); }
  }
  function stripNewIteration(n) {
    ["recon", "analyze", "mitigate", "apply", "rescan"].forEach((id) => { const c = $(`#stageStrip .stage-chip[data-stage="${id}"]`); if (c) c.classList.remove("done", "running"); });
    const it = $("#stageIter"); if (it) { it.textContent = `↻ iteration ${n}`; it.classList.add("pulse"); setTimeout(() => it.classList.remove("pulse"), 1200); }
  }
  function stripFinish(kind) {
    const c = $(`#stageStrip .stage-chip[data-stage="__end"]`); if (!c) return;
    c.classList.remove("resolved", "human", "halted"); c.classList.add("done", kind);
    c.querySelector(".sc-label").textContent = kind === "resolved" ? "✓ Resolved" : kind === "human" ? "⚑ Human gate" : "■ Halted";
  }
  function resetStrip() {
    $$("#stageStrip .stage-chip").forEach((c) => c.classList.remove("running", "done", "resolved", "human", "halted", "viewed"));
    const end = $(`#stageStrip .stage-chip[data-stage="__end"] .sc-label`); if (end) end.textContent = "Exit";
    const it = $("#stageIter"); if (it) it.textContent = "↻ idle";
  }
  function selectStage(id) {
    if (pinned && viewedStage === id) { pinned = false; viewedStage = currentStage || id; }
    else { viewedStage = id; pinned = (id !== currentStage); }
    renderStageDetail();
  }
  function renderStageDetail() {
    const id = viewedStage;
    const procs = D.STAGE_PROCESSES[id] || [];
    const label = id === "__end" ? "Exit / loop control" : ((STAGES.find((s) => s.id === id) || {}).label || id);
    const running = id === currentStage && engine.running;
    $("#stageDetail").innerHTML =
      `<div class="sd-head">${running ? "▶ " : ""}${label} <small>${running ? "running — initiates:" : "initiates:"}</small>` +
      `${pinned ? `<span class="sd-pin">📌 pinned — click ${label} again to follow live</span>` : ""}</div>` +
      `<ul class="sd-list">` + procs.map((p) => `<li>${escapeHtml(p)}</li>`).join("") + `</ul>`;
    $$("#stageStrip .stage-chip").forEach((c) => c.classList.toggle("viewed", c.dataset.stage === id));
  }

  /* ---------------- console ---------------- */
  const passesFilter = (ev) => consoleFilter === "all" || ev.kind === consoleFilter;
  function nodeHtml(ev) {
    const ts = new Date(ev.t).toLocaleTimeString("en-GB");
    if (LINE_TYPES.has(ev.type))
      return `<div class="logline ${ev.type} k-${ev.kind}"><span class="lt">${ts}</span><span class="lv">${ICONS[ev.type] || "·"}</span><span class="lm">${escapeHtml(ev.text)}</span></div>`;
    const rel = ((ev.t - engine.startTs) / 1000).toFixed(1) + "s";
    const errCls = (ev.type === "stderr") ? " blk-err" : "";
    return `<div class="cblock blk-${ev.kind}${errCls}">
      <div class="cblock-h"><span class="cb-kind">${ev.kind.toUpperCase()}</span><span class="cb-type">▸ ${ev.type}${ev.fid ? " · " + ev.fid : ""}</span><span class="cb-t">i${ev.iter} · ${rel}</span></div>
      <pre>${escapeHtml(ev.text)}</pre></div>`;
  }
  function renderConsole() {
    const c = $("#console");
    let evs = consoleEvents;
    if (scrubT != null) evs = evs.filter((e) => e.t <= scrubT);
    evs = evs.filter(passesFilter);
    c.innerHTML = evs.map(nodeHtml).join("");
    if (scrubT == null) c.scrollTop = c.scrollHeight;
  }
  function addConsoleEvent(ev) {
    consoleEvents.push(ev);
    if (scrubT == null && passesFilter(ev)) {
      const c = $("#console");
      c.insertAdjacentHTML("beforeend", nodeHtml(ev));
      while (c.children.length > 800) c.removeChild(c.firstChild);
      c.scrollTop = c.scrollHeight;
    }
  }

  /* ---------------- metrics (compact severity summary) ---------------- */
  const SEV_PILLS = [
    { key: "Critical", short: "C", cls: "crit", kind: "sev" },
    { key: "High", short: "H", cls: "high", kind: "sev" },
    { key: "Medium", short: "M", cls: "med", kind: "sev" },
    { key: "Low", short: "L", cls: "low", kind: "sev" },
    { key: "Fixed", short: "Fix", cls: "fixed", kind: "status", val: "fixed" },
    { key: "Human", short: "Hum", cls: "human", kind: "status", val: "needs-human" },
  ];
  function refreshMetrics() {
    const c = engine.counts();
    $("#tsRisk").textContent = engine.riskScore();
    const counts = { Critical: c.Critical, High: c.High, Medium: c.Medium, Low: c.Low, Fixed: c.fixed, Human: c.human };
    $("#sevSummary").innerHTML = SEV_PILLS.map((p) => {
      const active = p.kind === "sev" ? filter.severity === p.key : filter.status === p.val;
      return `<button class="sev-pill ${p.cls}${active ? " active" : ""}" data-kind="${p.kind}" data-val="${p.kind === "sev" ? p.key : p.val}">${p.short} ${counts[p.key]}</button>`;
    }).join("");
  }

  /* ---------------- findings table (filter + sort) ---------------- */
  const statClass = (s) => "stat " + s.replace(/-/g, "");
  const statLabel = (s) => ({ open: "open", triaged: "triaged", reopened: "reopened", "mitigation-ready": "mitig.", "applied-pending": "applying", fixed: "fixed", "needs-human": "needs human" }[s] || s);

  function currentEntries() {
    return engine.findings.map((f) => { const h = (f.history || [])[f.history.length - 1] || {}; return { f, status: f.status, severity: f.severity, iter: h.iter, note: h.note }; });
  }
  function applyFilters(e) {
    if (filter.severity && e.severity !== filter.severity) return false;
    if (filter.status && e.status !== filter.status) return false;
    if (filter.toolset && e.f.toolset !== filter.toolset) return false;
    if (filter.search) { const q = filter.search.toLowerCase(); if (!(`${e.f.id} ${e.f.title} ${e.f.asset} ${e.f.attack}`.toLowerCase().includes(q))) return false; }
    return true;
  }
  function cmp(a, b) {
    let av, bv;
    switch (filter.sortKey) {
      case "severity": av = SEV_W[a.severity] || 0; bv = SEV_W[b.severity] || 0; break;
      case "status": av = STATUS_ORDER.indexOf(a.status); bv = STATUS_ORDER.indexOf(b.status); break;
      case "id": av = a.f.id; bv = b.f.id; break;
      case "title": av = a.f.title.toLowerCase(); bv = b.f.title.toLowerCase(); break;
      case "attack": av = a.f.attack; bv = b.f.attack; break;
      case "asset": av = a.f.asset.toLowerCase(); bv = b.f.asset.toLowerCase(); break;
      default: av = 0; bv = 0;
    }
    const r = av < bv ? -1 : av > bv ? 1 : 0;
    return filter.sortDir === "asc" ? r : -r;
  }
  function renderTable() {
    const base = scrubT != null ? engine.stateAt(scrubT) : currentEntries();
    let entries = base.filter(applyFilters);
    if (filter.userSorted) entries.sort(cmp);
    else entries.sort((a, b) => { const af = a.status === "fixed", bf = b.status === "fixed"; if (af !== bf) return af ? 1 : -1; return (SEV_W[b.severity] || 0) - (SEV_W[a.severity] || 0); });
    $("#findBody").innerHTML = entries.map((e) => `
      <tr>
        <td class="fid">${e.f.id}</td>
        <td><span class="sev ${e.severity}">${e.severity}</span></td>
        <td>${e.f.title}</td>
        <td class="attck">${e.f.attack}</td>
        <td><code style="font-size:11px;color:var(--muted)">${e.f.asset}</code></td>
        <td><span class="${statClass(e.status)}">${statLabel(e.status)}</span>${e.iter ? `<span class="iter-tag">i${e.iter}</span>` : ""}</td>
        <td><button class="linkbtn" data-fid="${e.f.id}">view</button></td>
      </tr>`).join("") || `<tr><td colspan="7" style="text-align:center;color:var(--muted);padding:18px">no findings match the current filter</td></tr>`;
    $$("#findBody .linkbtn").forEach((b) => b.addEventListener("click", () => openDrawer(b.dataset.fid)));
    const filtered = entries.length !== base.length || scrubT != null;
    $("#findCount").textContent = filtered ? `${entries.length} of ${base.length}` : `${base.length}`;
    $$("th.sortable").forEach((th) => {
      const active = filter.userSorted && th.dataset.sort === filter.sortKey;
      th.classList.toggle("sorted", active);
      const i = th.querySelector("i"); if (i) i.textContent = active ? (filter.sortDir === "asc" ? "▲" : "▼") : "";
    });
  }

  /* ---------------- scrub ---------------- */
  function setScrub(t, marker) {
    scrubT = t;
    const rel = ((t - engine.startTs) / 1000).toFixed(1) + "s";
    const st = engine.stateAt(t);
    const it = st.reduce((m, e) => Math.max(m, e.iter || 0), 0) || 1;
    $("#scrubBanner").hidden = false;
    $("#scrubTime").textContent = rel; $("#scrubIter").textContent = "iter " + it;
    const hint = $("#consoleHint"); hint.hidden = false;
    hint.innerHTML = `⏱ transcript up to <b>${rel}</b> (iter ${it})${marker ? " — " + escapeHtml(marker.label) : ""} · <u>click to return live</u>`;
    renderTable(); renderConsole();
  }
  function clearScrub() {
    scrubT = null; tf.clearSelection();
    $("#scrubBanner").hidden = true; $("#consoleHint").hidden = true;
    renderTable(); renderConsole();
  }

  /* ---------------- drawer ---------------- */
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
      <div class="diff-col bad"><div class="diff-head">⚠ Vulnerable value (before)</div><pre>${escapeHtml(f.oldValue || "—")}</pre></div>
      <div class="diff-arrow">→</div>
      <div class="diff-col ${isFixed ? "good" : "pending"}"><div class="diff-head">${isFixed ? "✓ Applied value (after)" : "◷ Remediation target"}</div><pre>${escapeHtml(f.fixedValue || "—")}</pre></div>`;
    $("#drawerHistory").innerHTML = (f.history || []).map((h) =>
      `<div class="hist-item"><span class="${statClass(h.status)}">${statLabel(h.status)}</span><span class="hist-t">i${h.iter} · ${((h.t - engine.startTs) / 1000).toFixed(1)}s</span>${h.note ? `<span class="hist-note">${escapeHtml(h.note)}</span>` : ""}</div>`).join("") || `<span class="hist-note">no transitions recorded yet</span>`;
    $("#drawerTabs").innerHTML = DTABS.map((t) => `<button class="dtab ${t.id === drawerTab ? "active" : ""}" data-dtab="${t.id}">${t.label}</button>`).join("");
    $$("#drawerTabs .dtab").forEach((b) => b.addEventListener("click", () => { drawerTab = b.dataset.dtab; renderDrawerCode(); $$("#drawerTabs .dtab").forEach((x) => x.classList.toggle("active", x === b)); }));
    renderDrawerCode();
    $("#drawer").classList.add("open"); $("#overlay").classList.add("show");
  }
  function renderDrawerCode() { $("#drawerCode").textContent = drawerFinding.mitigation[drawerTab] || "—"; }
  function closeDrawer() { $("#drawer").classList.remove("open"); $("#overlay").classList.remove("show"); }

  /* ---------------- engine wiring ---------------- */
  function wire() {
    engine.on("start", () => {
      $("#statusPill").className = "status-pill running"; $("#statusText").textContent = "Running";
      $("#findBody").innerHTML = ""; $("#console").innerHTML = ""; consoleEvents = [];
      resetStrip(); tf.clear(); scrubT = null; $("#scrubBanner").hidden = true; $("#consoleHint").hidden = true;
      currentStage = "init"; pinned = false; viewedStage = "init"; renderStageDetail();
      $("#runBtn").disabled = true; $("#pauseBtn").disabled = false; $("#abortBtn").disabled = false;
      tf.setStart(engine.startTs); clearInterval(elapsedTimer);
      elapsedTimer = setInterval(() => { $("#tsElapsed").textContent = Math.round((engine.now() - engine.startTs) / 1000) + "s"; tf.setNow(engine.now()); }, 250);
    });
    engine.on("console", addConsoleEvent);
    engine.on("stage", ({ stage, status }) => {
      setStageActive(stage, status);
      const label = (STAGES.find((s) => s.id === stage) || {}).label || stage;
      $("#tsStage").textContent = label;
      $("#wfStatus").textContent = status === "done" ? label + " ✓" : "▶ " + label;
      if (status === "running") currentStage = stage;
      if (!pinned) { viewedStage = currentStage; renderStageDetail(); }
      const order = ["recon", "analyze", "mitigate", "apply", "rescan"]; const idx = order.indexOf(stage);
      if (idx >= 0) { const pct = Math.round(((idx + (status === "done" ? 1 : 0.5)) / order.length) * 100); $("#iterBar").style.width = pct + "%"; $("#iterPct").textContent = pct + "%"; }
    });
    engine.on("tokens", ({ in: i, out: o, cost }) => { $("#tsTokens").textContent = `${fmt(i)} / ${fmt(o)}`; $("#tsCost").textContent = "$" + cost.toFixed(4); });
    engine.on("iteration", ({ iter, max }) => { $("#tsIter").textContent = `${iter}/${max}`; stripNewIteration(iter); tf.setBands(engine.iterStarts); });
    engine.on("finding-update", () => { if (scrubT == null) renderTable(); refreshMetrics(); });
    engine.on("finding-event", ({ t, kind, label, fid }) => { if (EVENT_COLOR[kind]) tf.addMarker(t, EVENT_COLOR[kind], kind, label, fid); });
    engine.on("rescan-done", () => { refreshMetrics(); if (scrubT == null) renderTable(); });
    engine.on("paused", (p) => { $("#statusPill").className = "status-pill " + (p ? "paused" : "running"); $("#statusText").textContent = p ? "Paused" : "Running"; $("#pauseBtn").textContent = p ? "▶ Resume" : "⏸ Pause"; });
    engine.on("human-required", () => { $("#statusPill").className = "status-pill paused"; $("#statusText").textContent = "Human needed"; });
    engine.on("complete", () => {
      clearInterval(elapsedTimer); const c = engine.counts();
      $("#statusPill").className = "status-pill " + (c.open === 0 ? "done" : "paused");
      $("#statusText").textContent = c.open === 0 ? "Remediated" : (c.human ? "Human needed" : "Halted");
      const kind = c.open === 0 ? "resolved" : (c.human ? "human" : "halted");
      stripFinish(kind); $("#wfStatus").textContent = c.open === 0 ? "✓ resolved" : (c.human ? "⚑ human gate" : "■ halted");
      $("#tsElapsed").textContent = Math.round((engine.now() - engine.startTs) / 1000) + "s"; tf.setNow(engine.now());
      $("#runBtn").disabled = false; $("#pauseBtn").disabled = true; $("#abortBtn").disabled = true;
      $("#iterBar").style.width = "100%"; $("#iterPct").textContent = "100%";
      engine.console("agent", "ok", `Session finished — iterations: ${engine.iteration}, tokens: ${fmt(engine.tokens.in + engine.tokens.out)}, est. cost $${engine.cost.toFixed(4)}.`);
      if (scrubT == null) renderTable();
    });
  }

  /* ---------------- controls ---------------- */
  function gatherConfig() {
    return {
      toolsets: $$("#toolsetList input:checked").map((i) => i.value),
      model: D.MODELS.find((m) => m.id === $("#modelSelect").value),
      maxIter: +$("#maxIter").value, redteam: $("#redteam").checked, autoapply: $("#autoapply").checked,
      target: { host: $("#cfgHost").value.trim(), domain: $("#cfgDomain").value.trim() || "palaya.net" },
      auth: { method: $("#cfgAuth").value, user: $("#cfgUser").value.trim(), hasSecret: !!$("#cfgPass").value, hasKey: !!$("#cfgKey").value.trim() },
      prompts: { system: $("#cfgPromptSystem").value, analysis: $("#cfgPromptAnalysis").value, mitigation: $("#cfgPromptMitigation").value },
    };
  }
  function setPromptDefaults() { $("#cfgPromptSystem").value = DEFAULT_PROMPTS.system; $("#cfgPromptAnalysis").value = DEFAULT_PROMPTS.analysis; $("#cfgPromptMitigation").value = DEFAULT_PROMPTS.mitigation; }
  function syncFilterUI() { $("#fSearch").value = filter.search; $("#fSeverity").value = filter.severity; $("#fStatus").value = filter.status; $("#fToolset").value = filter.toolset; }

  function init() {
    buildToolsets(); buildModels(); buildStageStrip(); setPromptDefaults();
    tf = new window.PSCA_Charts.TimeFilter("#timefilter");
    tf.onSelect = (t, marker) => setScrub(t, marker);
    refreshMetrics(); wire();

    // config: uploads + prompt reset
    $("#toolUpload").addEventListener("change", (e) => { Array.from(e.target.files || []).forEach((f) => addCustomToolset(f.name)); e.target.value = ""; });
    $("#keyUpload").addEventListener("change", (e) => { const f = (e.target.files || [])[0]; if (!f) return; const r = new FileReader(); r.onload = () => { $("#cfgKey").value = String(r.result).slice(0, 4000); }; r.readAsText(f); e.target.value = ""; });
    $("#promptReset").addEventListener("click", (e) => { e.preventDefault(); setPromptDefaults(); });

    $("#maxIter").addEventListener("input", (e) => $("#maxIterOut").textContent = e.target.value);
    $("#runBtn").addEventListener("click", () => { const cfg = gatherConfig(); if (!cfg.toolsets.length) { alert("Select at least one PowerShell toolset."); return; } engine.run(cfg); });
    $("#pauseBtn").addEventListener("click", () => engine.paused ? engine.resume() : engine.pause());
    $("#abortBtn").addEventListener("click", () => engine.abort());
    $("#scrubLive").addEventListener("click", clearScrub);
    $("#consoleHint").addEventListener("click", clearScrub);
    $("#drawerClose").addEventListener("click", closeDrawer);
    $("#overlay").addEventListener("click", closeDrawer);
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });

    // filter bar
    $("#fSearch").addEventListener("input", (e) => { filter.search = e.target.value.trim(); renderTable(); });
    $("#fSeverity").addEventListener("change", (e) => { filter.severity = e.target.value; renderTable(); });
    $("#fStatus").addEventListener("change", (e) => { filter.status = e.target.value; renderTable(); });
    $("#fToolset").addEventListener("change", (e) => { filter.toolset = e.target.value; renderTable(); });
    $("#fReset").addEventListener("click", () => { filter.search = filter.severity = filter.status = filter.toolset = ""; filter.userSorted = false; syncFilterUI(); renderTable(); });

    // sortable headers
    $$("th.sortable").forEach((th) => th.addEventListener("click", () => {
      const k = th.dataset.sort;
      if (filter.userSorted && filter.sortKey === k) filter.sortDir = filter.sortDir === "asc" ? "desc" : "asc";
      else { filter.sortKey = k; filter.sortDir = (k === "severity") ? "desc" : "asc"; }
      filter.userSorted = true; renderTable();
    }));

    // compact severity summary pills act as quick filters
    $("#sevSummary").addEventListener("click", (e) => {
      const b = e.target.closest(".sev-pill"); if (!b) return;
      if (b.dataset.kind === "sev") filter.severity = filter.severity === b.dataset.val ? "" : b.dataset.val;
      else filter.status = filter.status === b.dataset.val ? "" : b.dataset.val;
      syncFilterUI(); renderTable(); refreshMetrics();
    });

    // resizable / expandable console
    const layout = $(".layout"), handle = $("#consoleResize");
    const setConsoleW = (w) => layout.style.setProperty("--console-w", Math.max(320, Math.min(window.innerWidth * 0.75, w)) + "px");
    let dragging = false;
    handle.addEventListener("pointerdown", (e) => { dragging = true; handle.setPointerCapture(e.pointerId); document.body.classList.add("resizing"); e.preventDefault(); });
    window.addEventListener("pointermove", (e) => { if (dragging) setConsoleW((window.innerWidth - 14) - e.clientX); });
    window.addEventListener("pointerup", () => { if (dragging) { dragging = false; document.body.classList.remove("resizing"); } });
    let expandStep = 0;
    $("#consoleExpand").addEventListener("click", () => { expandStep = (expandStep + 1) % 3; setConsoleW([360, 620, window.innerWidth * 0.62][expandStep]); });

    $$(".ctab").forEach((b) => b.addEventListener("click", () => {
      $$(".ctab").forEach((x) => x.classList.toggle("active", x === b));
      consoleFilter = b.dataset.filter; renderConsole();
    }));
  }
  document.addEventListener("DOMContentLoaded", init);
})();
