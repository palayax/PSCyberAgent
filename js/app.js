/* ============================================================================
 * PSCyberAgent — UI controller. Wires DOM <-> engine events.
 * ==========================================================================*/
(function () {
  const D = window.PSCA_DATA;
  const STAGES = window.PSCA_STAGES;
  const $ = (s) => document.querySelector(s);
  const $$ = (s) => Array.from(document.querySelectorAll(s));

  const engine = new window.PSCA_Engine();
  let tl, elapsedTimer = null, lastInsight = {};

  /* ---------------- build config UI ---------------- */
  function buildToolsets() {
    const wrap = $("#toolsetList");
    wrap.innerHTML = "";
    D.TOOLSETS.forEach((t, i) => {
      const sel = i < 3; // default: the three named toolsets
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
      // don't toggle when clicking the ref link
      div.querySelector("a").addEventListener("click", (e) => e.stopPropagation());
      wrap.appendChild(div);
    });
  }
  function buildModels() {
    const sel = $("#modelSelect");
    sel.innerHTML = D.MODELS.map((m) => `<option value="${m.id}">${m.name} — ${m.vendor} (${m.hosting})</option>`).join("");
    sel.addEventListener("change", renderModelMeta);
    renderModelMeta();
  }
  function renderModelMeta() {
    const m = D.MODELS.find((x) => x.id === $("#modelSelect").value);
    $("#modelMeta").innerHTML =
      `<span class="tag">ctx ${(m.ctx / 1000)}k</span>` +
      `<span class="tag">in $${m.in}/M</span>` +
      `<span class="tag">out $${m.out}/M</span>` +
      `<span class="tag">${m.hosting === "local" ? "🔒 local / free" : "☁ cloud"}</span>`;
  }
  function buildStepper() {
    $("#stepper").innerHTML = STAGES.map((s, i) =>
      `<div class="step" data-stage="${s.id}"><span class="sidx">${String(i).padStart(2, "0")}</span><span class="slabel">${s.label}</span></div>`
    ).join("");
  }

  /* ---------------- console ---------------- */
  const ICONS = { info: "›", ok: "✓", warn: "!", err: "✗", cmd: "$", find: "◆" };
  function pushLog({ ts, level, msg }) {
    const c = $("#console");
    const line = document.createElement("div");
    line.className = "logline " + level;
    const time = new Date(ts).toLocaleTimeString("en-GB");
    line.innerHTML = `<span class="lt">${time}</span><span class="lv">${ICONS[level] || "·"}</span><span class="lm"></span>`;
    line.querySelector(".lm").textContent = msg;
    c.appendChild(line);
    c.scrollTop = c.scrollHeight;
    if (c.children.length > 600) c.removeChild(c.firstChild);
  }

  /* ---------------- metrics / cards ---------------- */
  function refreshMetrics() {
    const c = engine.counts();
    $("#mCrit").textContent = c.Critical;
    $("#mHigh").textContent = c.High;
    $("#mFixed").textContent = c.fixed;
    $("#mHuman").textContent = c.human;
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

  /* ---------------- findings table ---------------- */
  const statClass = (s) => "stat " + s.replace(/-/g, "");
  function statLabel(s) {
    return ({ "open": "open", "triaged": "triaged", "reopened": "reopened",
      "mitigation-ready": "mitig.", "applied-pending": "applying", "fixed": "fixed", "needs-human": "needs human" })[s] || s;
  }
  function upsertFinding(f, isNew) {
    let row = document.getElementById("row-" + f.id);
    if (!row) {
      row = document.createElement("tr");
      row.id = "row-" + f.id;
      $("#findBody").appendChild(row);
      isNew = true;
    }
    row.innerHTML = `
      <td class="fid">${f.id}</td>
      <td><span class="sev ${f.severity}">${f.severity}</span></td>
      <td>${f.title}</td>
      <td class="attck">${f.attack}</td>
      <td><code style="font-size:11px;color:var(--muted)">${f.asset}</code></td>
      <td><span class="${statClass(f.status)}">${statLabel(f.status)}</span></td>
      <td><button class="linkbtn" data-fid="${f.id}">view</button></td>`;
    row.querySelector(".linkbtn").addEventListener("click", () => openDrawer(f.id));
    if (isNew) { row.classList.add("row-new"); setTimeout(() => row.classList.remove("row-new"), 1000); }
    $("#findCount").textContent = engine.findings.length;
    refreshMetrics();
  }

  /* ---------------- drawer ---------------- */
  let drawerFinding = null, drawerTab = "remediation";
  const DTABS = [
    { id: "remediation", label: "PS Remediation" },
    { id: "sigma", label: "Sigma" },
    { id: "yara", label: "YARA" },
    { id: "nuclei", label: "Nuclei" },
    { id: "attackPath", label: "Attack Path ⚔" },
  ];
  function openDrawer(fid) {
    const f = engine.findings.find((x) => x.id === fid);
    if (!f) return;
    drawerFinding = f; drawerTab = "remediation";
    $("#drawerTitle").textContent = `${f.id} — ${f.title}`;
    $("#drawerMeta").innerHTML =
      `<span class="sev ${f.severity}">${f.severity}</span> · <span class="k">${f.toolset}</span> · ATT&CK <span class="attck">${f.attack}</span><br>
       <b>Asset:</b> ${f.asset}<br><b>Status:</b> ${statLabel(f.status)}${f.mitigation.kb ? ` · <b>Patch:</b> ${f.mitigation.kb}` : ""}<br>
       <span style="color:var(--muted)">${f.desc}</span>`;
    $("#drawerTabs").innerHTML = DTABS.map((t) =>
      `<button class="dtab ${t.id === drawerTab ? "active" : ""}" data-dtab="${t.id}">${t.label}</button>`).join("");
    $$("#drawerTabs .dtab").forEach((b) => b.addEventListener("click", () => { drawerTab = b.dataset.dtab; renderDrawerCode(); $$("#drawerTabs .dtab").forEach(x => x.classList.toggle("active", x === b)); }));
    renderDrawerCode();
    $("#drawer").classList.add("open");
    $("#overlay").classList.add("show");
  }
  function renderDrawerCode() {
    $("#drawerCode").textContent = drawerFinding.mitigation[drawerTab] || "—";
  }
  function closeDrawer() { $("#drawer").classList.remove("open"); $("#overlay").classList.remove("show"); }

  /* ---------------- engine event wiring ---------------- */
  function wire() {
    engine.on("start", () => {
      $("#statusPill").className = "status-pill running";
      $("#statusText").textContent = "Running";
      $("#findBody").innerHTML = ""; $("#console").innerHTML = "";
      $("#rawPane").textContent = ""; $("#promptPane").textContent = "";
      tl.clear();
      $("#runBtn").disabled = true; $("#pauseBtn").disabled = false; $("#abortBtn").disabled = false;
      engine.startTs = Date.now();
      clearInterval(elapsedTimer);
      elapsedTimer = setInterval(() => {
        $("#tsElapsed").textContent = Math.round((Date.now() - engine.startTs) / 1000) + "s";
      }, 250);
    });
    engine.on("log", pushLog);
    engine.on("stage", ({ stage, status }) => {
      $$(".step").forEach((s) => {
        if (s.dataset.stage === stage) {
          s.classList.toggle("running", status === "running");
          s.classList.toggle("done", status === "done");
        }
      });
      const lbl = (STAGES.find((s) => s.id === stage) || {}).label || stage;
      $("#tsStage").textContent = lbl;
    });
    engine.on("tokens", ({ in: i, out: o, cost }) => {
      $("#tsTokens").textContent = `${fmt(i)} / ${fmt(o)}`;
      $("#tsCost").textContent = "$" + cost.toFixed(4);
      pushTimeline();
    });
    engine.on("iteration", ({ iter, max }) => {
      $("#tsIter").textContent = `${iter}/${max}`;
    });
    engine.on("weaponized", ({ toolset, module }) => {
      appendRaw(`# ${module}  ->  wraps ${toolset.entry}\n#   payload ref: ${toolset.payloadRef}\n`);
    });
    engine.on("raw-output", ({ text }) => { appendRaw("\n" + text + "\n"); });
    engine.on("prompt", (p) => { $("#promptPane").textContent = p; });
    engine.on("insight", (f) => { upsertFinding(f, true); pushTimeline(); });
    engine.on("mitigation", (f) => upsertFinding(f));
    engine.on("finding-update", (f) => { upsertFinding(f); pushTimeline(); });
    engine.on("rescan-done", () => { refreshMetrics(); pushTimeline(); });
    engine.on("paused", (p) => {
      $("#statusPill").className = "status-pill " + (p ? "paused" : "running");
      $("#statusText").textContent = p ? "Paused" : "Running";
      $("#pauseBtn").textContent = p ? "▶ Resume" : "⏸ Pause";
    });
    engine.on("human-required", () => {
      $("#statusPill").className = "status-pill paused";
      $("#statusText").textContent = "Human needed";
    });
    engine.on("complete", () => {
      clearInterval(elapsedTimer);
      const c = engine.counts();
      $("#statusPill").className = "status-pill " + (c.open === 0 ? "done" : "paused");
      $("#statusText").textContent = c.open === 0 ? "Remediated" : (c.human ? "Human needed" : "Halted");
      $("#runBtn").disabled = false; $("#pauseBtn").disabled = true; $("#abortBtn").disabled = true;
      $("#iterBar").style.width = "100%"; $("#iterPct").textContent = "100%";
      pushLog({ ts: Date.now(), level: "ok", msg: `Session finished — iterations: ${engine.iteration}, tokens: ${fmt(engine.tokens.in + engine.tokens.out)}, est. cost $${engine.cost.toFixed(4)}.` });
    });
    // animate iteration progress bar across the 5 inner stages
    let stageOrder = ["recon", "analyze", "mitigate", "apply", "rescan"];
    engine.on("stage", ({ stage, status }) => {
      const idx = stageOrder.indexOf(stage);
      if (idx >= 0) {
        const pct = Math.round(((idx + (status === "done" ? 1 : 0.5)) / stageOrder.length) * 100);
        $("#iterBar").style.width = pct + "%"; $("#iterPct").textContent = pct + "%";
      }
    });
  }

  function pushTimeline() {
    const t = Date.now();
    tl.push("risk", t, engine.riskScore());
    tl.push("open", t, engine.counts().open);
    tl.push("tokens", t, Math.round((engine.tokens.in + engine.tokens.out) / 1000));
  }
  function appendRaw(s) { const p = $("#rawPane"); p.textContent += s; p.scrollTop = p.scrollHeight; }
  function fmt(n) { return n >= 1000 ? (n / 1000).toFixed(1) + "k" : String(n); }

  /* ---------------- controls ---------------- */
  function gatherConfig() {
    const toolsets = $$("#toolsetList input:checked").map((i) => i.value);
    const model = D.MODELS.find((m) => m.id === $("#modelSelect").value);
    return { toolsets, model, maxIter: +$("#maxIter").value, redteam: $("#redteam").checked, autoapply: $("#autoapply").checked };
  }
  function init() {
    buildToolsets(); buildModels(); buildStepper();
    tl = new window.PSCA_Charts.Timeline("#timeline");
    tl.addSeries("risk", "#ff3b5c", "left").addSeries("open", "#ffd23f", "left").addSeries("tokens", "#3ad1ff", "right");
    refreshMetrics();
    wire();

    $("#maxIter").addEventListener("input", (e) => $("#maxIterOut").textContent = e.target.value);
    $("#runBtn").addEventListener("click", () => {
      const cfg = gatherConfig();
      if (!cfg.toolsets.length) { alert("Select at least one PowerShell toolset."); return; }
      engine.run(cfg);
    });
    $("#pauseBtn").addEventListener("click", () => engine.paused ? engine.resume() : engine.pause());
    $("#abortBtn").addEventListener("click", () => engine.abort());
    $("#drawerClose").addEventListener("click", closeDrawer);
    $("#overlay").addEventListener("click", closeDrawer);
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });

    $$(".ctab").forEach((b) => b.addEventListener("click", () => {
      $$(".ctab").forEach((x) => x.classList.toggle("active", x === b));
      $$(".tab-pane").forEach((p) => p.classList.toggle("active", p.dataset.pane === b.dataset.tab));
    }));
  }

  document.addEventListener("DOMContentLoaded", init);
})();
