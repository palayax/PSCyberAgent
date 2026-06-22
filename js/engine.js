/* ============================================================================
 * PSCyberAgent — Agentic simulation engine
 * Event-driven state machine that walks the weaponize -> recon -> analyze ->
 * mitigate -> apply -> re-scan loop, emitting events the UI subscribes to.
 *
 * Each finding records a full STATE HISTORY (status/severity over time) so the
 * timeline can be scrubbed to reconstruct the state of every finding at any
 * instant. Remediation behaviors model realistic dynamics: flaky fixes that
 * fail then succeed, controls that drift back (regress), phased/partial fixes,
 * patch+reboot, human gates, and fixes that reveal new findings.
 * Pure simulation: no real commands run, no real LLM is called.
 * ==========================================================================*/
(function () {
  const D = window.PSCA_DATA;

  const STAGES = [
    { id: "init",       label: "Initialize" },
    { id: "weaponize",  label: "Weaponize Toolset" },
    { id: "recon",      label: "Recon / Scan" },
    { id: "analyze",    label: "LLM Analysis" },
    { id: "mitigate",   label: "Generate Mitigations" },
    { id: "apply",      label: "Apply Mitigations" },
    { id: "rescan",     label: "Re-scan & Verify" },
  ];

  const rnd = (a, b) => a + Math.random() * (b - a);
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const SEVS = ["Critical", "High", "Medium", "Low"];

  class Engine {
    constructor() { this.listeners = {}; this.reset(); }
    on(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); return this; }
    emit(ev, p) { (this.listeners[ev] || []).forEach((f) => f(p)); }

    reset() {
      this.running = false; this.aborted = false; this.paused = false;
      this.cfg = null; this.iteration = 0;
      this.tokens = { in: 0, out: 0 }; this.cost = 0;
      this.findings = [];        // active finding instances
      this.hiddenPool = {};      // id -> finding (not yet revealed)
      this._revealQueue = [];    // hidden ids to inject next recon
      this.history = [];         // per-iteration aggregate snapshots
      this.iterStarts = [];      // timestamps of iteration boundaries
      this.startTs = 0;
    }
    now() { return Date.now(); }

    /* ---------------- core helpers ---------------- */
    log(level, msg) { this.emit("log", { ts: this.now(), level, msg, stage: this.stage, iter: this.iteration }); }
    setStage(stage, status = "running") { this.stage = stage; this.emit("stage", { stage, status, ts: this.now() }); }

    addTokens(i, o) {
      this.tokens.in += i; this.tokens.out += o;
      const m = this.cfg.model;
      this.cost += (i / 1e6) * m.in + (o / 1e6) * m.out;
      this.emit("tokens", { ...this.tokens, cost: this.cost });
    }
    async burnTokens(ti, to, ms) {
      const steps = Math.max(4, Math.round(ms / 90));
      for (let i = 0; i < steps; i++) {
        if (this.aborted) return; await this.gate();
        this.addTokens(Math.round(ti / steps), Math.round(to / steps));
        await sleep(ms / steps / this.cfg.model.speed);
      }
    }
    async gate() { while (this.paused && !this.aborted) await sleep(120); }
    pause() { this.paused = true; this.log("warn", "Run paused by operator."); this.emit("paused", true); }
    resume() { this.paused = false; this.log("info", "Run resumed."); this.emit("paused", false); }
    abort() { this.aborted = true; this.paused = false; this.log("err", "Run aborted by operator."); }

    // record a state transition into the finding's own timeline
    setStatus(f, status, opts = {}) {
      if (opts.severity && opts.severity !== f.severity) { f.severity = opts.severity; f.riskScore = D.SEVERITY[f.severity].weight; }
      f.status = status;
      const entry = { t: this.now(), iter: this.iteration, stage: this.stage, status, severity: f.severity, note: opts.note || "" };
      (f.history = f.history || []).push(entry);
      this.emit("finding-update", f);
      if (opts.event) this.emit("finding-event", { t: entry.t, iter: this.iteration, fid: f.id, kind: opts.event, label: opts.note || status, severity: f.severity });
    }

    buildFindings() {
      const set = [];
      this.cfg.toolsets.forEach((tsId) => {
        const ts = D.TOOLSETS.find((t) => t.id === tsId);
        (D.FINDINGS_DB[ts.findingsKey] || []).forEach((f) => {
          set.push(this.instantiate(f, ts));
        });
      });
      // stage hidden findings whose owning toolset is in scope
      Object.values(D.HIDDEN_FINDINGS).forEach((hf) => {
        const meta = D.FINDING_META[hf.id] || {};
        if (this.cfg.toolsets.includes(meta.toolsetId)) {
          const ts = D.TOOLSETS.find((t) => t.id === meta.toolsetId);
          this.hiddenPool[hf.id] = this.instantiate(hf, ts);
        }
      });
      return set;
    }
    instantiate(f, ts) {
      return Object.assign({}, f, {
        toolset: ts.name, toolsetId: ts.id,
        status: "open", severity: f.severity, riskScore: D.SEVERITY[f.severity].weight,
        behavior: f.behavior || (f.resolution === "kb" ? "kb" : f.resolution === "human" ? "human" : "auto"),
        attempts: 0, _discovered: false, _regressPending: false, _regressed: false, _fixIn: null,
        history: [], mitigation: D.genMitigation(f),
      });
    }

    riskScore() { return this.findings.filter((f) => f.status !== "fixed").reduce((a, f) => a + D.SEVERITY[f.severity].weight, 0); }
    counts() {
      const c = { Critical: 0, High: 0, Medium: 0, Low: 0, fixed: 0, human: 0, open: 0 };
      this.findings.forEach((f) => {
        if (f.status === "fixed") c.fixed++;
        else { c[f.severity]++; c.open++; if (f.status === "needs-human") c.human++; }
      });
      return c;
    }

    /* ===================== main run ===================== */
    async run(cfg) {
      this.reset(); this.cfg = cfg; this.running = true; this.startTs = this.now();
      this.emit("start", cfg);

      this.setStage("init");
      this.log("info", `Operator session against ${D.ORG.forest} | model=${cfg.model.name} (${cfg.model.hosting}) | toolsets=${cfg.toolsets.length}`);
      await this.burnTokens(800, 200, 700);
      this.findings = this.buildFindings();
      this.log("info", `Loaded ${this.findings.length} candidate checks (+${Object.keys(this.hiddenPool).length} latent) from selected toolsets.`);
      this.setStage("init", "done");

      this.setStage("weaponize");
      for (const tsId of cfg.toolsets) {
        if (this.aborted) break; await this.gate();
        const ts = D.TOOLSETS.find((t) => t.id === tsId);
        this.log("info", `Wrapping ${ts.name} (${ts.entry}) with agentic harness…`);
        this.emit("weaponized", { toolset: ts, module: `Invoke-PSCA-${ts.name.replace(/[^A-Za-z0-9]/g, "")}` });
        await this.burnTokens(1200, 900, 600);
      }
      this.log("ok", "Weaponized modules built: original payload refs + agentic capability shims.");
      this.setStage("weaponize", "done");

      const maxIter = cfg.maxIter || 5;
      let stop = false;
      while (!stop && !this.aborted) {
        this.iteration++;
        this.iterStarts.push(this.now());
        this.emit("iteration", { iter: this.iteration, max: maxIter, ts: this.now() });
        this.log("info", `──── Iteration ${this.iteration}/${maxIter} ────`);

        await this.stageRecon();      if (this.aborted) break;
        await this.stageAnalyze();    if (this.aborted) break;
        await this.stageMitigate();   if (this.aborted) break;
        await this.stageApply();      if (this.aborted) break;
        await this.stageRescan();     if (this.aborted) break;
        this.snapshot();

        const c = this.counts();
        const settled = (c.open === c.human) && this._revealQueue.length === 0 &&
                        !this.findings.some((f) => f._regressPending);
        if (settled && c.human === 0) { this.log("ok", "All findings remediated and verified. Loop complete."); stop = true; }
        else if (settled && c.human > 0) {
          this.log("warn", `Remaining ${c.human} finding(s) require human interaction (change window / Tier-0 approval). Halting loop.`);
          this.emit("human-required", this.findings.filter((f) => f.status === "needs-human"));
          stop = true;
        } else if (this.iteration >= maxIter) { this.log("warn", "Max iterations reached. Halting and handing off to operator."); stop = true; }
        else this.log("info", "Open / unstable findings remain — feeding last results + errors back into the agent to refine mitigations.");
        await sleep(380);
      }
      this.running = false; this.setStage("rescan", "done");
      this.emit("complete", { findings: this.findings, history: this.history, tokens: this.tokens, cost: this.cost, iterations: this.iteration });
    }

    /* ---------------- stages ---------------- */
    async stageRecon() {
      this.setStage("recon");

      // inject findings revealed by fixes in the previous iteration
      while (this._revealQueue.length) {
        const id = this._revealQueue.shift();
        const f = this.hiddenPool[id];
        if (!f) continue;
        delete this.hiddenPool[id];
        this.findings.push(f);
        this.log("warn", `New attack surface uncovered post-remediation: ${f.id} ${f.title}`);
        this.setStatus(f, "open", { note: `revealed after ${f.reveals || "prior"} remediation`, event: "revealed" });
      }
      // config drift: previously-fixed controls that reverted
      this.findings.forEach((f) => {
        if (f._regressPending) {
          f._regressPending = false; f._regressed = true;
          this.setStatus(f, "reopened", { severity: f._origSeverity || f.severity, note: "config drift — control reverted by lingering GPO", event: "drift" });
          this.log("err", `[drift] ${f.id} reverted to vulnerable state (GPO re-applied). Re-queueing for hardened remediation.`);
          this.emit("error-event", { stage: "recon", toolset: f.toolset, msg: `${f.id} drifted back (GPO re-applied)` });
        }
      });

      for (const tsId of this.cfg.toolsets) {
        if (this.aborted) return; await this.gate();
        const ts = D.TOOLSETS.find((t) => t.id === tsId);
        this.log("cmd", `> Invoke-PSCA-${ts.name.replace(/[^A-Za-z0-9]/g, "")} -Target ${D.ORG.forest} -Collect All`);
        await sleep(rnd(220, 460) / this.cfg.model.speed);
        if (Math.random() < 0.15) {
          this.log("err", `[${ts.name}] WinRM timeout on a remote host — retrying with -SessionOption SkipCACheck…`);
          this.emit("error-event", { stage: "recon", toolset: ts.name, msg: "WinRM timeout (auto-retried)" });
          await sleep(220);
        }
        this.emit("raw-output", { toolset: ts.id, text: D.RAW_OUTPUT_SAMPLES[ts.findingsKey] || "" });
      }
      const open = this.findings.filter((f) => f.status === "open" || f.status === "reopened");
      this.log("ok", `Recon complete — ${open.length} open data points collected.`);
      this.setStage("recon", "done");
    }

    async stageAnalyze() {
      this.setStage("analyze");
      this.log("info", `Crafting analysis prompt for ${this.cfg.model.name}…`);
      const open = this.findings.filter((f) => f.status === "open" || f.status === "reopened");
      const inTok = 2400 + open.length * 320 + (this.iteration > 1 ? 1600 : 0);
      const outTok = 900 + open.length * 240;
      this.emit("prompt", this.craftPrompt(open));
      await this.burnTokens(inTok, outTok, 1300);
      for (const f of open) {
        if (this.aborted) return; await this.gate();
        const fresh = !f._discovered;
        f._discovered = true;
        this.setStatus(f, "triaged", { note: fresh ? "discovered & triaged by LLM" : "re-triaged after failed/drift", event: fresh ? "discovered" : "" });
        if (fresh) this.emit("insight", f);
        this.log("find", `[${f.severity}] ${f.id} ${f.title} — ${f.attack} @ ${f.asset}`);
        await sleep(rnd(80, 170));
      }
      this.log("ok", `LLM returned ${open.length} actionable insights (risk score ${this.riskScore()}).`);
      this.setStage("analyze", "done");
    }

    async stageMitigate() {
      this.setStage("mitigate");
      const todo = this.findings.filter((f) => f.status === "triaged");
      this.log("info", `Synthesizing Sigma / YARA / Nuclei + PowerShell remediation for ${todo.length} findings…`);
      for (const f of todo) {
        if (this.aborted) return; await this.gate();
        await this.burnTokens(700, 1100, 220);
        const refine = f.attempts > 0 ? " (refined from prior loop error)" : "";
        this.setStatus(f, "mitigation-ready", { note: "mitigation bundle generated" + refine });
        this.log("info", `  + ${f.id}: sigma+yara+nuclei rules, remediation script${f.mitigation.kb ? ", patch " + f.mitigation.kb : ""}, attack-path mapped${refine}`);
      }
      this.log("ok", "Mitigation bundle generated (detections + remediation + red-team attack paths).");
      this.setStage("mitigate", "done");
    }

    async stageApply() {
      this.setStage("apply");
      const todo = this.findings.filter((f) => f.status === "mitigation-ready");
      for (const f of todo) {
        if (this.aborted) return; await this.gate();
        f.attempts++;
        this.log("cmd", `> Apply-PSCAMitigation -Finding ${f.id}  # ${f.behavior.toUpperCase()} (attempt ${f.attempts})`);
        await sleep(rnd(140, 300));

        switch (f.behavior) {
          case "human":
            this.setStatus(f, "needs-human", { note: "auto-apply blocked — change ticket opened", event: "human" });
            this.log("warn", `  ${f.id} requires human approval — opening change ticket, not auto-applied.`);
            break;
          case "flaky":
            if (f.attempts === 1) {
              this.setStatus(f, "reopened", { note: "apply FAILED — target locked / access denied; will retry next loop", event: "failed" });
              this.log("err", `  Apply-PSCAMitigation failed for ${f.id}: target in use (ERROR_SHARING_VIOLATION). Scheduling elevated retry.`);
              this.emit("error-event", { stage: "apply", toolset: f.toolset, msg: `${f.id} apply failed (locked) — retry queued` });
            } else {
              this.scheduleFix(f, "  retry succeeded — stopped/locked resource released, remediation applied.");
            }
            break;
          case "kb":
            this.setStatus(f, "applied-pending", { note: `installing ${f.mitigation.kb} — reboot pending` });
            f._fixIn = this.iteration + 1; // verified after reboot, next loop
            this.log("info", `  Staging ${f.mitigation.kb} via PSWindowsUpdate — verification deferred to next loop (reboot pending).`);
            break;
          case "regress":
            if (!f._origSeverity) f._origSeverity = f.severity;
            this.scheduleFix(f, "  remediation applied" + (f._regressed ? " — drift source (GPO link) disabled this time." : "."));
            if (!f._regressed) f._willDrift = true; // will revert before next recon
            break;
          case "partial":
            this.setStatus(f, "applied-pending", { note: "phased control applied — residual risk, refine next loop" });
            f._fixIn = this.iteration;
            this.log("info", `  Partial/phased control applied for ${f.id} — residual risk remains, will tighten next loop.`);
            break;
          case "reveals":
            this.scheduleFix(f, "  remediation applied — deeper enumeration scheduled to confirm no sibling exposure.");
            break;
          default: // auto
            this.scheduleFix(f, `  ${f.id} remediation applied successfully.`);
        }
        this.emit("apply-rules", { finding: f.id, sigma: true, yara: true, nuclei: true });
      }
      this.log("ok", "Mitigation application pass complete (detections deployed to SIEM/EDR).");
      this.setStage("apply", "done");
    }

    scheduleFix(f, msg) {
      this.setStatus(f, "applied-pending", { note: "remediation applied — awaiting verification" });
      f._fixIn = this.iteration;
      this.log("ok", msg);
    }

    async stageRescan() {
      this.setStage("rescan");
      this.log("info", "Re-running weaponized toolsets to verify remediation…");
      for (const tsId of this.cfg.toolsets) { if (this.aborted) return; await this.gate(); await sleep(rnd(120, 260) / this.cfg.model.speed); }

      this.findings.forEach((f) => {
        if (f.status !== "applied-pending" || f._fixIn !== this.iteration) return;

        if (f.behavior === "partial" && f.severity !== "Low") {
          const i = SEVS.indexOf(f.severity);
          const next = SEVS[Math.min(i + 1, 3)];
          this.setStatus(f, "reopened", { severity: next, note: `verified reduced — now ${next}, continue hardening`, event: "reduced" });
          this.log("info", `  ${f.id} verified reduced -> ${next}.`);
        } else if (f.behavior === "regress" && f._willDrift) {
          f._willDrift = false; f._regressPending = true;
          this.setStatus(f, "fixed", { note: "verified fixed (temporarily — drift expected)", event: "fixed" });
          this.log("ok", `  ${f.id} verified FIXED (watch for config drift).`);
        } else if (f.behavior === "reveals") {
          this.setStatus(f, "fixed", { note: "verified fixed", event: "fixed" });
          if (f.reveals) { this._revealQueue.push(f.reveals); this.log("warn", `  ${f.id} fixed — agent flags a possible sibling misconfig to enumerate next loop.`); }
          else this.log("ok", `  ${f.id} verified FIXED.`);
        } else {
          this.setStatus(f, "fixed", { note: "verified fixed", event: "fixed" });
          this.log("ok", `  ${f.id} verified FIXED.`);
        }
        f._fixIn = null;
      });

      const c = this.counts();
      this.log("ok", `Re-scan done — open: ${c.open} (C:${c.Critical} H:${c.High} M:${c.Medium} L:${c.Low}), fixed: ${c.fixed}.`);
      this.emit("rescan-done", c);
      this.setStage("rescan", "done");
    }

    craftPrompt(open) {
      const sample = open.slice(0, 3).map((f) => `- ${f.id} ${f.title} (${f.attack}) @ ${f.asset}${f.attempts ? "  [retry: " + (f.history.slice(-2)[0] || {}).note + "]" : ""}`).join("\n");
      return `SYSTEM: You are PSCyberAgent, an autonomous AD security remediation agent for ${D.ORG.name}.
Operating on toolset output below. For each finding return: risk rating, business impact,
a PowerShell remediation, Sigma+YARA+Nuclei detections, and a red-team attack path (eval only).
${this.iteration > 1 ? "Prior loop residuals + apply errors are included — refine accordingly.\n" : ""}
USER: Toolset findings (${open.length} open):
${sample}${open.length > 3 ? `\n  …and ${open.length - 3} more` : ""}

Return actionable JSON keyed by finding id.`;
    }

    snapshot() {
      const c = this.counts();
      this.history.push({ iter: this.iteration, ts: this.now(), risk: this.riskScore(), open: c.open, fixed: c.fixed, tokensIn: this.tokens.in, tokensOut: this.tokens.out, cost: this.cost });
    }

    // reconstruct each finding's state at an absolute timestamp (for scrubbing)
    stateAt(t) {
      return this.findings.map((f) => {
        const hist = (f.history || []).filter((h) => h.t <= t);
        if (!hist.length) return null; // not yet discovered at time t
        const last = hist[hist.length - 1];
        return { f, status: last.status, severity: last.severity, note: last.note, iter: last.iter };
      }).filter(Boolean);
    }
  }

  window.PSCA_Engine = Engine;
  window.PSCA_STAGES = STAGES;
})();
