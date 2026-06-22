/* ============================================================================
 * PSCyberAgent — Agentic simulation engine
 * Event-driven state machine that walks the weaponize -> recon -> analyze ->
 * mitigate -> apply -> re-scan loop, emitting events the UI subscribes to.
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
  const irnd = (a, b) => Math.floor(rnd(a, b + 1));
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  class Engine {
    constructor() {
      this.listeners = {};
      this.reset();
    }
    on(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); return this; }
    emit(ev, payload) { (this.listeners[ev] || []).forEach((f) => f(payload)); }

    reset() {
      this.running = false;
      this.aborted = false;
      this.paused = false;
      this.cfg = null;
      this.iteration = 0;
      this.tokens = { in: 0, out: 0 };
      this.cost = 0;
      this.findings = [];     // active finding instances {…finding, status}
      this.history = [];      // per-iteration snapshots
      this.startTs = 0;
    }

    now() { return Date.now(); }

    log(level, msg) {
      this.emit("log", { ts: this.now(), level, msg, stage: this.stage, iter: this.iteration });
    }
    setStage(stage, status = "running") {
      this.stage = stage;
      this.emit("stage", { stage, status, ts: this.now() });
    }
    addTokens(inc, outc) {
      this.tokens.in += inc; this.tokens.out += outc;
      const m = this.cfg.model;
      this.cost += (inc / 1e6) * m.in + (outc / 1e6) * m.out;
      this.emit("tokens", { ...this.tokens, cost: this.cost });
    }
    // simulate streaming token usage over a short window
    async burnTokens(totalIn, totalOut, ms) {
      const steps = Math.max(4, Math.round(ms / 90));
      for (let i = 0; i < steps; i++) {
        if (this.aborted) return;
        await this.gate();
        this.addTokens(Math.round(totalIn / steps), Math.round(totalOut / steps));
        await sleep(ms / steps / this.cfg.model.speed);
      }
    }
    async gate() { while (this.paused && !this.aborted) await sleep(120); }

    pause() { this.paused = true; this.log("warn", "Run paused by operator."); this.emit("paused", true); }
    resume() { this.paused = false; this.log("info", "Run resumed."); this.emit("paused", false); }
    abort() { this.aborted = true; this.paused = false; this.log("err", "Run aborted by operator."); }

    /* -------- build the working finding set from selected toolsets -------- */
    buildFindings() {
      const set = [];
      this.cfg.toolsets.forEach((tsId) => {
        const ts = D.TOOLSETS.find((t) => t.id === tsId);
        (D.FINDINGS_DB[ts.findingsKey] || []).forEach((f) => {
          set.push(Object.assign({}, f, {
            toolset: ts.name, toolsetId: ts.id,
            status: "open", riskScore: D.SEVERITY[f.severity].weight,
            mitigation: D.genMitigation(f),
          }));
        });
      });
      return set;
    }

    riskScore() {
      return this.findings.filter((f) => f.status !== "fixed")
        .reduce((a, f) => a + D.SEVERITY[f.severity].weight, 0);
    }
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
      this.reset();
      this.cfg = cfg;
      this.running = true;
      this.startTs = this.now();
      this.emit("start", cfg);

      // INIT
      this.setStage("init");
      this.log("info", `Operator session against ${D.ORG.forest} | model=${cfg.model.name} (${cfg.model.hosting}) | toolsets=${cfg.toolsets.length}`);
      await this.burnTokens(800, 200, 700);
      this.findings = this.buildFindings();
      this.log("info", `Loaded ${this.findings.length} candidate checks from selected toolsets.`);
      this.setStage("init", "done");

      // WEAPONIZE
      this.setStage("weaponize");
      for (const tsId of cfg.toolsets) {
        if (this.aborted) break;
        await this.gate();
        const ts = D.TOOLSETS.find((t) => t.id === tsId);
        this.log("info", `Wrapping ${ts.name} (${ts.entry}) with agentic harness…`);
        this.emit("weaponized", {
          toolset: ts,
          module: `Invoke-PSCA-${ts.name.replace(/[^A-Za-z0-9]/g, "")}`,
        });
        await this.burnTokens(1200, 900, 600);
      }
      this.log("ok", "Weaponized modules built: original payload refs + agentic capability shims.");
      this.setStage("weaponize", "done");

      // ===== iterative remediation loop =====
      const maxIter = cfg.maxIter || 5;
      let stop = false;
      while (!stop && !this.aborted) {
        this.iteration++;
        this.emit("iteration", { iter: this.iteration, max: maxIter });
        this.log("info", `──── Iteration ${this.iteration}/${maxIter} ────`);

        await this.stageRecon();
        if (this.aborted) break;
        await this.stageAnalyze();
        if (this.aborted) break;
        await this.stageMitigate();
        if (this.aborted) break;
        await this.stageApply();
        if (this.aborted) break;
        await this.stageRescan();
        if (this.aborted) break;

        const c = this.counts();
        this.snapshot();

        if (c.open === 0) { this.log("ok", "All findings remediated. Loop complete."); stop = true; }
        else if (c.open === c.human) {
          this.log("warn", `Remaining ${c.human} finding(s) require human interaction (change window / Tier-0 approval). Halting loop.`);
          this.emit("human-required", this.findings.filter((f) => f.status === "needs-human"));
          stop = true;
        } else if (this.iteration >= maxIter) {
          this.log("warn", "Max iterations reached. Halting and handing off to operator.");
          stop = true;
        } else {
          this.log("info", "Open findings remain — feeding last results + errors back into the agent to refine mitigations.");
        }
        await sleep(400);
      }

      this.running = false;
      this.setStage("rescan", "done");
      this.emit("complete", { findings: this.findings, history: this.history, tokens: this.tokens, cost: this.cost, iterations: this.iteration });
    }

    async stageRecon() {
      this.setStage("recon");
      for (const tsId of this.cfg.toolsets) {
        if (this.aborted) return; await this.gate();
        const ts = D.TOOLSETS.find((t) => t.id === tsId);
        this.log("cmd", `> Invoke-PSCA-${ts.name.replace(/[^A-Za-z0-9]/g, "")} -Target ${D.ORG.forest} -Collect All`);
        await sleep(rnd(250, 500) / this.cfg.model.speed);
        // sporadic transient error to make the loop feel alive
        if (Math.random() < 0.18) {
          this.log("err", `[${ts.name}] WinRM timeout on a remote host — retrying with -SessionOption SkipCACheck…`);
          this.emit("error-event", { stage: "recon", toolset: ts.name, msg: "WinRM timeout (auto-retried)" });
          await sleep(250);
        }
        this.emit("raw-output", { toolset: ts.id, text: D.RAW_OUTPUT_SAMPLES[ts.findingsKey] || "" });
      }
      const openNow = this.findings.filter((f) => f.status === "open" || f.status === "reopened");
      this.log("ok", `Recon complete — ${openNow.length} open data points collected.`);
      this.setStage("recon", "done");
    }

    async stageAnalyze() {
      this.setStage("analyze");
      this.log("info", `Crafting analysis prompt for ${this.cfg.model.name}…`);
      const open = this.findings.filter((f) => f.status === "open" || f.status === "reopened");
      // prompt sizing scales with data volume
      const inTok = 2400 + open.length * 320 + (this.iteration > 1 ? 1500 : 0);
      const outTok = 900 + open.length * 240;
      this.emit("prompt", this.craftPrompt(open));
      await this.burnTokens(inTok, outTok, 1400);
      // surface findings as "insights" one by one
      for (const f of open) {
        if (this.aborted) return; await this.gate();
        if (f.status === "open") f.status = "triaged";
        this.emit("insight", f);
        this.log("find", `[${f.severity}] ${f.id} ${f.title} — ${f.attack} @ ${f.asset}`);
        await sleep(rnd(90, 200));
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
        await this.burnTokens(700, 1100, 250);
        this.emit("mitigation", f);
        this.log("info", `  + ${f.id}: sigma+yara+nuclei rules, remediation script${f.mitigation.kb ? ", patch " + f.mitigation.kb : ""}, attack-path mapped`);
        f.status = "mitigation-ready";
      }
      this.log("ok", "Mitigation bundle generated (detections + remediation + red-team attack paths).");
      this.setStage("mitigate", "done");
    }

    async stageApply() {
      this.setStage("apply");
      const todo = this.findings.filter((f) => f.status === "mitigation-ready");
      for (const f of todo) {
        if (this.aborted) return; await this.gate();
        this.log("cmd", `> Apply-PSCAMitigation -Finding ${f.id}  # ${f.resolution.toUpperCase()}`);
        await sleep(rnd(150, 320));
        if (f.resolution === "kb") {
          this.log("info", `  Installing ${f.mitigation.kb} via PSWindowsUpdate (reboot pending)…`);
          f.status = "applied-pending"; f._fixIn = this.iteration; // resolves next rescan
        } else if (f.resolution === "human") {
          this.log("warn", `  ${f.id} requires human approval — opening change ticket, not auto-applied.`);
          f.status = "needs-human";
        } else if (f.resolution === "partial") {
          // partial fix: reduce severity, leave residual
          if (!f._partial) {
            this.log("info", `  Partial control applied for ${f.id} — residual risk remains, will refine next loop.`);
            f._partial = true; f.status = "applied-pending"; f._fixIn = this.iteration;
          }
        } else {
          // occasional apply failure -> error fed back into next loop
          if (Math.random() < 0.12 && this.iteration === 1) {
            this.log("err", `  Apply-PSCAMitigation failed for ${f.id}: Access denied (RemoteRegistry). Will retry with elevated runspace.`);
            this.emit("error-event", { stage: "apply", toolset: f.toolset, msg: `${f.id} apply failed (access denied)` });
            f.status = "reopened";
          } else {
            this.log("ok", `  ${f.id} remediation applied successfully.`);
            f.status = "applied-pending"; f._fixIn = this.iteration;
          }
        }
        this.emit("finding-update", f);
        this.emit("apply-rules", { finding: f.id, sigma: true, yara: true, nuclei: true });
      }
      this.log("ok", "Mitigation application pass complete.");
      this.setStage("apply", "done");
    }

    async stageRescan() {
      this.setStage("rescan");
      this.log("info", "Re-running weaponized toolsets to verify remediation…");
      for (const tsId of this.cfg.toolsets) {
        if (this.aborted) return; await this.gate();
        await sleep(rnd(150, 300) / this.cfg.model.speed);
      }
      // resolve pending fixes applied this iteration
      this.findings.forEach((f) => {
        if (f.status === "applied-pending" && f._fixIn === this.iteration) {
          if (f.resolution === "partial" && f.severity !== "Low") {
            // downgrade once, then fix next loop
            const order = ["Critical", "High", "Medium", "Low"];
            const i = order.indexOf(f.severity);
            f.severity = order[Math.min(i + 1, 3)];
            f.riskScore = D.SEVERITY[f.severity].weight;
            f.status = "reopened";
            this.log("info", `  ${f.id} verified reduced -> now ${f.severity}.`);
          } else {
            f.status = "fixed";
            this.log("ok", `  ${f.id} verified FIXED.`);
          }
          this.emit("finding-update", f);
        }
      });
      // small chance a reopened finding gets fixed on retry
      this.findings.filter((f) => f.status === "reopened").forEach((f) => {
        if (Math.random() < 0.7) { f.status = "triaged"; } // will be re-mitigated next loop
      });
      const c = this.counts();
      this.log("ok", `Re-scan done — open: ${c.open} (C:${c.Critical} H:${c.High} M:${c.Medium} L:${c.Low}), fixed: ${c.fixed}.`);
      this.emit("rescan-done", c);
      this.setStage("rescan", "done");
    }

    craftPrompt(open) {
      const sample = open.slice(0, 3).map((f) => `- ${f.id} ${f.title} (${f.attack}) @ ${f.asset}`).join("\n");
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
      this.history.push({
        iter: this.iteration, ts: this.now(),
        risk: this.riskScore(), open: c.open, fixed: c.fixed,
        tokensIn: this.tokens.in, tokensOut: this.tokens.out, cost: this.cost,
      });
    }
  }

  window.PSCA_Engine = Engine;
  window.PSCA_STAGES = STAGES;
})();
