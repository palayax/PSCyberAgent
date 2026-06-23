/* ============================================================================
 * PSCyberAgent — Agentic simulation engine
 * Event-driven state machine that walks the weaponize -> recon -> analyze ->
 * mitigate -> apply -> re-scan loop, emitting events the UI subscribes to.
 *
 * Emits a single unified, timestamped CONSOLE stream covering every activity:
 * toolset CLI invocation + STDOUT/STDERR, LLM request/reply, remediation
 * script invocation + output, and agent milestones. Each finding also records
 * a full STATE HISTORY so the timeline can reconstruct the state of every
 * finding — and the console transcript — at any instant.
 *
 * Remediation behaviors model realistic dynamics: flaky fixes that fail then
 * succeed, controls that drift back (regress), phased/partial fixes, patch +
 * reboot, human gates, and fixes that reveal new findings.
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
      this.findings = []; this.hiddenPool = {}; this._revealQueue = [];
      this.history = []; this.iterStarts = []; this.startTs = 0;
      this._chg = 0;
      this._pausedTotal = 0; this._pauseStart = 0;
    }
    // virtual clock: excludes paused time so the timeline truly freezes on pause
    now() { return Date.now() - this._pausedTotal - (this.paused ? (Date.now() - this._pauseStart) : 0); }

    /* ---------------- unified console + agent log ---------------- */
    // kind: agent | toolset | llm | remediation
    // type: info|ok|warn|err|cmd|find|stdout|stderr|request|reply|script|output
    console(kind, type, text, fid) {
      this.emit("console", { t: this.now(), iter: this.iteration, stage: this.stage, kind, type, text, fid: fid || null });
    }
    log(level, msg) { this.console("agent", level, msg); }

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
    pause() { if (this.paused) return; this._pauseStart = Date.now(); this.paused = true; this.log("warn", "Run paused by operator."); this.emit("paused", true); }
    resume() { if (!this.paused) return; this._pausedTotal += Date.now() - this._pauseStart; this.paused = false; this.log("info", "Run resumed."); this.emit("paused", false); }
    abort() { this.aborted = true; this.paused = false; this.log("err", "Run aborted by operator."); }

    setStatus(f, status, opts = {}) {
      if (opts.severity && opts.severity !== f.severity) { f.severity = opts.severity; f.riskScore = D.SEVERITY[f.severity].weight; }
      f.status = status;
      const entry = { t: this.now(), iter: this.iteration, stage: this.stage, status, severity: f.severity, note: opts.note || "" };
      (f.history = f.history || []).push(entry);
      this.emit("finding-update", f);
      if (opts.event) this.emit("finding-event", { t: entry.t, iter: this.iteration, fid: f.id, kind: opts.event, label: `${f.id} ${opts.event} — ${f.title}`, severity: f.severity });
    }

    buildFindings() {
      const set = [];
      this.cfg.toolsets.forEach((tsId) => {
        const ts = D.TOOLSETS.find((t) => t.id === tsId);
        (D.FINDINGS_DB[ts.findingsKey] || []).forEach((f) => set.push(this.instantiate(f, ts)));
      });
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
        toolset: ts.name, toolsetId: ts.id, toolsetEntry: ts.entry,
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
      this.target = cfg.target || {}; this.auth = cfg.auth || {}; this.prompts = cfg.prompts || {};
      this.forest = (this.target.domain && this.target.domain.trim()) || D.ORG.forest;
      this.emit("start", cfg);

      this.setStage("init");
      this.log("info", `Operator session against ${this.forest} | model=${cfg.model.name} (${cfg.model.hosting}) | toolsets=${cfg.toolsets.length}`);
      this.console("agent", "info", `PSCyberAgent runspace initialized · PSVersion 7.4 · ExecutionPolicy Bypass · org=${D.ORG.name}`);
      const tgt = this.target.host || D.ORG.dc;
      this.console("agent", "info", `Target ${tgt} (${this.forest}) · auth=${this.auth.method || "NTLM"} · principal=${this.auth.user ? (this.forest.split(".")[0].toUpperCase() + "\\" + this.auth.user) : "(integrated)"}`);
      if (this.auth.hasSecret) this.console("agent", "info", "Credential loaded into session vault (masked, never transmitted).");
      if (this.auth.hasKey) this.console("agent", "info", "Certificate / SSH key loaded (fingerprint elided).");
      await this.burnTokens(800, 200, 700);
      this.findings = this.buildFindings();
      this.log("info", `Loaded ${this.findings.length} candidate checks (+${Object.keys(this.hiddenPool).length} latent) from selected toolsets.`);
      this.setStage("init", "done");

      this.setStage("weaponize");
      for (const tsId of cfg.toolsets) {
        if (this.aborted) break; await this.gate();
        const ts = D.TOOLSETS.find((t) => t.id === tsId);
        const mod = `Invoke-PSCA-${ts.name.replace(/[^A-Za-z0-9]/g, "")}`;
        this.log("info", `Wrapping ${ts.name} (${ts.entry}) with agentic harness…`);
        this.console("toolset", "cmd", `PS> Import-Module .\\${mod}.psm1   # wraps ${ts.entry}`);
        this.console("toolset", "stdout", `[+] ${mod} loaded\n[+] payload ref : ${ts.payloadRef}\n[+] capabilities: autonomous-collect, json-emit, agent-feedback, remediate, verify`, null);
        this.emit("weaponized", { toolset: ts, module: mod });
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
        const settled = (c.open === c.human) && this._revealQueue.length === 0 && !this.findings.some((f) => f._regressPending);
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

      while (this._revealQueue.length) {
        const id = this._revealQueue.shift(); const f = this.hiddenPool[id];
        if (!f) continue; delete this.hiddenPool[id]; this.findings.push(f);
        this.log("warn", `New attack surface uncovered post-remediation: ${f.id} ${f.title}`);
        this.setStatus(f, "open", { note: `revealed after ${f.reveals || "prior"} remediation`, event: "revealed" });
      }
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
        const mod = `Invoke-PSCA-${ts.name.replace(/[^A-Za-z0-9]/g, "")}`;
        this.console("toolset", "cmd", `PS> ${mod} -Target ${this.forest} -Collect All -OutputFormat JSON`);
        await sleep(rnd(220, 460) / this.cfg.model.speed);
        if (Math.random() < 0.15) {
          this.console("toolset", "stderr", `${mod} : [WinRM] Connecting to remote server WS12-APP failed: operation timed out.\n    + CategoryInfo: OpenError: (WS12-APP:String) [], PSRemotingTransportException\nRetrying with -SessionOption (SkipCACheck, SkipCNCheck)…`);
          this.emit("error-event", { stage: "recon", toolset: ts.name, msg: "WinRM timeout (auto-retried)" });
          await sleep(220);
        }
        this.console("toolset", "stdout", D.RAW_OUTPUT_SAMPLES[ts.findingsKey] || "(no output)", null);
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

      this.console("llm", "request", this.craftPrompt(open));
      await this.burnTokens(inTok, outTok, 1300);
      this.console("llm", "reply", this.craftReply(open));

      for (const f of open) {
        if (this.aborted) return; await this.gate();
        const fresh = !f._discovered; f._discovered = true;
        this.setStatus(f, "triaged", { note: fresh ? "discovered & triaged by LLM" : "re-triaged after failed/drift", event: fresh ? "discovered" : "" });
        this.log("find", `[${f.severity}] ${f.id} ${f.title} — ${f.attack} @ ${f.asset}`);
        await sleep(rnd(70, 150));
      }
      this.log("ok", `LLM returned ${open.length} actionable insights (risk score ${this.riskScore()}). Tokens this call ≈ ${inTok}/${outTok} in/out.`);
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
        this.console("remediation", "cmd", `PS> Apply-PSCAMitigation -Finding ${f.id} -Behavior ${f.behavior} -Attempt ${f.attempts}`);
        this.console("remediation", "script", f.mitigation.remediation, f.id);
        await sleep(rnd(150, 320));

        switch (f.behavior) {
          case "human":
            this.console("remediation", "output", `[HOLD] auto-apply blocked. Opened change request CHG-${1000 + this._chg++} (approver: Tier-0 / CAB). Not executed.`, f.id);
            this.setStatus(f, "needs-human", { note: "auto-apply blocked — change ticket opened", event: "human" });
            this.log("warn", `  ${f.id} requires human approval — opening change ticket, not auto-applied.`);
            break;
          case "flaky":
            if (f.attempts === 1) {
              this.console("remediation", "stderr", `icacls : The process cannot access the file because it is being used by another process. (ERROR_SHARING_VIOLATION 32)\nApply-PSCAMitigation : remediation FAILED for ${f.id} — target locked. Scheduling elevated retry next loop.`, f.id);
              this.setStatus(f, "reopened", { note: "apply FAILED — target locked / access denied; will retry next loop", event: "failed" });
              this.emit("error-event", { stage: "apply", toolset: f.toolset, msg: `${f.id} apply failed (locked) — retry queued` });
            } else {
              this.console("remediation", "output", `Stop-Service: target released. processed 1 service. icacls: Successfully processed 1 files.\nValidation: PASS.`, f.id);
              this.scheduleFix(f, "  retry succeeded — stopped/locked resource released, remediation applied.");
            }
            break;
          case "kb":
            this.console("remediation", "output", `Get-WindowsUpdate: ${f.mitigation.kb} downloaded (1/1). Install-WindowsUpdate: staged. RebootRequired = True (deferred to maintenance window).`, f.id);
            this.setStatus(f, "applied-pending", { note: `installing ${f.mitigation.kb} — reboot pending` });
            f._fixIn = this.iteration + 1;
            this.log("info", `  Staging ${f.mitigation.kb} via PSWindowsUpdate — verification deferred to next loop (reboot pending).`);
            break;
          case "regress":
            if (!f._origSeverity) f._origSeverity = f.severity;
            this.console("remediation", "output", `Set-*: applied. ${f._regressed ? "GPO link disabled (drift source removed). " : ""}Validation: PASS.`, f.id);
            this.scheduleFix(f, "  remediation applied" + (f._regressed ? " — drift source (GPO link) disabled this time." : "."));
            if (!f._regressed) f._willDrift = true;
            break;
          case "partial":
            this.console("remediation", "output", `Phase ${4 - SEVS.indexOf(f.severity)} control applied. Residual risk present — scheduling tighter control next loop.`, f.id);
            this.setStatus(f, "applied-pending", { note: "phased control applied — residual risk, refine next loop" });
            f._fixIn = this.iteration;
            this.log("info", `  Partial/phased control applied for ${f.id} — residual risk remains, will tighten next loop.`);
            break;
          case "reveals":
            this.console("remediation", "output", `Set-CATemplate: applied. Validation: PASS. Queuing deeper enumeration to confirm no sibling template exposure.`, f.id);
            this.scheduleFix(f, "  remediation applied — deeper enumeration scheduled to confirm no sibling exposure.");
            break;
          default:
            this.console("remediation", "output", `Apply-PSCAMitigation: control applied. Validation: PASS. Detections deployed (Sigma->SIEM, YARA->EDR, Nuclei->scanner).`, f.id);
            this.scheduleFix(f, `  ${f.id} remediation applied successfully.`);
        }
        this.emit("apply-rules", { finding: f.id, sigma: true, yara: true, nuclei: true });
      }
      this.log("ok", "Mitigation application pass complete (detections deployed to SIEM/EDR).");
      this.setStage("apply", "done");
    }

    scheduleFix(f, msg) {
      this.setStatus(f, "applied-pending", { note: "remediation applied — awaiting verification" });
      f._fixIn = this.iteration; this.log("ok", msg);
    }

    async stageRescan() {
      this.setStage("rescan");
      this.log("info", "Re-running weaponized toolsets to verify remediation…");
      for (const tsId of this.cfg.toolsets) {
        if (this.aborted) return; await this.gate();
        const ts = D.TOOLSETS.find((t) => t.id === tsId);
        this.console("toolset", "cmd", `PS> Invoke-PSCA-${ts.name.replace(/[^A-Za-z0-9]/g, "")} -Target ${this.forest} -VerifyOnly`);
        await sleep(rnd(120, 260) / this.cfg.model.speed);
      }

      this.findings.forEach((f) => {
        if (f.status !== "applied-pending" || f._fixIn !== this.iteration) return;
        if (f.behavior === "partial" && f.severity !== "Low") {
          const next = SEVS[Math.min(SEVS.indexOf(f.severity) + 1, 3)];
          this.setStatus(f, "reopened", { severity: next, note: `verified reduced — now ${next}, continue hardening`, event: "reduced" });
          this.console("toolset", "stdout", `[verify] ${f.id}: residual risk — severity reduced to ${next}.`, f.id);
          this.log("info", `  ${f.id} verified reduced -> ${next}.`);
        } else if (f.behavior === "regress" && f._willDrift) {
          f._willDrift = false; f._regressPending = true;
          this.setStatus(f, "fixed", { note: "verified fixed (temporarily — drift expected)", event: "fixed" });
          this.console("toolset", "stdout", `[verify] ${f.id}: PASS (note: source GPO still linked — watch for drift).`, f.id);
          this.log("ok", `  ${f.id} verified FIXED (watch for config drift).`);
        } else if (f.behavior === "reveals") {
          this.setStatus(f, "fixed", { note: "verified fixed", event: "fixed" });
          this.console("toolset", "stdout", `[verify] ${f.id}: PASS. Sibling-template enumeration flagged a candidate for next loop.`, f.id);
          if (f.reveals) { this._revealQueue.push(f.reveals); this.log("warn", `  ${f.id} fixed — agent flags a possible sibling misconfig to enumerate next loop.`); }
        } else {
          this.setStatus(f, "fixed", { note: "verified fixed", event: "fixed" });
          this.console("toolset", "stdout", `[verify] ${f.id}: PASS — finding no longer present.`, f.id);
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
      const sample = open.slice(0, 4).map((f) => `  - ${f.id} ${f.title} (${f.attack}) @ ${f.asset}${f.attempts ? "  [prior: " + ((f.history.slice(-2)[0] || {}).note || "") + "]" : ""}`).join("\n");
      const sys = ((this.prompts && this.prompts.system) || `You are PSCyberAgent, an autonomous AD security remediation agent for {domain}.`).replace(/\{domain\}/g, this.forest);
      return `[POST /v1/messages]  model=${this.cfg.model.name}  max_tokens=4096  temperature=0.2

SYSTEM: ${sys}
${this.iteration > 1 ? "Prior-loop residuals and apply errors are attached — refine the remediation accordingly.\n" : ""}
USER: Weaponized toolset output, ${open.length} open findings:
${sample}${open.length > 4 ? `\n  …and ${open.length - 4} more (full JSON attached)` : ""}`;
    }
    craftReply(open) {
      const items = open.slice(0, 3).map((f) =>
        `  "${f.id}": {\n    "risk": "${f.severity}", "attack": "${f.attack}",\n    "finding": "${f.title}",\n    "remediation": "${(f.mitigation.remediation.split("\n")[0] || "").replace(/"/g, "'")} …",\n    "detections": ["sigma","yara","nuclei"],\n    "attack_path": "${f.mitigation.attackPath.slice(0, 70).replace(/"/g, "'")}…"\n  }`).join(",\n");
      return `[200 OK]  stop_reason=end_turn  usage: in≈${2400 + open.length * 320}  out≈${900 + open.length * 240}

{
${items}${open.length > 3 ? `,\n  "…": "+${open.length - 3} more findings"` : ""}
}`;
    }

    snapshot() {
      const c = this.counts();
      this.history.push({ iter: this.iteration, ts: this.now(), risk: this.riskScore(), open: c.open, fixed: c.fixed, tokensIn: this.tokens.in, tokensOut: this.tokens.out, cost: this.cost });
    }
    stateAt(t) {
      return this.findings.map((f) => {
        const hist = (f.history || []).filter((h) => h.t <= t);
        if (!hist.length) return null;
        const last = hist[hist.length - 1];
        return { f, status: last.status, severity: last.severity, note: last.note, iter: last.iter };
      }).filter(Boolean);
    }
  }

  window.PSCA_Engine = Engine;
  window.PSCA_STAGES = STAGES;
})();
