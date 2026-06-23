# 🛡️⚡ PSCyberAgent

**An agentic AI workflow simulation for PowerShell cyber toolsets.**
Web-based, zero-build, fully client-side. Organization context: **palaya.net**.

> ⚠️ **Simulation / education only.** Everything here is synthetic. No real commands
> are executed, no live LLM is called, no systems are touched. It visualizes *how* an
> autonomous remediation agent would orchestrate offensive recon tooling, reason over
> the output with an LLM, and drive a closed remediation loop — for lab, demo, and
> training purposes.

![status](https://img.shields.io/badge/mode-simulation-36e0c4) ![type](https://img.shields.io/badge/stack-static%20web-3a86ff) ![org](https://img.shields.io/badge/org-palaya.net-b78cff)

---

## What it demonstrates

The agentic loop, end to end:

1. **Select toolsets** — one or more PowerShell cyber toolsets:
   - [ADRecon](https://github.com/adrecon/ADRecon) — AD data extraction & reporting
   - [adPEAS](https://github.com/61106960/adPEAS) — AD privesc enumeration (delegation, ADCS, GPO, creds)
   - [PrivescCheck](https://github.com/itm4n/PrivescCheck) — local Windows privesc surface
   - [PowerView / PowerUp](https://github.com/PowerShellMafia/PowerSploit) — AD recon & local privesc
   - [PingCastle](https://github.com/vletoux/pingcastle) (PS wrap) — AD risk scoring
2. **Select an LLM** — Claude Opus/Sonnet, OpenAI GPT-4o, DeepSeek-R1, Llama 3.1, Qwen (cloud + local). Token usage and cost are modeled per the chosen model's pricing.
   - **Target & Authentication** — set IP/hostname, domain, auth method, username, password/secret, and a certificate / SSH key (paste or load a file). Secrets stay in the browser and are shown masked in the console.
   - **Upload tools/scripts** — add your own `.ps1` / `.psm1` as selectable custom toolsets (they get synthetic static-analysis findings).
   - **LLM Prompts** — edit the system / analysis / mitigation prompt templates; the system prompt drives the simulated LLM request.
3. **Weaponize** — each toolset is wrapped in an agentic harness (`Invoke-PSCA-*`) around its original payload reference, adding autonomous capabilities.
4. **Recon / Scan** — the weaponized toolset emits synthetic output full of realistic misconfigurations.
5. **LLM Analysis** — a crafted prompt turns raw output into **actionable insights** (risk, finding, ATT&CK technique, asset).
6. **Generate Mitigations** — per finding:
   - **Sigma**, **YARA**, and **Nuclei** detection rules
   - native **PowerShell remediation** scripts
   - **KB / patch** references where applicable
   - **red-team attack paths** (for evaluation / validation only)
7. **Apply Mitigations** — run scripts, stage KBs, deploy detection rules (simulated).
8. **Loop** — re-scan and repeat until everything is fixed **or human interaction is
   required** (change window, Tier-0 approval). The last loop's results *and errors*
   are fed back to refine mitigations & insights.

## Live dashboard

At any point the dashboard reflects:

- **Current status** — which stage is running and the active iteration
- **Token usage** — input/output tokens and estimated cost, streaming in real time
- **Iteration progress bar** across the inner stages
- **Intermediate results** — findings table with severity, ATT&CK, asset, live status
- **Errors** — transient WinRM/RPC failures surfaced and fed back into the next loop
- **Workflow & Timeline** (one panel) — a live stage strip (Initialize → Weaponize →
  Recon → Analyze → Mitigate → Apply → Re-scan → Exit) where the current stage pulses,
  completed stages mark done, and the Exit chip resolves to ✓ Resolved / ⚑ Human gate
  / ■ Halted. **Click any stage** to see the high-level processes it initiates. Below
  it is a pure **time axis** with iteration bands and clickable event markers (found /
  fix-failed / drift / revealed / reduced / fixed) — click any point or marker to
  **scrub** the Findings table *and* the Console to that instant. Pause truly freezes
  the timeline (virtual clock excludes paused time).
- **Findings table** — search + severity / status / toolset filters and sortable
  columns (ID, severity, finding, ATT&CK, asset, status). A compact, clickable
  severity summary (C / H / M / L / Fix / Hum) sits in the header and doubles as a
  quick filter.
- **Resizable Agent Console** — drag the left edge of the Console, or use the ⤢
  button to cycle widths, to give the live transcript more room during a demo.
- **Unified Console** — one time-aware transcript of everything: weaponized toolset
  CLI + STDOUT/STDERR, the LLM request and reply, remediation script invocation and
  its output (success/failure), and agent milestones. Filter by Toolset / LLM /
  Remediation / Agent. When you scrub the timeline, the Console shows the transcript
  up to that moment.

Click any finding's **view** to open the mitigation drawer: description, **before
(vulnerable) vs after (applied) values**, the per-finding **state history over time**,
and the generated artifacts (Sigma / YARA / Nuclei / PowerShell remediation / attack
path).

The agent loop models realistic dynamics: fixes that **fail then succeed on retry**,
controls that **drift back** and get re-hardened, **phased/partial** fixes, **patch +
reboot** deferral, **human-gated** changes, and fixes that **reveal new findings**
(ADCS ESC1 → ESC2).

## Run locally

It's a static site — any web server works:

```bash
# from the repo root
npx http-server -p 8099 -c-1
# or
python -m http.server 8099
```

Then open <http://localhost:8099>.

## Deploy (GitHub Pages)

It's a static site served from the repo root, so GitHub Pages can deploy it
directly from the branch — no build step or Actions workflow required:

1. Repo **Settings → Pages → Build and deployment → Source: Deploy from a branch**.
2. Branch: **`main`**, folder: **`/ (root)`** → **Save**.
3. The site goes live at `https://palayax.github.io/PSCyberAgent/`.

## Project layout

```
index.html        # layout
css/styles.css    # cyber/dark theme
js/data.js        # synthetic toolsets, models, findings, mitigation generators
js/charts.js      # dependency-free SVG timeline + donut
js/engine.js      # agentic state machine (events: stage, log, insight, mitigation…)
js/app.js         # DOM wiring / dashboard controller
```

No build step, no runtime dependencies, no telemetry.

## Disclaimer

For authorized security education, lab simulation, and demonstration only. The
attack-path content is descriptive and intended for blue-team understanding and
red-team evaluation in environments you own or are authorized to test. Do not use
the referenced upstream tools against systems without explicit authorization.
