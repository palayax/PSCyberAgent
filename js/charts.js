/* ============================================================================
 * PSCyberAgent — dependency-free SVG visuals
 *   Workflow  : live agentic-pipeline graph (current stage + iteration loop)
 *   TimeFilter: pure time-axis scrubber (clickable event markers, no metrics)
 *   donut     : findings severity distribution
 * ==========================================================================*/
(function () {
  const SVGNS = "http://www.w3.org/2000/svg";
  const el = (n, a) => { const e = document.createElementNS(SVGNS, n); for (const k in (a || {})) e.setAttribute(k, a[k]); return e; };

  /* ======================================================================
   * Workflow — live pipeline graph
   * ====================================================================*/
  class Workflow {
    constructor(mount, stages) {
      this.mount = typeof mount === "string" ? document.querySelector(mount) : mount;
      this.stages = stages; this.nodes = {};
      this.W = 1060; this.H = 165;
      this.svg = el("svg", { viewBox: `0 0 ${this.W} ${this.H}`, width: "100%", height: "100%", preserveAspectRatio: "xMidYMid meet" });
      this.mount.innerHTML = ""; this.mount.appendChild(this.svg);
      this._build();
    }
    _build() {
      const defs = el("defs");
      const mk = el("marker", { id: "wfArrow", markerWidth: 9, markerHeight: 9, refX: 6, refY: 3, orient: "auto", markerUnits: "userSpaceOnUse" });
      mk.appendChild(el("path", { d: "M0,0 L6,3 L0,6 z", class: "wf-arrow" }));
      defs.appendChild(mk); this.svg.appendChild(defs);

      const cy = 46, w = 118, h = 40;
      const xs = [80, 210, 340, 470, 600, 730, 860];
      const ex = 985, ew = 110;          // end node
      const loopY = 124;

      // straight edges between consecutive stages
      for (let i = 0; i < this.stages.length - 1; i++)
        this.svg.appendChild(el("line", { x1: xs[i] + w / 2, y1: cy, x2: xs[i + 1] - w / 2, y2: cy, class: "wf-edge", "marker-end": "url(#wfArrow)" }));
      // exit edge -> end node
      this.svg.appendChild(el("line", { x1: xs[6] + w / 2, y1: cy, x2: ex - ew / 2, y2: cy, class: "wf-edge wf-exit", "marker-end": "url(#wfArrow)" }));

      // loop-back arc: Re-scan -> Recon
      this.loop = el("path", { d: `M ${xs[6]} ${cy + h / 2} C ${xs[6]} ${loopY + 18}, ${xs[2]} ${loopY + 18}, ${xs[2]} ${cy + h / 2}`, class: "wf-loop", fill: "none", "marker-end": "url(#wfArrow)" });
      this.svg.appendChild(this.loop);
      this.loopLabel = el("text", { x: (xs[2] + xs[6]) / 2, y: loopY + 8, class: "wf-loop-label", "text-anchor": "middle" });
      this.loopLabel.textContent = "↻ loop until fixed / human";
      this.svg.appendChild(this.loopLabel);

      // nodes (drawn over edges)
      this.stages.forEach((s, i) => this._node(s, xs[i], cy, w, h));
      this._node({ id: "__end", label: "Exit" }, ex, cy, ew, h, true);
    }
    _node(s, x, cy, w, h, isEnd) {
      const g = el("g", { class: "wf-node" + (isEnd ? " wf-end" : ""), "data-stage": s.id });
      g.appendChild(el("rect", { x: x - w / 2, y: cy - h / 2, width: w, height: h, rx: 9, class: "wf-rect" }));
      const t = el("text", { x, y: cy + 1, "text-anchor": "middle", class: "wf-label" }); t.textContent = s.label;
      g.appendChild(t);
      const dot = el("circle", { cx: x - w / 2 + 12, cy: cy - h / 2 + 11, r: 3.5, class: "wf-dot" });
      g.appendChild(dot);
      this.svg.appendChild(g); this.nodes[s.id] = g; return g;
    }
    setActive(stageId, status) {
      const g = this.nodes[stageId]; if (!g) return;
      if (status === "running") { g.classList.add("running"); g.classList.remove("done"); }
      else if (status === "done") { g.classList.remove("running"); g.classList.add("done"); }
    }
    newIteration(n) {
      ["recon", "analyze", "mitigate", "apply", "rescan"].forEach((id) => { const g = this.nodes[id]; if (g) g.classList.remove("done", "running"); });
      this.loopLabel.textContent = `↻ iteration ${n}`;
      this.loop.classList.add("pulse"); setTimeout(() => this.loop.classList.remove("pulse"), 1300);
    }
    finish(kind) {
      Object.values(this.nodes).forEach((n) => n.classList.remove("running"));
      const g = this.nodes.__end;
      g.classList.remove("resolved", "human", "halted"); g.classList.add("done", kind);
      g.querySelector(".wf-label").textContent = kind === "resolved" ? "✓ Resolved" : kind === "human" ? "⚑ Human gate" : "■ Halted";
    }
    reset() {
      Object.values(this.nodes).forEach((n) => n.classList.remove("running", "done", "resolved", "human", "halted"));
      this.nodes.__end.querySelector(".wf-label").textContent = "Exit";
      this.loopLabel.textContent = "↻ loop until fixed / human";
    }
  }

  /* ======================================================================
   * TimeFilter — pure time scrubber with clickable event markers
   * ====================================================================*/
  class TimeFilter {
    constructor(mount) {
      this.mount = typeof mount === "string" ? document.querySelector(mount) : mount;
      this.pad = { l: 10, r: 14, t: 16, b: 20 };
      this.t0 = 0; this.t1 = 1;
      this.bands = []; this.markers = []; this._mhits = [];
      this.selT = null; this.selMarker = null; this.hoverT = null; this._hoverMarker = null;
      this.onSelect = null; this.onHover = null;

      this.mount.style.position = "relative";
      this.svg = el("svg", { width: "100%", height: "100%", preserveAspectRatio: "none" });
      this.svg.style.display = "block"; this.svg.style.cursor = "crosshair";
      this.mount.innerHTML = ""; this.mount.appendChild(this.svg);
      this.tip = document.createElement("div"); this.tip.className = "tl-tip"; this.tip.style.display = "none";
      this.mount.appendChild(this.tip);

      this.svg.addEventListener("mousemove", (e) => this._move(e));
      this.svg.addEventListener("mouseleave", () => { this.hoverT = null; this._hoverMarker = null; this.tip.style.display = "none"; this.svg.style.cursor = "crosshair"; this.render(); if (this.onHover) this.onHover(null); });
      this.svg.addEventListener("click", (e) => {
        const hit = this._markerAt(this._mx(e), this._my(e));
        const t = hit ? hit.m.t : this._xToT(this._mx(e));
        this.selT = t; this.selMarker = hit ? hit.m : null;
        if (this.onSelect) this.onSelect(t, hit ? hit.m : null);
        this.render();
      });
      this._ro = new ResizeObserver(() => this.render()); this._ro.observe(this.mount);
    }
    setStart(t) { this.t0 = t; this.t1 = t + 1; this.render(); }
    setNow(t) { if (t > this.t1) { this.t1 = t; this.render(); } }
    setBands(arr) { this.bands = arr.slice(); this.render(); }
    addMarker(t, color, kind, label, fid) { this.markers.push({ t, color, kind, label: label || kind, fid: fid || null }); this.render(); }
    clearSelection() { this.selT = null; this.selMarker = null; this.render(); }
    clear() { this.bands = []; this.markers = []; this.selT = null; this.selMarker = null; this.hoverT = null; this.render(); }

    _W() { return this.mount.clientWidth || 600; }
    _H() { return this.mount.clientHeight || 110; }
    _mx(e) { const r = this.svg.getBoundingClientRect(); return e.clientX - r.left; }
    _my(e) { const r = this.svg.getBoundingClientRect(); return e.clientY - r.top; }
    _x(t) { const W = this._W(); return this.pad.l + ((t - this.t0) / (this.t1 - this.t0)) * (W - this.pad.l - this.pad.r); }
    _xToT(mx) { const W = this._W(); const f = (mx - this.pad.l) / (W - this.pad.l - this.pad.r); return this.t0 + Math.max(0, Math.min(1, f)) * (this.t1 - this.t0); }
    _markerAt(mx, my) { let best = null, bd = 1e9; for (const h of this._mhits) { const d = Math.hypot(h.x - mx, h.y - my); if (d < h.r + 4 && d < bd) { bd = d; best = h; } } return best; }

    _move(e) {
      const mx = this._mx(e), my = this._my(e);
      const hit = this._markerAt(mx, my);
      this._hoverMarker = hit ? hit.m : null;
      this.svg.style.cursor = hit ? "pointer" : "crosshair";
      this.hoverT = hit ? hit.m.t : this._xToT(mx);
      this.tip.innerHTML = hit
        ? `<b>● ${((hit.m.t - this.t0) / 1000).toFixed(1)}s</b><span>${hit.m.label}</span><span style="color:#7e94ad">click to scrub here</span>`
        : `<b>t = ${((this.hoverT - this.t0) / 1000).toFixed(1)}s</b><span style="color:#7e94ad">click to scrub to here</span>`;
      this.tip.style.display = "block";
      this.tip.style.left = Math.min(mx + 12, this._W() - 160) + "px";
      this.tip.style.top = "6px";
      this.render();
      if (this.onHover) this.onHover(this.hoverT);
    }

    render() {
      const W = this._W(), H = this._H();
      this.svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
      while (this.svg.firstChild) this.svg.removeChild(this.svg.firstChild);
      const axisY = H - this.pad.b;

      // iteration bands
      const bnds = this.bands.slice().sort((a, b) => a - b);
      for (let i = 0; i < bnds.length; i++) {
        const x0 = this._x(bnds[i]); const x1 = i + 1 < bnds.length ? this._x(bnds[i + 1]) : W - this.pad.r;
        if (i % 2 === 1) this.svg.appendChild(el("rect", { x: x0, y: this.pad.t, width: Math.max(0, x1 - x0), height: axisY - this.pad.t, fill: "rgba(58,134,255,.05)" }));
        this.svg.appendChild(el("line", { x1: x0, y1: this.pad.t, x2: x0, y2: axisY, stroke: "rgba(58,134,255,.25)", "stroke-dasharray": "3 3" }));
        const lab = el("text", { x: x0 + 4, y: this.pad.t + 10, fill: "rgba(120,170,255,.75)", "font-size": 9, "font-family": "monospace" });
        lab.textContent = "iter " + (i + 1); this.svg.appendChild(lab);
      }

      // baseline axis + time ticks
      this.svg.appendChild(el("line", { x1: this.pad.l, y1: axisY, x2: W - this.pad.r, y2: axisY, stroke: "rgba(120,160,200,.35)" }));
      for (let i = 0; i <= 5; i++) {
        const tt = this.t0 + (i / 5) * (this.t1 - this.t0);
        const x = this._x(tt);
        this.svg.appendChild(el("line", { x1: x, y1: axisY, x2: x, y2: axisY + 3, stroke: "rgba(120,160,200,.45)" }));
        const lbl = el("text", { x, y: H - 6, fill: "rgba(150,180,210,.6)", "font-size": 9, "font-family": "monospace", "text-anchor": "middle" });
        lbl.textContent = ((tt - this.t0) / 1000).toFixed(0) + "s"; this.svg.appendChild(lbl);
      }

      // selected + hover lines
      if (this.selT != null) {
        const sx = this._x(this.selT);
        this.svg.appendChild(el("line", { x1: sx, y1: this.pad.t, x2: sx, y2: axisY, stroke: "#36e0c4", "stroke-width": 1.6 }));
        this.svg.appendChild(el("polygon", { points: `${sx - 4},${this.pad.t - 2} ${sx + 4},${this.pad.t - 2} ${sx},${this.pad.t + 5}`, fill: "#36e0c4" }));
      }
      if (this.hoverT != null) this.svg.appendChild(el("line", { x1: this._x(this.hoverT), y1: this.pad.t, x2: this._x(this.hoverT), y2: axisY, stroke: "rgba(255,255,255,.30)", "stroke-dasharray": "2 2" }));

      // event markers on a rail just above the axis (stacked when close)
      this._mhits = [];
      const rail = axisY - 9; const sorted = this.markers.slice().sort((a, b) => a.t - b.t);
      let lastX = -99, stack = 0;
      sorted.forEach((m) => {
        const x = this._x(m.t);
        if (x - lastX < 7) stack++; else stack = 0;
        lastX = x; const y = rail - stack * 7;
        const sel = this.selMarker === m || this._hoverMarker === m;
        const r = sel ? 4.6 : 3.3;
        this.svg.appendChild(el("circle", { cx: x, cy: y, r, fill: m.color, stroke: sel ? "#fff" : "rgba(0,0,0,.45)", "stroke-width": sel ? 1.4 : .7 }));
        this._mhits.push({ x, y, r, m });
      });
    }
  }

  /* ======================================================================
   * Donut
   * ====================================================================*/
  function donut(mount, data) {
    const m = typeof mount === "string" ? document.querySelector(mount) : mount;
    const total = data.reduce((a, d) => a + d.value, 0) || 1;
    const size = 120, r = 46, cx = size / 2, cy = size / 2, sw = 16;
    const svg = el("svg", { viewBox: `0 0 ${size} ${size}`, width: "100%", height: "100%" });
    let a0 = -Math.PI / 2;
    if (data.every((d) => d.value === 0)) svg.appendChild(el("circle", { cx, cy, r, fill: "none", stroke: "rgba(120,160,200,.15)", "stroke-width": sw }));
    else data.forEach((d) => {
      if (d.value <= 0) return;
      const a1 = a0 + (d.value / total) * Math.PI * 2; const large = a1 - a0 > Math.PI ? 1 : 0;
      svg.appendChild(el("path", { d: `M ${cx + r * Math.cos(a0)} ${cy + r * Math.sin(a0)} A ${r} ${r} 0 ${large} 1 ${cx + r * Math.cos(a1)} ${cy + r * Math.sin(a1)}`, fill: "none", stroke: d.color, "stroke-width": sw }));
      a0 = a1;
    });
    const t1 = el("text", { x: cx, y: cy - 1, "text-anchor": "middle", fill: "#e8f2ff", "font-size": 20, "font-weight": 700, "font-family": "monospace" }); t1.textContent = total;
    const t2 = el("text", { x: cx, y: cy + 14, "text-anchor": "middle", fill: "rgba(150,180,210,.7)", "font-size": 8, "font-family": "monospace" }); t2.textContent = "FINDINGS";
    svg.appendChild(t1); svg.appendChild(t2);
    m.innerHTML = ""; m.appendChild(svg);
  }

  window.PSCA_Charts = { Workflow, TimeFilter, donut };
})();
