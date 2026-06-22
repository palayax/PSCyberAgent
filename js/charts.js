/* ============================================================================
 * PSCyberAgent — Tiny dependency-free SVG charting
 * Interactive multi-series timeline (hover scrub + click-to-select, iteration
 * bands, event markers) + donut. No external libraries.
 * ==========================================================================*/
(function () {
  const SVGNS = "http://www.w3.org/2000/svg";
  const el = (n, a) => { const e = document.createElementNS(SVGNS, n); for (const k in (a || {})) e.setAttribute(k, a[k]); return e; };

  class Timeline {
    constructor(mount, opts) {
      this.mount = typeof mount === "string" ? document.querySelector(mount) : mount;
      this.opts = Object.assign({ pad: 36, padTop: 16, padRight: 14, padBottom: 42 }, opts || {});
      this.series = {};
      this.bands = [];      // iteration boundary timestamps
      this.markers = [];    // [{t,color,kind}]
      this.selT = null;     // selected (clicked) time
      this.t0 = null;
      this.onSelect = null; this.onHover = null;

      this.mount.style.position = "relative";
      this.svg = el("svg", { width: "100%", height: "100%", preserveAspectRatio: "none" });
      this.svg.style.display = "block"; this.svg.style.cursor = "crosshair";
      this.mount.innerHTML = ""; this.mount.appendChild(this.svg);

      this.tip = document.createElement("div");
      this.tip.className = "tl-tip"; this.tip.style.display = "none";
      this.mount.appendChild(this.tip);

      this._mhits = [];      // rendered marker hit-boxes {x,y,r,m}
      this._hoverMarker = null;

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
    addSeries(n, color, axis = "left") { this.series[n] = { color, points: [], axis }; return this; }
    push(n, t, v) { const s = this.series[n]; if (!s) return; if (this.t0 === null) this.t0 = t; s.points.push({ t, v }); this.render(); }
    setBands(arr) { this.bands = arr.slice(); this.render(); }
    addMarker(t, color, kind, label, fid) { this.markers.push({ t, color, kind, label: label || kind, fid: fid || null }); this.render(); }
    clearSelection() { this.selT = null; this.selMarker = null; this.render(); }
    clear() { for (const k in this.series) this.series[k].points = []; this.bands = []; this.markers = []; this.selT = null; this.t0 = null; this.render(); }

    _geo() {
      const W = this.mount.clientWidth || 600, H = this.mount.clientHeight || 220;
      const { pad, padTop, padRight, padBottom } = this.opts;
      const all = [].concat(...Object.values(this.series).map((s) => s.points));
      const tMin = all.length ? Math.min(...all.map((p) => p.t)) : 0;
      const tMax = all.length ? Math.max(...all.map((p) => p.t), tMin + 1) : 1;
      return { W, H, pad, padTop, padRight, padBottom, tMin, tMax };
    }
    _mx(e) { const r = this.svg.getBoundingClientRect(); return e.clientX - r.left; }
    _my(e) { const r = this.svg.getBoundingClientRect(); return e.clientY - r.top; }
    _xToT(mx) { const g = this._geo(); const f = (mx - g.pad) / (g.W - g.pad - g.padRight); return g.tMin + Math.max(0, Math.min(1, f)) * (g.tMax - g.tMin); }
    _tToX(t) { const g = this._geo(); return g.pad + ((t - g.tMin) / (g.tMax - g.tMin)) * (g.W - g.pad - g.padRight); }
    _markerAt(mx, my) {
      let best = null, bd = 1e9;
      for (const h of this._mhits) { const d = Math.hypot(h.x - mx, h.y - my); if (d < h.r + 4 && d < bd) { bd = d; best = h; } }
      return best;
    }

    _move(e) {
      const g = this._geo(); if (!this.t0) return;
      const mx = this._mx(e), my = this._my(e);
      const hit = this._markerAt(mx, my);
      this._hoverMarker = hit ? hit.m : null;
      this.svg.style.cursor = hit ? "pointer" : "crosshair";
      if (hit) {
        this.hoverT = hit.m.t;
        this.tip.innerHTML = `<b>▲ ${((hit.m.t - this.t0) / 1000).toFixed(1)}s</b><span>${hit.m.label}</span><span style="color:#7e94ad">click to scrub here</span>`;
      } else {
        this.hoverT = this._xToT(mx);
        const vals = [];
        for (const name in this.series) {
          const pts = this.series[name].points; if (!pts.length) continue;
          let v = pts[0]; for (const p of pts) if (p.t <= this.hoverT) v = p;
          vals.push({ name, v: v.v, color: this.series[name].color });
        }
        this.tip.innerHTML = `<b>t=${((this.hoverT - this.t0) / 1000).toFixed(1)}s</b>` + vals.map((v) => `<span><i style="background:${v.color}"></i>${v.name}: ${v.v}</span>`).join("");
      }
      this.tip.style.display = "block";
      this.tip.style.left = Math.min(mx + 12, g.W - 150) + "px";
      this.tip.style.top = "10px";
      this.render();
      if (this.onHover) this.onHover(this.hoverT);
    }

    render() {
      const g = this._geo(); const { W, H, pad, padTop, padRight, padBottom, tMin, tMax } = g;
      this.svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
      while (this.svg.firstChild) this.svg.removeChild(this.svg.firstChild);
      const all = [].concat(...Object.values(this.series).map((s) => s.points));
      if (!all.length) return;

      const leftPts = [].concat(...Object.values(this.series).filter((s) => s.axis === "left").map((s) => s.points));
      const rightPts = [].concat(...Object.values(this.series).filter((s) => s.axis === "right").map((s) => s.points));
      const lMax = Math.max(1, ...leftPts.map((p) => p.v));
      const rMax = Math.max(1, ...rightPts.map((p) => p.v));
      const plotB = H - padBottom;
      const x = (t) => pad + ((t - tMin) / (tMax - tMin)) * (W - pad - padRight);
      const yL = (v) => plotB - (v / lMax) * (plotB - padTop);
      const yR = (v) => plotB - (v / rMax) * (plotB - padTop);

      // iteration bands (alternating shade) + labels
      const bnds = this.bands.slice().sort((a, b) => a - b);
      for (let i = 0; i < bnds.length; i++) {
        const x0 = x(bnds[i]); const x1 = i + 1 < bnds.length ? x(bnds[i + 1]) : W - padRight;
        if (i % 2 === 1) this.svg.appendChild(el("rect", { x: x0, y: padTop, width: Math.max(0, x1 - x0), height: plotB - padTop, fill: "rgba(58,134,255,.05)" }));
        this.svg.appendChild(el("line", { x1: x0, y1: padTop, x2: x0, y2: plotB, stroke: "rgba(58,134,255,.25)", "stroke-dasharray": "3 3", "stroke-width": 1 }));
        const lab = el("text", { x: x0 + 4, y: padTop + 10, fill: "rgba(120,170,255,.7)", "font-size": 9, "font-family": "monospace" });
        lab.textContent = "i" + (i + 1); this.svg.appendChild(lab);
      }

      // gridlines
      for (let i = 0; i <= 4; i++) {
        const gy = padTop + (i / 4) * (plotB - padTop);
        this.svg.appendChild(el("line", { x1: pad, y1: gy, x2: W - padRight, y2: gy, stroke: "rgba(120,160,200,.10)" }));
        const lbl = el("text", { x: 4, y: gy + 3, fill: "rgba(150,180,210,.55)", "font-size": 9, "font-family": "monospace" });
        lbl.textContent = Math.round(lMax * (1 - i / 4)); this.svg.appendChild(lbl);
      }
      for (let i = 0; i <= 4; i++) {
        const tt = tMin + (i / 4) * (tMax - tMin);
        const lbl = el("text", { x: x(tt), y: H - 8, fill: "rgba(150,180,210,.55)", "font-size": 9, "font-family": "monospace", "text-anchor": "middle" });
        lbl.textContent = (((tt - this.t0) / 1000)).toFixed(0) + "s"; this.svg.appendChild(lbl);
      }

      // series
      for (const name in this.series) {
        const s = this.series[name]; if (!s.points.length) continue;
        const yf = s.axis === "right" ? yR : yL;
        let d = ""; s.points.forEach((p, i) => { d += (i ? "L" : "M") + x(p.t).toFixed(1) + " " + yf(p.v).toFixed(1) + " "; });
        if (s.points.length > 1) {
          const area = d + `L ${x(s.points[s.points.length - 1].t).toFixed(1)} ${plotB} L ${x(s.points[0].t).toFixed(1)} ${plotB} Z`;
          this.svg.appendChild(el("path", { d: area, fill: s.color, "fill-opacity": .07 }));
        }
        this.svg.appendChild(el("path", { d, fill: "none", stroke: s.color, "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" }));
        const last = s.points[s.points.length - 1];
        this.svg.appendChild(el("circle", { cx: x(last.t), cy: yf(last.v), r: 3, fill: s.color }));
      }

      // selected (clicked) scrub line — persistent (drawn under markers)
      if (this.selT != null) {
        const sx = x(this.selT);
        this.svg.appendChild(el("line", { x1: sx, y1: padTop, x2: sx, y2: plotB + 4, stroke: "#36e0c4", "stroke-width": 1.5 }));
        this.svg.appendChild(el("circle", { cx: sx, cy: padTop, r: 3.5, fill: "#36e0c4" }));
      }
      // hover scrub line
      if (this.hoverT != null) {
        const hx = x(this.hoverT);
        this.svg.appendChild(el("line", { x1: hx, y1: padTop, x2: hx, y2: plotB, stroke: "rgba(255,255,255,.35)", "stroke-dasharray": "2 2" }));
      }

      // event markers on a rail just below the plot — clickable, stacked when close
      this._mhits = [];
      const rail = plotB + 9; const sorted = this.markers.slice().sort((a, b) => a.t - b.t);
      let lastX = -99, stack = 0;
      sorted.forEach((m) => {
        const mx = x(m.t);
        if (mx - lastX < 7) stack++; else stack = 0;
        lastX = mx;
        const my = rail + stack * 6.5;
        const sel = this.selMarker === m || (this._hoverMarker === m);
        const r = sel ? 4.5 : 3.2;
        this.svg.appendChild(el("circle", { cx: mx, cy: my, r, fill: m.color, stroke: sel ? "#fff" : "rgba(0,0,0,.4)", "stroke-width": sel ? 1.3 : .6 }));
        this._mhits.push({ x: mx, y: my, r, m });
      });
    }
  }

  /* ---- Donut chart ------------------------------------------------------ */
  function donut(mount, data) {
    const m = typeof mount === "string" ? document.querySelector(mount) : mount;
    const total = data.reduce((a, d) => a + d.value, 0) || 1;
    const size = 120, r = 46, cx = size / 2, cy = size / 2, sw = 16;
    const svg = el("svg", { viewBox: `0 0 ${size} ${size}`, width: "100%", height: "100%" });
    let a0 = -Math.PI / 2;
    if (data.every((d) => d.value === 0)) svg.appendChild(el("circle", { cx, cy, r, fill: "none", stroke: "rgba(120,160,200,.15)", "stroke-width": sw }));
    else data.forEach((d) => {
      if (d.value <= 0) return;
      const a1 = a0 + (d.value / total) * Math.PI * 2;
      const large = a1 - a0 > Math.PI ? 1 : 0;
      svg.appendChild(el("path", { d: `M ${cx + r * Math.cos(a0)} ${cy + r * Math.sin(a0)} A ${r} ${r} 0 ${large} 1 ${cx + r * Math.cos(a1)} ${cy + r * Math.sin(a1)}`, fill: "none", stroke: d.color, "stroke-width": sw }));
      a0 = a1;
    });
    const t1 = el("text", { x: cx, y: cy - 1, "text-anchor": "middle", fill: "#e8f2ff", "font-size": 20, "font-weight": 700, "font-family": "monospace" }); t1.textContent = total;
    const t2 = el("text", { x: cx, y: cy + 14, "text-anchor": "middle", fill: "rgba(150,180,210,.7)", "font-size": 8, "font-family": "monospace" }); t2.textContent = "FINDINGS";
    svg.appendChild(t1); svg.appendChild(t2);
    m.innerHTML = ""; m.appendChild(svg);
  }

  window.PSCA_Charts = { Timeline, donut };
})();
