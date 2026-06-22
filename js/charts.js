/* ============================================================================
 * PSCyberAgent — Tiny dependency-free SVG charting
 * Multi-series timeline (step/line) + donut + bar. No external libraries.
 * ==========================================================================*/
(function () {
  const SVGNS = "http://www.w3.org/2000/svg";
  const el = (n, a) => {
    const e = document.createElementNS(SVGNS, n);
    for (const k in (a || {})) e.setAttribute(k, a[k]);
    return e;
  };

  /* ---- Timeline: multiple series sharing a time x-axis ------------------- */
  class Timeline {
    constructor(mount, opts) {
      this.mount = typeof mount === "string" ? document.querySelector(mount) : mount;
      this.opts = Object.assign({ pad: 36, padTop: 16, padRight: 14 }, opts || {});
      this.series = {}; // name -> {color, points:[{t,v}], axis:'left'|'right'}
      this.svg = el("svg", { width: "100%", height: "100%", preserveAspectRatio: "none" });
      this.svg.style.display = "block";
      this.mount.innerHTML = "";
      this.mount.appendChild(this.svg);
      this.t0 = null;
      this._ro = new ResizeObserver(() => this.render());
      this._ro.observe(this.mount);
    }
    addSeries(name, color, axis = "left") {
      this.series[name] = { color, points: [], axis };
      return this;
    }
    push(name, t, v) {
      const s = this.series[name];
      if (!s) return;
      if (this.t0 === null) this.t0 = t;
      s.points.push({ t, v });
      this.render();
    }
    clear() {
      for (const k in this.series) this.series[k].points = [];
      this.t0 = null;
      this.render();
    }
    render() {
      const W = this.mount.clientWidth || 600;
      const H = this.mount.clientHeight || 220;
      const { pad, padTop, padRight } = this.opts;
      this.svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
      while (this.svg.firstChild) this.svg.removeChild(this.svg.firstChild);

      const all = [].concat(...Object.values(this.series).map((s) => s.points));
      if (!all.length) return;
      const tMin = Math.min(...all.map((p) => p.t));
      const tMax = Math.max(...all.map((p) => p.t), tMin + 1);

      const leftPts = [].concat(...Object.values(this.series).filter(s => s.axis === "left").map(s => s.points));
      const rightPts = [].concat(...Object.values(this.series).filter(s => s.axis === "right").map(s => s.points));
      const lMax = Math.max(1, ...leftPts.map((p) => p.v));
      const rMax = Math.max(1, ...rightPts.map((p) => p.v));

      const x = (t) => pad + ((t - tMin) / (tMax - tMin)) * (W - pad - padRight);
      const yL = (v) => H - pad - (v / lMax) * (H - pad - padTop);
      const yR = (v) => H - pad - (v / rMax) * (H - pad - padTop);

      // gridlines
      for (let i = 0; i <= 4; i++) {
        const gy = padTop + (i / 4) * (H - pad - padTop);
        this.svg.appendChild(el("line", { x1: pad, y1: gy, x2: W - padRight, y2: gy, stroke: "rgba(120,160,200,.10)", "stroke-width": 1 }));
        const lbl = el("text", { x: 4, y: gy + 3, fill: "rgba(150,180,210,.55)", "font-size": 9, "font-family": "monospace" });
        lbl.textContent = Math.round(lMax * (1 - i / 4));
        this.svg.appendChild(lbl);
      }
      // x ticks (time)
      for (let i = 0; i <= 4; i++) {
        const tt = tMin + (i / 4) * (tMax - tMin);
        const gx = x(tt);
        const lbl = el("text", { x: gx, y: H - 8, fill: "rgba(150,180,210,.55)", "font-size": 9, "font-family": "monospace", "text-anchor": "middle" });
        lbl.textContent = (((tt - this.t0) / 1000)).toFixed(0) + "s";
        this.svg.appendChild(lbl);
      }

      for (const name in this.series) {
        const s = this.series[name];
        if (s.points.length < 1) continue;
        const yf = s.axis === "right" ? yR : yL;
        let d = "";
        s.points.forEach((p, i) => { d += (i ? "L" : "M") + x(p.t).toFixed(1) + " " + yf(p.v).toFixed(1) + " "; });
        // area
        if (s.points.length > 1) {
          const area = d + `L ${x(s.points[s.points.length - 1].t).toFixed(1)} ${H - pad} L ${x(s.points[0].t).toFixed(1)} ${H - pad} Z`;
          this.svg.appendChild(el("path", { d: area, fill: s.color, "fill-opacity": .07, stroke: "none" }));
        }
        this.svg.appendChild(el("path", { d, fill: "none", stroke: s.color, "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" }));
        const last = s.points[s.points.length - 1];
        this.svg.appendChild(el("circle", { cx: x(last.t), cy: yf(last.v), r: 3, fill: s.color }));
      }
    }
  }

  /* ---- Donut chart ------------------------------------------------------ */
  function donut(mount, data /* [{label,value,color}] */) {
    const m = typeof mount === "string" ? document.querySelector(mount) : mount;
    const total = data.reduce((a, d) => a + d.value, 0) || 1;
    const size = 120, r = 46, cx = size / 2, cy = size / 2, sw = 16;
    const svg = el("svg", { viewBox: `0 0 ${size} ${size}`, width: "100%", height: "100%" });
    let a0 = -Math.PI / 2;
    if (data.every(d => d.value === 0)) {
      svg.appendChild(el("circle", { cx, cy, r, fill: "none", stroke: "rgba(120,160,200,.15)", "stroke-width": sw }));
    } else {
      data.forEach((d) => {
        if (d.value <= 0) return;
        const a1 = a0 + (d.value / total) * Math.PI * 2;
        const large = a1 - a0 > Math.PI ? 1 : 0;
        const x0 = cx + r * Math.cos(a0), y0 = cy + r * Math.sin(a0);
        const x1 = cx + r * Math.cos(a1), y1 = cy + r * Math.sin(a1);
        svg.appendChild(el("path", {
          d: `M ${x0} ${y0} A ${r} ${r} 0 ${large} 1 ${x1} ${y1}`,
          fill: "none", stroke: d.color, "stroke-width": sw, "stroke-linecap": "butt",
        }));
        a0 = a1;
      });
    }
    const t1 = el("text", { x: cx, y: cy - 1, "text-anchor": "middle", fill: "#e8f2ff", "font-size": 20, "font-weight": 700, "font-family": "monospace" });
    t1.textContent = total;
    const t2 = el("text", { x: cx, y: cy + 14, "text-anchor": "middle", fill: "rgba(150,180,210,.7)", "font-size": 8, "font-family": "monospace" });
    t2.textContent = "FINDINGS";
    svg.appendChild(t1); svg.appendChild(t2);
    m.innerHTML = ""; m.appendChild(svg);
  }

  window.PSCA_Charts = { Timeline, donut };
})();
