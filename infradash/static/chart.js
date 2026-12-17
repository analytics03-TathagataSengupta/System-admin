"use strict";
/* Line chart: one y axis, crosshair and tooltip, gaps where nothing was measured. */
const SVG = "http://www.w3.org/2000/svg";
function svg(tag, attrs, ...kids) {
  const e = document.createElementNS(SVG, tag);
  for (const k in attrs) e.setAttribute(k, attrs[k]);
  e.append(...kids);
  return e;
}
function niceMax(v) {
  if (!(v > 0)) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  return [1, 2, 4, 5, 10].find(m => m * p >= v) * p;
}
function clock(ts, span) {
  const d = new Date(ts * 1000);
  return span > 2 * 86400 ? d.toLocaleDateString([], { day: "numeric", month: "short" })
    : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
}
/* A trend the size of a word, on a fixed 0 to 100 scale. The number beside it is the value. */
function sparkline(values) {
  let d = "", pen = false;
  values.forEach((v, i) => {
    if (v == null) { pen = false; return; }
    d += `${pen ? "L" : "M"}${(1 + 62 * i / (values.length - 1)).toFixed(1)} ${(15 - 14 * Math.min(v, 100) / 100).toFixed(1)}`;
    pen = true;
  });
  return svg("svg", { viewBox: "0 0 64 16", class: "spark", "aria-hidden": "true" }, svg("path", { d, fill: "none", stroke: "currentColor", "stroke-width": 1.5, "stroke-linejoin": "round", "stroke-linecap": "round" }));
}
function lineChart(box, { times, series, format, max, label, height = 190, onzoom, onhover, cap = Infinity }) {
  box.querySelector("svg")?.remove();
  box.querySelector(".tip")?.remove();
  const W = Math.max(260, box.clientWidth - 32), H = height, L = 58, R = 12, T = 8, B = 24;
  const all = series.flatMap(s => s.values).filter(v => v != null);
  const hi = all.reduce((a, b) => Math.max(a, b), 0), lo = all.reduce((a, b) => Math.min(a, b), 0);
  const nice = niceMax((hi || (lo ? 0 : 1)) * 1.05), top = max ?? (hi <= cap ? Math.min(nice, cap) : nice), low = lo < 0 ? -niceMax(-lo * 1.05) : 0;
  const span = times.at(-1) - times[0];
  const x = i => L + (W - L - R) * i / (times.length - 1);
  const y = v => T + (H - T - B) * (1 - (Math.min(v, top) - low) / (top - low));
  const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", tabindex: 0, "aria-label": label });
  root.style.height = `${H}px`;
  for (const f of H > 250 ? [0, .25, .5, .75, 1] : [0, .5, 1]) {
    const v = low + (top - low) * f, t = svg("text", { x: L - 8, y: y(v) + 4, "text-anchor": "end" });
    t.textContent = format(v);
    root.append(svg("line", { x1: L, x2: W - R, y1: y(v), y2: y(v), stroke: "var(--grid)" }), t);
  }
  const n = W < 420 ? 3 : 5;
  for (let k = 0; k < n; k++) {
    const i = Math.round((times.length - 1) * k / (n - 1));
    const t = svg("text", { x: x(i), y: H - 6, "text-anchor": k === 0 ? "start" : k === n - 1 ? "end" : "middle" });
    t.textContent = clock(times[i], span);
    root.append(t);
  }
  if (!all.length) {
    const t = svg("text", { x: (L + W) / 2, y: H / 2 - 4, "text-anchor": "middle" });
    t.textContent = "No readings in this period";
    root.append(t);
    box.append(root);
    return;
  }
  for (const s of series) {
    let d = "", pen = false;
    s.values.forEach((v, i) => {
      if (v == null) { pen = false; return; }
      d += `${pen ? "L" : "M"}${x(i).toFixed(1)} ${y(v).toFixed(1)}`;
      // A lone reading between gaps would draw nothing, so give it a dot.
      if (!pen && s.values[i + 1] == null) root.append(svg("circle", { cx: x(i), cy: y(v), r: 2.5, fill: s.color }));
      pen = true;
    });
    root.append(svg("path", { d, fill: "none", stroke: s.color, "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" }));
  }
  const hair = svg("g", { visibility: "hidden" }, svg("line", { y1: T, y2: H - B, stroke: "var(--idle)" }));
  const dots = series.map(s => svg("circle", { r: 4, fill: s.color, stroke: "var(--surface)", "stroke-width": 2 }));
  hair.append(...dots);
  root.append(hair);
  const tip = document.createElement("div");
  tip.className = "tip"; tip.hidden = true;
  box.append(root, tip);
  let at = times.length - 1;
  const show = (i, quiet) => {
    at = Math.max(0, Math.min(times.length - 1, i));
    hair.setAttribute("visibility", "visible");
    hair.firstChild.setAttribute("x1", x(at)); hair.firstChild.setAttribute("x2", x(at));
    series.forEach((s, k) => {
      const v = s.values[at];
      dots[k].setAttribute("visibility", v == null ? "hidden" : "inherit");
      if (v != null) { dots[k].setAttribute("cx", x(at)); dots[k].setAttribute("cy", y(v)); }
    });
    if (quiet) return;
    const when = new Date(times[at] * 1000).toLocaleString([], { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", hour12: false });
    const line = (text, color) => {
      const e = Object.assign(document.createElement("div"), { textContent: text });
      if (color) { e.className = "key"; e.style.setProperty("--c", color); }
      return e;
    };
    tip.replaceChildren(line(when), ...series.map(s => line(
      (series.length > 1 ? s.name + ": " : "") + (s.values[at] == null ? "no reading" : format(s.values[at])), series.length > 1 && s.color)));
    tip.hidden = false;
    const px = root.getBoundingClientRect().left - box.getBoundingClientRect().left + x(at);
    tip.style.left = (px + tip.offsetWidth + 14 > box.clientWidth ? px - tip.offsetWidth - 10 : px + 10) + "px";
    tip.style.top = "48px";
  };
  const hide = () => { tip.hidden = true; hair.setAttribute("visibility", "hidden"); };
  const index = e => {
    const r = root.getBoundingClientRect();
    return Math.max(0, Math.min(times.length - 1, Math.round(((e.clientX - r.left) * W / r.width - L) / (W - L - R) * (times.length - 1))));
  };
  let from = null;
  const band = svg("rect", { y: T, height: H - T - B, fill: "var(--series-1)", opacity: .15, visibility: "hidden" });
  root.append(band);
  if (onzoom) {
    root.style.cursor = "crosshair";
    root.addEventListener("pointerdown", e => { if (e.button === 0 && e.pointerType !== "touch") { from = index(e); root.setPointerCapture(e.pointerId); } });
    root.addEventListener("pointerup", e => {
      const a = from, b = index(e);
      from = null; band.setAttribute("visibility", "hidden");
      if (a != null && Math.abs(b - a) >= 3) onzoom(times[Math.min(a, b)], times[Math.max(a, b)]);
    });
    root.addEventListener("pointercancel", () => { from = null; band.setAttribute("visibility", "hidden"); });
  }
  root.addEventListener("pointermove", e => {
    const i = index(e);
    show(i); onhover?.(i);
    if (from != null) {
      band.setAttribute("x", x(Math.min(from, i))); band.setAttribute("width", Math.abs(x(i) - x(from)));
      band.setAttribute("visibility", "visible");
    }
  });
  root.addEventListener("pointerleave", () => { hide(); onhover?.(null); });
  root.addEventListener("focus", () => { if (root.matches(":focus-visible")) show(at); });
  root.addEventListener("blur", hide);
  root.addEventListener("keydown", e => {
    const step = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
    if (step) { e.preventDefault(); show(at + step); }
  });
  return i => i == null ? hide() : show(i, true); // marks the same moment when another chart is hovered
}
