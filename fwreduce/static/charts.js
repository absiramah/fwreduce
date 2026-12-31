/* Hand-written SVG charts (no external libraries). */
const PAL = ['#2f6df6', '#7c4dff', '#12a36b', '#e69a00', '#e5484d', '#0aa5c9', '#c2410c', '#64748b'];
const TYPE_COL = {shadowing: '#e5484d', generalisation: '#e69a00', correlation: '#7c4dff', redundancy_up: '#0aa5c9', redundancy_down: '#2f6df6', merge: '#12a36b'};
const fmt = (x, d = 2) => x === null || x === undefined || isNaN(x) ? '–' : (Math.abs(x) >= 100 ? Math.round(x).toString() : (+x).toFixed(d).replace(/\.?0+$/, ''));
const pct = (x, d = 1) => x === null || x === undefined ? '–' : (x * 100).toFixed(d) + '%';
function svgWrap(w, h, inner) { return `<svg viewBox="0 0 ${w} ${h}" width="100%" style="max-height:${h}px;direction:ltr" xmlns="http://www.w3.org/2000/svg">${inner}</svg>`; }
function niceMax(v) { if (v <= 0) return 1; const p = Math.pow(10, Math.floor(Math.log10(v))); const m = v / p; return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p; }

/* categories: [label], series: [{name,color,values:[]}] */
function groupedBars(cats, series, o = {}) {
  const W = o.w || 640, H = o.h || 260, L = 44, B = 40, T = 14, R = 10;
  let mx = o.max || niceMax(Math.max(0.0001, ...series.flatMap(s => s.values.map(v => v || 0))));
  const pw = W - L - R, ph = H - T - B, gw = pw / Math.max(1, cats.length), bw = Math.min(34, (gw * 0.76) / series.length);
  let g = '';
  for (let i = 0; i <= 4; i++) { const y = T + ph - ph * i / 4; g += `<line x1="${L}" x2="${W - R}" y1="${y}" y2="${y}" stroke="var(--line)"/><text x="${L - 6}" y="${y + 4}" text-anchor="end">${fmt(mx * i / 4)}${o.unit || ''}</text>`; }
  cats.forEach((c, i) => {
    const x0 = L + gw * i + (gw - bw * series.length) / 2;
    series.forEach((s, j) => {
      const v = s.values[i] || 0, hh = ph * v / mx;
      g += `<rect x="${x0 + j * bw}" y="${T + ph - hh}" width="${bw - 3}" height="${Math.max(0, hh)}" rx="4" fill="${s.color || PAL[j % PAL.length]}"><title>${s.name}: ${fmt(v, 3)}</title></rect>`;
      if (o.labels !== false && hh > 0) g += `<text x="${x0 + j * bw + (bw - 3) / 2}" y="${T + ph - hh - 4}" text-anchor="middle" class="t">${fmt(v)}</text>`;
    });
    g += `<text x="${L + gw * i + gw / 2}" y="${H - B + 16}" text-anchor="middle">${String(c).slice(0, 16)}</text>`;
  });
  const leg = series.length > 1 ? `<div class="legend">${series.map((s, j) => `<span><i style="background:${s.color || PAL[j % PAL.length]}"></i>${s.name}</span>`).join('')}</div>` : '';
  return svgWrap(W, H, g) + leg;
}
function hbars(rows, o = {}) { /* rows: [{label,value,color}] */
  const W = o.w || 560, rh = 26, H = rows.length * rh + 8, L = o.left || 150;
  const mx = o.max || niceMax(Math.max(0.0001, ...rows.map(r => r.value || 0)));
  let g = '';
  rows.forEach((r, i) => {
    const y = 4 + i * rh, bw = (W - L - 60) * (r.value || 0) / mx;
    g += `<text x="${L - 8}" y="${y + 16}" text-anchor="end" class="t">${String(r.label).slice(0, 24)}</text><rect x="${L}" y="${y + 4}" width="${W - L - 60}" height="14" rx="7" fill="var(--panel2)"/><rect x="${L}" y="${y + 4}" width="${Math.max(0, bw)}" height="14" rx="7" fill="${r.color || PAL[i % PAL.length]}"/><text x="${L + (W - L - 60) + 6}" y="${y + 16}">${o.pct ? pct(r.value) : fmt(r.value)}</text>`;
  });
  return svgWrap(W, H, g);
}
function donut(slices, o = {}) { /* [{label,value,color}] */
  const S = o.s || 190, c = S / 2, r = S / 2 - 10, ri = r * 0.62, tot = slices.reduce((a, s) => a + s.value, 0) || 1;
  let a0 = -Math.PI / 2, g = '';
  slices.forEach((s, i) => {
    if (!s.value) return;
    const a1 = a0 + 2 * Math.PI * s.value / tot, large = a1 - a0 > Math.PI ? 1 : 0, col = s.color || PAL[i % PAL.length];
    if (s.value === tot) g += `<circle cx="${c}" cy="${c}" r="${(r + ri) / 2}" fill="none" stroke="${col}" stroke-width="${r - ri}"/>`;
    else g += `<path d="M${c + r * Math.cos(a0)} ${c + r * Math.sin(a0)} A${r} ${r} 0 ${large} 1 ${c + r * Math.cos(a1)} ${c + r * Math.sin(a1)} L${c + ri * Math.cos(a1)} ${c + ri * Math.sin(a1)} A${ri} ${ri} 0 ${large} 0 ${c + ri * Math.cos(a0)} ${c + ri * Math.sin(a0)}Z" fill="${col}"><title>${s.label}: ${s.value}</title></path>`;
    a0 = a1;
  });
  g += `<text x="${c}" y="${c + 6}" text-anchor="middle" class="t" style="font-size:22px;font-weight:700">${o.center ?? tot}</text>`;
  const leg = `<div class="legend">${slices.map((s, i) => `<span><i style="background:${s.color || PAL[i % PAL.length]}"></i>${s.label} (${s.value})</span>`).join('')}</div>`;
  return `<div style="display:flex;flex-direction:column;align-items:center">${svgWrap(S, S, g)}${leg}</div>`;
}
function lineChart(xs, series, o = {}) {
  const W = o.w || 640, H = o.h || 250, L = 52, B = 36, T = 12, R = 14, pw = W - L - R, ph = H - T - B;
  const mx = niceMax(Math.max(0.0001, ...series.flatMap(s => s.values.filter(v => v != null))));
  const px = i => L + (xs.length > 1 ? pw * i / (xs.length - 1) : pw / 2), py = v => T + ph - ph * v / mx;
  let g = '';
  for (let i = 0; i <= 4; i++) { const y = T + ph - ph * i / 4; g += `<line x1="${L}" x2="${W - R}" y1="${y}" y2="${y}" stroke="var(--line)"/><text x="${L - 6}" y="${y + 4}" text-anchor="end">${fmt(mx * i / 4)}${o.unit || ''}</text>`; }
  xs.forEach((x, i) => g += `<text x="${px(i)}" y="${H - 14}" text-anchor="middle">${x}</text>`);
  series.forEach((s, j) => {
    const col = s.color || PAL[j % PAL.length], pts = s.values.map((v, i) => v == null ? null : [px(i), py(v)]).filter(Boolean);
    g += `<polyline fill="none" stroke="${col}" stroke-width="2.5" points="${pts.map(p => p.join(',')).join(' ')}"/>` + pts.map((p, i) => `<circle cx="${p[0]}" cy="${p[1]}" r="4" fill="${col}"><title>${s.name}: ${fmt(s.values[i], 4)}</title></circle>`).join('');
  });
  const leg = `<div class="legend">${series.map((s, j) => `<span><i style="background:${s.color || PAL[j % PAL.length]}"></i>${s.name}</span>`).join('')}</div>`;
  return svgWrap(W, H, g) + leg;
}
function histogram(values, o = {}) { /* values in [0,1] */
  const bins = o.bins || 10, cnt = new Array(bins).fill(0);
  values.forEach(v => cnt[Math.min(bins - 1, Math.floor(v * bins))]++);
  return groupedBars(cnt.map((_, i) => (i / bins).toFixed(1)), [{name: o.name || '', color: o.color || PAL[0], values: cnt}], {w: o.w || 520, h: o.h || 200, labels: true});
}
/* policy map: one cell per rule */
function policyMap(cells, o = {}) { /* [{color, title}] */
  const cols = o.cols || 20, s = 22, W = cols * (s + 3), rows = Math.ceil(cells.length / cols), H = rows * (s + 3) + 4;
  const g = cells.map((c, i) => `<g><rect x="${(i % cols) * (s + 3)}" y="${Math.floor(i / cols) * (s + 3)}" width="${s}" height="${s}" rx="5" fill="${c.color}" ${o.click ? `onclick="${o.click}(${i})" style="cursor:pointer"` : ''}><title>${c.title}</title></rect><text x="${(i % cols) * (s + 3) + s / 2}" y="${Math.floor(i / cols) * (s + 3) + s / 2 + 3.5}" text-anchor="middle" style="fill:#fff;font-size:9px;pointer-events:none">${c.label ?? ''}</text></g>`).join('');
  return svgWrap(W, H, g);
}
