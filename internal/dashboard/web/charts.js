// Charts drawn with plain SVG via s(): sparklines and the main traffic chart.
import { h, s, num, short, toDate } from './lib.js';

let gradSeq = 0;

/** monotone builds a smooth path through points that never overshoots. */
function monotone(pts) {
  const n = pts.length;
  if (n === 0) return '';
  if (n === 1) return `M${pts[0][0]},${pts[0][1]}`;
  const dx = []; const dy = []; const m = [];
  for (let i = 0; i < n - 1; i++) {
    dx.push(pts[i + 1][0] - pts[i][0]);
    dy.push(pts[i + 1][1] - pts[i][1]);
    m.push(dx[i] ? dy[i] / dx[i] : 0);
  }
  const t = [m[0]];
  for (let i = 1; i < n - 1; i++) t.push(m[i - 1] * m[i] <= 0 ? 0 : (m[i - 1] + m[i]) / 2);
  t.push(m[n - 2]);
  for (let i = 0; i < n - 1; i++) {
    if (m[i] === 0) { t[i] = 0; t[i + 1] = 0; continue; }
    const a = t[i] / m[i]; const b = t[i + 1] / m[i];
    const sum = a * a + b * b;
    if (sum > 9) { const k = 3 / Math.sqrt(sum); t[i] = k * a * m[i]; t[i + 1] = k * b * m[i]; }
  }
  let d = `M${pts[0][0].toFixed(1)},${pts[0][1].toFixed(1)}`;
  for (let i = 0; i < n - 1; i++) {
    const h3 = dx[i] / 3;
    d += `C${(pts[i][0] + h3).toFixed(1)},${(pts[i][1] + t[i] * h3).toFixed(1)} ${(pts[i + 1][0] - h3).toFixed(1)},${(pts[i + 1][1] - t[i + 1] * h3).toFixed(1)} ${pts[i + 1][0].toFixed(1)},${pts[i + 1][1].toFixed(1)}`;
  }
  return d;
}

/** sparkline draws a tiny area chart; tone picks the colour (CSS class). */
export function sparkline(values, { tone = 'accent', width = 120, height = 32, label = '' } = {}) {
  const vals = values.map((v) => Number(v) || 0);
  if (vals.length < 2) vals.push(...Array(2 - vals.length).fill(0));
  const max = Math.max(1, ...vals);
  const pad = 2;
  const pts = vals.map((v, i) => [(i / (vals.length - 1)) * width, pad + (height - pad * 2) * (1 - v / max)]);
  const id = `spk${++gradSeq}`;
  const line = monotone(pts);
  return s('svg', {
    class: `spark spark-${tone}`, viewBox: `0 0 ${width} ${height}`, preserveAspectRatio: 'none',
    role: label ? 'img' : null, 'aria-label': label || null, 'aria-hidden': label ? null : 'true',
  },
  s('defs', null, s('linearGradient', { id, x1: '0', x2: '0', y1: '0', y2: '1' },
    s('stop', { offset: '0%', class: 'spark-stop-a' }), s('stop', { offset: '100%', class: 'spark-stop-b' }))),
  s('path', { d: `${line}L${width},${height}L0,${height}Z`, fill: `url(#${id})`, class: 'spark-area' }),
  s('path', { d: line, class: 'spark-line', 'vector-effect': 'non-scaling-stroke' }));
}

function niceMax(v) {
  if (v <= 0) return 4;
  const exp = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10]) if (m * exp >= v) return m * exp;
  return 10 * exp;
}

function timeLabel(d, bucketMin) {
  let opts = { hour: '2-digit', minute: '2-digit' };
  if (bucketMin >= 360) opts = { month: 'short', day: 'numeric' };
  else if (bucketMin >= 60) opts = { weekday: 'short', hour: '2-digit' };
  return new Intl.DateTimeFormat(undefined, opts).format(d);
}

const SERIES = [
  ['blocked', 'Blocked'],
  ['monitored', 'Would block'],
  ['allowed', 'Allowed'],
];

/**
 * trafficChart draws stacked areas (all traffic) or stacked columns (attacks
 * only) with a crosshair tooltip. Keyboard: arrows move, Esc hides.
 */
export function trafficChart(box, series, bucketMin, { attacksOnly = false, height = 260 } = {}) {
  const width = Math.max(280, box.clientWidth || 600);
  const narrow = width < 520;
  const pad = { l: narrow ? 34 : 44, r: 12, t: 14, b: 28 };
  const iw = width - pad.l - pad.r;
  const ih = height - pad.t - pad.b;
  const pts = series.map((p) => {
    const blocked = Number(p.blocked) || 0;
    const monitored = Number(p.monitored) || 0;
    const requests = Number(p.requests) || 0;
    return { t: toDate(p.t) || new Date(), blocked, monitored, allowed: Math.max(0, requests - blocked - monitored), requests };
  });
  if (pts.length < 2) {
    box.replaceChildren(h('div', { class: 'chart-empty' }, 'Not enough data yet.'));
    return;
  }
  const keys = attacksOnly ? ['blocked', 'monitored'] : ['blocked', 'monitored', 'allowed'];
  const stackTop = (p) => keys.reduce((a, k) => a + p[k], 0);
  const rawMax = Math.max(...pts.map(stackTop));
  const maxY = niceMax(rawMax);
  const y = (v) => pad.t + ih - (v / maxY) * ih;
  const n = pts.length;
  const slot = iw / n;
  const x = attacksOnly ? (i) => pad.l + i * slot + slot / 2 : (i) => pad.l + (i / (n - 1)) * iw;

  const grid = [];
  for (let i = 0; i <= 4; i++) {
    const v = (maxY / 4) * i;
    grid.push(s('line', { x1: pad.l, x2: width - pad.r, y1: y(v), y2: y(v), class: i === 0 ? 'c-axis' : 'c-grid' }));
    grid.push(s('text', { x: pad.l - 8, y: y(v) + 4, 'text-anchor': 'end', class: 'c-tick' }, short(v)));
  }
  const labelW = bucketMin >= 60 && bucketMin < 360 ? 96 : 84;
  const every = Math.max(1, Math.ceil(n / Math.max(2, Math.floor(iw / labelW))));
  const xLabels = [];
  for (let i = 0; i < n; i += every) {
    const anchor = attacksOnly ? 'middle' : i === 0 ? 'start' : 'middle';
    xLabels.push(s('text', { x: x(i), y: height - 8, 'text-anchor': anchor, class: 'c-tick' }, timeLabel(pts[i].t, bucketMin)));
  }

  const marks = [];
  if (attacksOnly) {
    const gap = slot > 8 ? Math.min(3, slot * 0.25) : slot > 3 ? 1 : 0;
    const bw = Math.max(1, slot - gap);
    pts.forEach((p, i) => {
      let base = 0;
      for (const k of keys) {
        const v = p[k];
        if (!v) continue;
        const y0 = y(base); const y1 = y(base + v);
        marks.push(s('rect', { x: pad.l + i * slot + gap / 2, y: y1, width: bw, height: Math.max(1.5, y0 - y1 - (base ? 1 : 0)), rx: Math.min(2, bw / 2), class: `c-bar c-${k}` }));
        base += v;
      }
    });
  } else {
    const defs = s('defs');
    const lower = pts.map(() => 0);
    for (const k of keys) {
      const id = `tg${++gradSeq}`;
      defs.append(s('linearGradient', { id, x1: '0', x2: '0', y1: '0', y2: '1' },
        s('stop', { offset: '0%', class: `c-stop-a c-${k}` }), s('stop', { offset: '100%', class: `c-stop-b c-${k}` })));
      const upper = pts.map((p, i) => lower[i] + p[k]);
      const top = upper.map((v, i) => [x(i), y(v)]);
      const bottom = lower.map((v, i) => [x(i), y(v)]).reverse();
      const topPath = monotone(top);
      const bottomPath = monotone(bottom).replace(/^M/, 'L');
      marks.push(s('path', { d: `${topPath}${bottomPath}Z`, fill: `url(#${id})`, class: `c-area c-${k}` }));
      marks.push(s('path', { d: topPath, class: `c-line c-${k}` }));
      upper.forEach((v, i) => { lower[i] = v; });
    }
    marks.unshift(defs);
  }

  const cross = s('line', { class: 'c-cross', x1: 0, x2: 0, y1: pad.t, y2: pad.t + ih, visibility: 'hidden' });
  const colHi = s('rect', { class: 'c-colhi', x: 0, y: pad.t, width: slot, height: ih, visibility: 'hidden' });
  const dots = s('g', { class: 'c-dots', visibility: 'hidden' });
  const tip = h('div', { class: 'chart-tip', hidden: true, role: 'status', 'aria-live': 'polite' });
  const fmtTip = new Intl.DateTimeFormat(undefined, { weekday: 'short', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  const fmtEnd = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit' });
  let idx = -1;
  const show = (i) => {
    idx = Math.max(0, Math.min(n - 1, i));
    const p = pts[idx];
    const cx = x(idx);
    if (attacksOnly) {
      colHi.setAttribute('x', pad.l + idx * slot);
      colHi.setAttribute('visibility', 'visible');
    } else {
      cross.setAttribute('x1', cx); cross.setAttribute('x2', cx);
      cross.setAttribute('visibility', 'visible');
      let base = 0;
      dots.replaceChildren(...keys.map((k) => { base += p[k]; return s('circle', { cx, cy: y(base), r: 4, class: `c-dot c-${k}` }); }));
      dots.setAttribute('visibility', 'visible');
    }
    const end = new Date(p.t.getTime() + bucketMin * 60000);
    tip.replaceChildren(
      h('div', { class: 'tip-time' }, `${fmtTip.format(p.t)} – ${fmtEnd.format(end)}`),
      ...[...SERIES].reverse().filter(([k]) => keys.includes(k)).map(([k, label]) => tipRow(k, label, p[k])),
      h('div', { class: 'tip-total' }, h('span', null, attacksOnly ? 'Attacks' : 'Requests'), h('strong', null, num(attacksOnly ? p.blocked + p.monitored : p.requests))));
    tip.hidden = false;
    const tw = tip.offsetWidth || 180;
    const left = cx + 14 + tw > width ? cx - tw - 14 : cx + 14;
    tip.style.left = `${Math.max(0, left)}px`;
    tip.style.top = `${pad.t}px`;
  };
  const hide = () => {
    cross.setAttribute('visibility', 'hidden'); colHi.setAttribute('visibility', 'hidden'); dots.setAttribute('visibility', 'hidden');
    tip.hidden = true; idx = -1;
  };
  const locate = (clientX) => {
    const r = svg.getBoundingClientRect();
    const px = clientX - r.left;
    return attacksOnly ? Math.floor((px - pad.l) / slot) : Math.round(((px - pad.l) / iw) * (n - 1));
  };
  const overlay = s('rect', {
    x: pad.l, y: pad.t, width: iw, height: ih, fill: 'transparent', class: 'c-overlay',
    onPointerMove: (e) => show(locate(e.clientX)),
    onPointerDown: (e) => show(locate(e.clientX)),
    onPointerLeave: hide,
  });
  const total = pts.reduce((a, p) => a + p.blocked + p.monitored, 0);
  const svg = s('svg', {
    width, height, viewBox: `0 0 ${width} ${height}`, class: 'chart', tabindex: '0', role: 'img',
    'aria-label': `${attacksOnly ? 'Attacks' : 'Traffic'} chart, ${n} intervals, ${num(total)} attacks in total. Use the arrow keys to read values.`,
    onKeyDown: (e) => {
      if (e.key === 'ArrowRight') { show(idx < 0 ? 0 : idx + 1); e.preventDefault(); }
      if (e.key === 'ArrowLeft') { show(idx < 0 ? n - 1 : idx - 1); e.preventDefault(); }
      if (e.key === 'Escape') hide();
    },
    onBlur: hide,
  }, grid, colHi, marks, cross, dots, xLabels, overlay);
  box.replaceChildren(h('div', { class: 'chart-wrap' }, svg, tip));
}

function tipRow(kind, label, v) {
  return h('div', { class: 'tip-row' }, h('span', { class: `swatch sw-${kind}`, 'aria-hidden': 'true' }), h('span', null, label), h('strong', null, num(v)));
}

/** legend renders series swatches with labels. */
export function legend(items) {
  return h('div', { class: 'legend' }, items.map(([kind, label]) => h('span', { class: 'legend-item' },
    h('span', { class: `swatch sw-${kind}`, 'aria-hidden': 'true' }), label)));
}

/** watchWidth redraws when the element's width changes; returns a disposer. */
export function watchWidth(el, draw) {
  let lastW = 0;
  const ro = new ResizeObserver(() => {
    if (!el.isConnected || el.clientWidth === lastW) return;
    lastW = el.clientWidth;
    draw();
  });
  ro.observe(el);
  return () => ro.disconnect();
}
