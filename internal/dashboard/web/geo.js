// Countries: names, country chips, the world map and the live requests chart.
import { h, s, api, num, short } from './lib.js';

let geoPromise = null;
let names = {};
let geoStatus = null;

/** loadGeo fetches country names and the database status once. */
export function loadGeo() {
  if (!geoPromise) {
    geoPromise = api('/api/geo').then((d) => {
      names = d.countries || {};
      geoStatus = d.status || null;
      return d;
    }).catch((err) => { geoPromise = null; throw err; });
  }
  return geoPromise;
}

export const geoState = () => geoStatus;

/** countryName returns "Germany" for "DE" (after loadGeo), else the code. */
export function countryName(cc) {
  if (!cc) return 'Unknown';
  return names[cc] || cc;
}

/** countryCodes returns every code, sorted by name. */
export function countryCodes() {
  return Object.keys(names).sort((a, b) => names[a].localeCompare(names[b]));
}

/** countryChip renders a small code badge with the country name as a tooltip. */
export function countryChip(cc, { withName = false } = {}) {
  if (!cc) return null;
  const name = countryName(cc);
  return h('span', { class: `cc-chip${withName ? ' cc-chip-name' : ''}`, title: name, 'aria-label': name },
    h('span', { class: 'cc-code', 'aria-hidden': 'true' }, cc), withName ? h('span', { class: 'cc-name' }, name) : null);
}

let worldPromise = null;
function loadWorld() {
  if (!worldPromise) worldPromise = fetch('world.json', { credentials: 'same-origin' }).then((r) => {
    if (!r.ok) throw new Error('map unavailable');
    return r.json();
  }).catch((err) => { worldPromise = null; throw err; });
  return worldPromise;
}

const STEPS = 5;

/**
 * worldMap draws a choropleth into box: countries shaded by values[cc] on a
 * single-hue log scale. tip(cc) returns [[label, value], ...] for the hover
 * card; onSelect(cc) runs when a country is clicked.
 */
export async function worldMap(box, { values, title, tip, onSelect, tone }) {
  box.classList.toggle('map-red', tone === 'red');
  box.replaceChildren(h('div', { class: 'map-loading' }));
  let world;
  try { world = await loadWorld(); } catch {
    box.replaceChildren(h('div', { class: 'chart-empty small muted' }, 'The map could not be loaded.'));
    return;
  }
  const max = Math.max(0, ...Object.values(values));
  const step = (v) => (!v || !max ? 0 : Math.max(1, Math.ceil((Math.log(v + 1) / Math.log(max + 1)) * STEPS)));
  const card = h('div', { class: 'chart-tip map-tip', hidden: true, role: 'status', 'aria-live': 'polite' });
  const wrap = h('div', { class: 'map-wrap' });
  let active = null;
  const show = (cc, e) => {
    const rows = tip ? tip(cc) : [[title, num(values[cc] || 0)]];
    card.replaceChildren(h('div', { class: 'tip-time' }, countryName(cc)),
      ...rows.map(([k, v]) => h('div', { class: 'tip-row' }, h('span', null, k), h('strong', null, v))));
    card.hidden = false;
    const r = wrap.getBoundingClientRect();
    const x = e.clientX - r.left, y = e.clientY - r.top;
    const tw = card.offsetWidth || 180, th = card.offsetHeight || 60;
    card.style.left = `${Math.max(0, Math.min(r.width - tw, x + 14))}px`;
    card.style.top = `${Math.max(0, y - th - 10)}px`;
  };
  const hide = () => { card.hidden = true; active?.classList.remove('is-hover'); active = null; };
  const paths = Object.entries(world.c).map(([cc, d]) => {
    const v = values[cc] || 0;
    return s('path', {
      d, class: `map-c m-${step(v)}${onSelect && v ? ' is-link' : ''}`, 'data-cc': cc,
      onPointerMove: (e) => {
        if (active !== e.currentTarget) { active?.classList.remove('is-hover'); active = e.currentTarget; active.classList.add('is-hover'); }
        show(cc, e);
      },
      onPointerLeave: hide,
      onClick: () => { if (onSelect && v) onSelect(cc); },
    });
  });
  const listed = Object.entries(values).filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1]);
  const svg = s('svg', {
    viewBox: `0 0 ${world.w} ${world.h}`, class: 'world', role: 'img', preserveAspectRatio: 'xMidYMid meet',
    'aria-label': listed.length
      ? `World map of ${title.toLowerCase()} by country. Most: ${listed.slice(0, 3).map(([cc, v]) => `${countryName(cc)} ${num(v)}`).join(', ')}.`
      : `World map of ${title.toLowerCase()} by country. No data yet.`,
  }, paths);
  wrap.append(svg, card);
  const scale = h('div', { class: 'map-scale', 'aria-hidden': 'true' },
    h('span', null, 'Fewer'),
    h('span', { class: 'map-ramp' }, ...Array.from({ length: STEPS }, (_, i) => h('i', { class: `m-${i + 1}` }))),
    h('span', null, max ? `${short(max)} ${title.toLowerCase()}` : 'More'));
  box.replaceChildren(wrap, scale);
}

/** liveChart draws requests per second for the last minute (a 2px line). */
export function liveChart(box, points) {
  const width = Math.max(240, box.clientWidth || 400);
  const height = 120;
  const pad = { l: 34, r: 8, t: 10, b: 20 };
  const iw = width - pad.l - pad.r, ih = height - pad.t - pad.b;
  const vals = points.map((p) => p.requests);
  const max = Math.max(4, ...vals);
  const niceMax = Math.ceil(max / 4) * 4;
  const x = (i) => pad.l + (i / Math.max(1, points.length - 1)) * iw;
  const y = (v) => pad.t + ih - (v / niceMax) * ih;
  const grid = [0, 0.5, 1].map((f) => [
    s('line', { x1: pad.l, x2: width - pad.r, y1: y(niceMax * f), y2: y(niceMax * f), class: f ? 'c-grid' : 'c-axis' }),
    s('text', { x: pad.l - 6, y: y(niceMax * f) + 4, 'text-anchor': 'end', class: 'c-tick' }, short(niceMax * f)),
  ]);
  const line = points.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)} ${y(p.requests).toFixed(1)}`).join('');
  const area = `${line}L${x(points.length - 1).toFixed(1)} ${y(0)}L${x(0).toFixed(1)} ${y(0)}Z`;
  const blockedLine = points.some((p) => p.blocked)
    ? s('path', { d: points.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)} ${y(p.blocked).toFixed(1)}`).join(''), class: 'live-blocked' })
    : null;
  const cross = s('line', { class: 'c-cross', y1: pad.t, y2: pad.t + ih, visibility: 'hidden' });
  const dot = s('circle', { r: 4, class: 'live-dot', visibility: 'hidden' });
  const tip = h('div', { class: 'chart-tip', hidden: true, role: 'status' });
  const show = (clientX) => {
    const r = svg.getBoundingClientRect();
    const i = Math.max(0, Math.min(points.length - 1, Math.round(((clientX - r.left - pad.l) / iw) * (points.length - 1))));
    const p = points[i];
    const cx = x(i);
    cross.setAttribute('x1', cx); cross.setAttribute('x2', cx); cross.setAttribute('visibility', 'visible');
    dot.setAttribute('cx', cx); dot.setAttribute('cy', y(p.requests)); dot.setAttribute('visibility', 'visible');
    const ago = points.length - 1 - i;
    tip.replaceChildren(h('div', { class: 'tip-time' }, ago ? `${ago} s ago` : 'Now'),
      h('div', { class: 'tip-row' }, h('span', null, 'Requests'), h('strong', null, num(p.requests))),
      h('div', { class: 'tip-row' }, h('span', null, 'Blocked'), h('strong', null, num(p.blocked))));
    tip.hidden = false;
    const tw = tip.offsetWidth || 160;
    tip.style.left = `${cx + 12 + tw > width ? cx - tw - 12 : cx + 12}px`;
    tip.style.top = '0px';
  };
  const hide = () => { cross.setAttribute('visibility', 'hidden'); dot.setAttribute('visibility', 'hidden'); tip.hidden = true; };
  const total = vals.reduce((a, b) => a + b, 0);
  const svg = s('svg', {
    width, height, viewBox: `0 0 ${width} ${height}`, class: 'chart', role: 'img',
    'aria-label': `Requests per second over the last minute: ${num(total)} requests, now ${num(vals[vals.length - 1] || 0)} per second.`,
  }, grid, s('path', { d: area, class: 'live-area' }), s('path', { d: line, class: 'live-line' }), blockedLine, cross, dot,
  s('text', { x: pad.l, y: height - 4, class: 'c-tick' }, '60 s ago'),
  s('text', { x: width - pad.r, y: height - 4, 'text-anchor': 'end', class: 'c-tick' }, 'now'),
  s('rect', { x: pad.l, y: pad.t, width: iw, height: ih, fill: 'transparent', class: 'c-overlay',
    onPointerMove: (e) => show(e.clientX), onPointerDown: (e) => show(e.clientX), onPointerLeave: hide }));
  box.replaceChildren(h('div', { class: 'chart-wrap' }, svg, tip));
}
