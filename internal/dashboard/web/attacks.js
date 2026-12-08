// Attacks: filterable event table and the event detail page with "Allow this".
import {
  h, clear, api, qs, num, stamp, ago, relTime, fullDate, actionBadge, skeleton, empty, errorBox, toast,
  busy, siteNames, copyButton, plural, formError, showFormError, reducedMotion, confirmDialog, reportError, editOnly,
} from './lib.js';
import { icon, categoryIcon } from './icons.js';
import { ruleDialog, ruleLabel, ruleTarget } from './access.js';
import { loadGeo, countryName, countryChip } from './geo.js';

const RANGES = [['', 'Any time'], ['1h', 'Last hour'], ['24h', 'Last 24 hours'], ['7d', 'Last 7 days'], ['30d', 'Last 30 days']];
const ACTIONS = [['', 'Any action'], ['blocked', 'Blocked'], ['monitored', 'Would block']];
const CATEGORIES = ['SQL injection', 'Cross-site scripting (XSS)', 'Command injection', 'PHP code injection', 'Java attack', 'Code injection',
  'Path traversal', 'Remote file inclusion', 'Session fixation', 'Scanner or attack tool', 'HTTP protocol attack', 'Multipart attack',
  'Protocol violation', 'Method not allowed', 'Malformed request body', 'Suspicious request'];
const FILTER_KEYS = ['site', 'action', 'category', 'q', 'ip', 'country', 'range'];

/** filterChip is a native <select> styled as a chip; active when it has a value. */
function filterChip(ic, label, options, value, onChange) {
  const sel = h('select', {
    class: 'chip-select', 'aria-label': label,
    onChange: (e) => { wrap.classList.toggle('is-active', !!e.target.value); onChange(e.target.value); },
  }, options.map(([v, l]) => h('option', { value: v, selected: v === value }, l)));
  const wrap = h('label', { class: ['chip', value && 'is-active'] }, icon(ic, { size: 14 }), sel, icon('chevronDown', { size: 12, cls: 'chip-chev' }));
  return wrap;
}

export async function renderAttacks(main, ctx, params) {
  const f = Object.fromEntries(FILTER_KEYS.map((k) => [k, params.get(k) || '']));
  const tbody = h('tbody');
  const table = h('table', { class: 'table events-table' },
    h('caption', { class: 'sr-only' }, 'Attacks, newest first. Select a row to see details.'),
    h('thead', null, h('tr', null,
      h('th', { scope: 'col', class: 'col-time' }, 'Time'),
      h('th', { scope: 'col', class: 'col-action' }, 'Action'),
      h('th', { scope: 'col', class: 'col-cat' }, 'Attack type'),
      h('th', { scope: 'col', class: 'col-req' }, 'Request'),
      h('th', { scope: 'col', class: 'col-site' }, 'Site'),
      h('th', { scope: 'col', class: 'col-ip' }, 'Source IP'),
      h('th', { scope: 'col', class: 'col-score num' }, h('abbr', { title: 'Anomaly score' }, 'Score')))),
    tbody);
  const tableCard = h('div', { class: 'card table-card', hidden: true }, h('div', { class: 'table-scroll' }, table));
  const more = h('div', { class: 'more' });
  const status = h('div', { class: 'list-status' });
  const count = h('span', { class: 'count-pill mono-num', hidden: true });
  const newPill = h('button', { class: 'new-pill', type: 'button', hidden: true, onClick: () => load() });

  // Filters live in the URL so links and reloads work. replaceState avoids
  // re-rendering the page (and losing input focus).
  const apply = () => {
    history.replaceState(null, '', '#/attacks' + qs(f));
    renderActiveFilters();
    load();
  };
  const search = h('input', {
    type: 'search', value: f.q, placeholder: 'Search path, user agent, type or IP', 'aria-label': 'Search attacks', class: 'search-input',
  });
  let debounce;
  search.addEventListener('input', () => {
    clearTimeout(debounce);
    debounce = setTimeout(() => { f.q = search.value.trim(); apply(); }, 300);
  });
  ctx.onDispose(() => clearTimeout(debounce));

  const siteSlot = h('span', { class: 'chip-slot' });
  const activeRow = h('div', { class: 'active-filters' });
  function renderActiveFilters() {
    const chips = [];
    if (f.ip) {
      chips.push(h('span', { class: 'chip chip-token' }, icon('globe', { size: 13 }), 'IP ', h('span', { class: 'mono' }, f.ip),
        h('button', { type: 'button', class: 'chip-x', 'aria-label': 'Remove IP filter', onClick: () => { f.ip = ''; apply(); } }, icon('close', { size: 12 }))));
    }
    if (f.country) {
      chips.push(h('span', { class: 'chip chip-token' }, icon('globe', { size: 13 }), 'Country ', h('strong', null, countryName(f.country)),
        h('button', { type: 'button', class: 'chip-x', 'aria-label': 'Remove country filter', onClick: () => { f.country = ''; apply(); } }, icon('close', { size: 12 }))));
    }
    const any = FILTER_KEYS.some((k) => f[k]);
    if (any) {
      chips.push(h('a', { class: 'link small clear-all', href: '#/attacks' }, 'Clear all filters'));
    }
    activeRow.replaceChildren(...chips);
    activeRow.hidden = !chips.length;
  }

  clear(main,
    h('div', { class: 'page-head' },
      h('div', null,
        h('h1', null, 'Attacks', count),
        h('p', { class: 'page-sub' }, 'Every request HostWall blocked, or would block in monitor mode.'))),
    h('form', {
      class: 'filterbar', role: 'search',
      onSubmit: (e) => { e.preventDefault(); clearTimeout(debounce); f.q = search.value.trim(); apply(); },
    },
    h('div', { class: 'search' }, icon('search', { size: 16, cls: 'search-ic' }), search, h('kbd', { class: 'search-kbd', 'aria-hidden': 'true' }, '/')),
    h('div', { class: 'chips' },
      siteSlot,
      filterChip('shield', 'Action', ACTIONS, f.action, (v) => { f.action = v; apply(); }),
      filterChip('filter', 'Attack type', [['', 'Any type'], ...CATEGORIES.map((c) => [c, c])], f.category, (v) => { f.category = v; apply(); }),
      filterChip('clock', 'Time range', RANGES, f.range, (v) => { f.range = v; apply(); }))),
    activeRow,
    newPill,
    status, tableCard, more);
  renderActiveFilters();

  siteNames().then((names) => {
    if (!ctx.alive) return;
    siteSlot.replaceChildren(filterChip('sites', 'Site', [['', 'All sites'], ...names.map((n) => [n, n])], f.site, (v) => { f.site = v; apply(); }));
  }).catch(() => {});

  let seq = 0;
  let topId = 0;
  let shown = 0;
  async function load(before = 0) {
    const my = ++seq;
    newPill.hidden = true;
    if (!before) { tableCard.hidden = true; tbody.replaceChildren(); shown = 0; status.replaceChildren(skeleton('table', 8)); }
    more.replaceChildren();
    try {
      const [data] = await Promise.all([api('/api/events' + qs({ ...f, before: before || '', limit: 50 })), loadGeo().catch(() => null)]);
      if (!ctx.alive || my !== seq) return;
      status.replaceChildren();
      const events = data.events || [];
      if (!before) topId = events[0]?.id || 0;
      if (!before && !events.length) {
        const filtered = FILTER_KEYS.some((k) => f[k]);
        count.hidden = true;
        status.replaceChildren(h('div', { class: 'card' }, filtered
          ? empty({ icon: 'search', title: 'No matching attacks' }, 'Try a wider time range or remove some filters.', h('a', { class: 'btn', href: '#/attacks' }, 'Clear filters'))
          : empty({ icon: 'shield', title: 'No attacks yet' }, "Nothing has been blocked or flagged. That's good news. Attacks appear here the moment HostWall catches one.",
            h('a', { class: 'btn', href: '#/overview' }, 'Send a test attack'))));
        return;
      }
      tableCard.hidden = false;
      tbody.append(...events.map(eventRow));
      shown += events.length;
      count.textContent = data.next_before ? `${num(shown)}+` : num(shown);
      count.hidden = false;
      if (data.next_before) {
        const btn = h('button', { class: 'btn', type: 'button', onClick: () => busy(btn, () => load(data.next_before)) }, 'Load more');
        more.replaceChildren(btn);
      } else if (shown > 12) {
        more.replaceChildren(h('p', { class: 'muted small' }, "You've reached the end."));
      }
    } catch (err) {
      if (ctx.alive && my === seq) status.replaceChildren(errorBox(err, () => load(before)));
    }
  }

  // Poll for newer events and offer to show them, without shifting the list.
  const poll = setInterval(async () => {
    if (document.hidden || !topId) return;
    try {
      const data = await api('/api/events' + qs({ ...f, limit: 50 }));
      if (!ctx.alive) return;
      const n = (data.events || []).filter((e) => e.id > topId).length;
      if (n) {
        newPill.replaceChildren(icon('arrowUp', { size: 14 }), `${n >= 50 ? '50+' : n} new ${n === 1 ? 'attack' : 'attacks'}`);
        newPill.hidden = false;
      }
    } catch { /* try again later */ }
  }, 15000);
  ctx.onDispose(() => clearInterval(poll));
  await load();
}

function eventRow(e) {
  const href = `#/attacks/${Number(e.id)}`;
  const tr = h('tr', {
    class: `ev-row ev-${e.action}`,
    onClick: (ev) => { if (!ev.target.closest('a') && !window.getSelection()?.toString()) location.hash = href; },
  },
  h('td', { class: 'col-time' }, h('time', { datetime: e.time, title: fullDate(e.time), class: 'mono-num' }, stamp(e.time)), h('span', { class: 'ev-ago' }, ` · ${ago(e.time)}`)),
  h('td', { class: 'col-action' }, actionBadge(e.action)),
  h('td', { class: 'col-cat' }, h('a', { href, class: 'ev-cat' }, h('span', { class: 'ev-cat-ic' }, categoryIcon(e.category, 14)), h('span', { class: 'truncate' }, e.category || 'Suspicious request'))),
  h('td', { class: 'col-req' }, h('span', { class: 'req mono', title: `${e.method} ${e.uri}` }, h('span', { class: 'method' }, e.method), h('span', { class: 'req-uri' }, e.uri))),
  h('td', { class: 'col-site' }, h('span', { class: 'truncate', title: e.site }, e.site)),
  h('td', { class: 'col-ip' }, h('span', { class: 'ip-cell' }, countryChip(e.country), h('span', { class: 'mono' }, e.client_ip))),
  h('td', { class: 'col-score num' }, scorePill(e.score)));
  return tr;
}

function scorePill(score) {
  const n = Number(score) || 0;
  // A request refused by an access rule, a rate limit or a bot check isn't scored.
  if (!n) return h('span', { class: 'muted', title: 'Not scored: refused by a rule before attack inspection' }, '—');
  const tone = n >= 15 ? 'high' : n >= 8 ? 'mid' : 'low';
  return h('span', { class: `score score-${tone} mono-num`, title: `Anomaly score ${n}` }, num(n));
}

// ---------- detail ----------

const SCOPES = [
  ['param', 'Only this field on this path', 'Safest', 'Turns off the matched rules for just the field that triggered them.'],
  ['rule_path', 'These rules on this path', '', 'Turns off the matched rules for every field on this path.'],
  ['rule_site', 'These rules on the whole site', 'Widest', 'Turns off the matched rules everywhere on this site.'],
];

export async function renderAttack(main, ctx, id) {
  const crumbs = (label) => h('nav', { class: 'crumbs', 'aria-label': 'Breadcrumb' },
    h('a', { href: '#/attacks', class: 'crumb-link' }, icon('arrowLeft', { size: 14 }), 'Attacks'),
    h('span', { class: 'crumb-sep', 'aria-hidden': 'true' }, '/'),
    h('span', { 'aria-current': 'page', class: 'mono-num' }, label));
  clear(main, crumbs(`#${id}`), h('h1', { class: 'sr-only' }, `Event #${id}, loading`), skeleton('lines', 3), skeleton('lines', 6));
  if (!/^\d+$/.test(id)) { clear(main, crumbs('?'), errorBox(new Error('Invalid event id.'))); return; }
  let d;
  try {
    [d] = await Promise.all([api(`/api/events/${id}`), loadGeo().catch(() => null)]);
  } catch (err) {
    if (ctx.alive) clear(main, crumbs(`#${id}`), errorBox(err, () => renderAttack(main, ctx, id)));
    return;
  }
  if (!ctx.alive) return;
  const e = d.event || {};
  const det = e.details || {};
  const ex = d.explanation || {};
  const monitored = e.action === 'monitored';
  const matches = det.matches || [];
  // Refused because the address is on the block list, not by attack rules.
  const ipBlock = Boolean(det.access_rule) || /on block list$/.test(e.category || '');
  const blockIP = () => ruleDialog({ ip: e.client_ip, site: e.site, onDone: () => { location.hash = '#/access'; } });

  clear(main,
    crumbs(`Event #${Number(e.id)}`),
    h('header', { class: 'detail-head' },
      h('span', { class: `detail-ic detail-ic-${e.action}` }, categoryIcon(e.category, 22)),
      h('div', { class: 'detail-titles' },
        h('h1', null, e.category || 'Suspicious request'),
        h('div', { class: 'detail-meta' }, actionBadge(e.action),
          metaItem('sites', e.site),
          metaItem('clock', h('time', { datetime: e.time, title: fullDate(e.time) }, `${fullDate(e.time)} · ${relTime(e.time)}`)),
          e.status ? metaItem('hash', `HTTP ${e.status}`) : null)),
      h('div', { class: 'detail-actions' },
        copyButton(d.curl || '', 'Copy as cURL', { withText: true, cls: 'btn' }),
        h('a', { class: 'btn', href: `#/attacks${qs({ ip: e.client_ip })}` }, icon('filter', { size: 14 }), 'Same IP'),
        ipBlock ? null : h('button', { class: 'btn edit-only', type: 'button', onClick: blockIP }, icon('ban', { size: 14 }), 'Block IP'))),
    h('div', { class: 'detail-grid' },
      h('div', { class: 'stack' },
        h('section', { class: `card why why-${e.action}` },
          h('div', { class: 'why-head' },
            h('span', { class: 'why-ic' }, icon(monitored ? 'eye' : 'ban', { size: 18 })),
            h('div', null,
              h('h2', null, monitored ? 'Why would this be blocked?' : 'Why was this blocked?'),
              h('p', { class: 'why-summary' }, ex.summary || 'This request matched HostWall\'s attack rules.'))),
          (ex.details || []).length ? h('ul', { class: 'why-list' }, ex.details.map((x) => h('li', null, icon('check', { size: 14 }), h('span', null, x)))) : null,
          ex.advice ? h('div', { class: 'advice' }, icon('info', { size: 16 }), h('p', null, ex.advice)) : null,
          null),
        requestCard(e, det, matches),
        ipBlock ? null : h('section', { class: 'card' },
          h('div', { class: 'card-head' },
            h('div', null, h('h2', null, 'Matched rules'), h('p', { class: 'card-sub' }, `${plural(matches.length, 'rule')} from the OWASP Core Rule Set`)),
            scoreGauge(e.score)),
          matchesTable(matches))),
      h('div', { class: 'stack' },
        ipBlock ? unblockPanel(e, det, ctx) : editOnly(allowPanel(d, e, ctx)),
        h('section', { class: 'card card-pad' },
          h('h2', { class: 'h-sm' }, 'Visitor'),
          h('dl', { class: 'props' },
            prop('IP address', h('span', { class: 'prop-ip' }, h('span', { class: 'mono' }, e.client_ip), copyButton(e.client_ip, 'Copy IP', { cls: 'icon-btn icon-btn-sm' }))),
            e.country ? prop('Country', h('a', { class: 'link', href: `#/attacks${qs({ country: e.country })}`, title: 'All attacks from this country' }, countryChip(e.country, { withName: true }))) : null,
            prop('User agent', h('span', { class: 'mono wrap small' }, e.user_agent || '(none)'))),
          ipBlock ? null : h('button', { class: 'btn btn-sm btn-block btn-danger-soft edit-only', type: 'button', onClick: blockIP }, icon('ban', { size: 14 }), 'Block this IP'),
          h('a', { class: 'btn btn-sm btn-block', href: `#/attacks${qs({ ip: e.client_ip })}` }, 'All attacks from this IP', icon('arrowRight', { size: 14 })),
          h('a', { class: 'btn btn-sm btn-block btn-ghost', href: `#/requests${qs({ ip: e.client_ip })}` }, 'All requests from this IP', icon('arrowRight', { size: 14 }))),
        h('section', { class: 'card card-pad' },
          h('h2', { class: 'h-sm' }, 'Event'),
          h('dl', { class: 'props' },
            prop('Event ID', h('span', { class: 'mono' }, String(e.id))),
            e.request_id ? prop('Request ID', h('span', { class: 'prop-ip' }, h('span', { class: 'mono truncate' }, e.request_id), copyButton(e.request_id, 'Copy request ID', { cls: 'icon-btn icon-btn-sm' }))) : null,
            e.score ? prop('Anomaly score', h('span', { class: 'mono-num' }, num(e.score))) : null,
            det.paranoia ? prop('Paranoia level', String(det.paranoia)) : null,
            prop('Response', e.status ? `HTTP ${e.status}` : '—'))))));
}

const metaItem = (ic, content) => h('span', { class: 'meta-item' }, icon(ic, { size: 14 }), content);
const prop = (k, v) => h('div', { class: 'prop' }, h('dt', null, k), h('dd', null, v));

function scoreGauge(score) {
  const n = Number(score) || 0;
  const pct = Math.min(100, (n / 25) * 100);
  return h('div', { class: 'gauge', title: 'Anomaly score. Requests are blocked at 5 or more by default.' },
    h('span', { class: 'gauge-label' }, 'Score'),
    h('span', { class: 'gauge-track', 'aria-hidden': 'true' }, h('span', { class: 'gauge-fill', style: { width: `${pct}%` } }), h('span', { class: 'gauge-mark' })),
    h('strong', { class: 'mono-num' }, num(n)));
}

function safeDecode(v) {
  try { return decodeURIComponent(v.replace(/\+/g, ' ')); } catch { return v; }
}

/** highlight splits text into plain and <mark> parts for each needle. */
function highlight(text, needles) {
  const list = needles.filter((x) => x && x.length >= 2);
  if (!list.length) return [text];
  const lower = text.toLowerCase();
  const ranges = [];
  for (const nd of list) {
    const n = nd.toLowerCase();
    let i = lower.indexOf(n);
    while (i >= 0) { ranges.push([i, i + n.length]); i = lower.indexOf(n, i + n.length); }
  }
  if (!ranges.length) return [text];
  ranges.sort((a, b) => a[0] - b[0]);
  const merged = [];
  for (const r of ranges) {
    const last = merged[merged.length - 1];
    if (last && r[0] <= last[1]) last[1] = Math.max(last[1], r[1]); else merged.push([...r]);
  }
  const out = [];
  let pos = 0;
  for (const [a, b] of merged) {
    if (a > pos) out.push(text.slice(pos, a));
    out.push(h('mark', { class: 'hit' }, text.slice(a, b)));
    pos = b;
  }
  if (pos < text.length) out.push(text.slice(pos));
  return out;
}

function requestCard(e, det, matches) {
  const host = det.host || e.site;
  const scheme = det.scheme || 'https';
  const uri = e.uri || '/';
  const decoded = safeDecode(uri);
  const needles = [...new Set(matches.flatMap((m) => [m.value, m.data && m.data.length < 120 ? m.data : null]).filter(Boolean))];
  const hitKeys = new Set(matches.filter((m) => /^ARGS/.test(m.variable || '') && m.key).map((m) => m.key.toLowerCase()));
  let showDecoded = decoded !== uri;
  const line = h('div', { class: 'req-line' });
  const drawLine = () => {
    const text = showDecoded ? decoded : uri;
    line.replaceChildren(
      h('span', { class: 'method method-lg' }, e.method),
      h('code', { class: 'req-url mono' }, h('span', { class: 'req-host' }, `${scheme}://${host}`), highlight(text, needles)));
  };
  drawLine();
  const [path, query = ''] = uri.split(/\?(.*)/s);
  const params = [];
  if (query) {
    for (const part of query.split('&')) {
      if (!part) continue;
      const [k, v = ''] = part.split(/=(.*)/s);
      params.push([safeDecode(k), safeDecode(v)]);
    }
  }
  const headers = Object.entries(det.headers || {}).sort(([a], [b]) => a.localeCompare(b));
  const toggle = decoded !== uri
    ? h('div', { class: 'seg seg-sm', role: 'group', 'aria-label': 'URL encoding' },
      ['Decoded', 'Raw'].map((label) => {
        const b = h('button', {
          type: 'button', class: 'seg-btn', 'aria-pressed': String((label === 'Decoded') === showDecoded),
          onClick: () => { showDecoded = label === 'Decoded'; [...b.parentElement.children].forEach((x) => x.setAttribute('aria-pressed', String(x === b))); drawLine(); },
        }, label);
        return b;
      }))
    : null;
  return h('section', { class: 'card' },
    h('div', { class: 'card-head' },
      h('div', null, h('h2', null, 'Request'), h('p', { class: 'card-sub' }, needles.length ? 'Matched values are highlighted' : 'As received by HostWall')),
      toggle),
    h('div', { class: 'req-view' },
      line,
      params.length ? h('div', { class: 'req-section' },
        h('div', { class: 'eyebrow' }, 'Query parameters'),
        h('table', { class: 'kv' }, h('caption', { class: 'sr-only' }, `Query parameters of ${safeDecode(path)}`),
          h('tbody', null, params.map(([k, v]) => h('tr', { class: hitKeys.has(k.toLowerCase()) ? 'kv-hit' : '' },
            h('th', { scope: 'row', class: 'mono' }, k), h('td', { class: 'mono wrap' }, highlight(v, needles))))))) : null,
      h('div', { class: 'req-section' },
        h('div', { class: 'eyebrow' }, 'Headers'),
        headers.length
          ? h('table', { class: 'kv' }, h('caption', { class: 'sr-only' }, 'Request headers'),
            h('tbody', null, headers.map(([k, v]) => h('tr', null, h('th', { scope: 'row', class: 'mono' }, k), h('td', { class: 'mono wrap' }, highlight(v, needles))))))
          : h('p', { class: 'muted small' }, 'No headers recorded.')),
      h('p', { class: 'req-foot' }, icon('lock', { size: 13 }), 'Passwords, tokens and session cookies are redacted before storage.')));
}

function matchesTable(matches) {
  if (!matches.length) return h('div', { class: 'card-pad' }, h('p', { class: 'muted' }, 'No rule details were recorded.'));
  return h('div', { class: 'table-scroll' }, h('table', { class: 'table rules-table' },
    h('thead', null, h('tr', null, h('th', { scope: 'col' }, 'Rule'), h('th', { scope: 'col' }, 'What it detected'), h('th', { scope: 'col' }, 'Where'), h('th', { scope: 'col' }, 'Matched value'))),
    h('tbody', null, matches.map((m) => h('tr', null,
      h('td', null, h('span', { class: 'rule-id mono' }, String(m.rule_id))),
      h('td', null, h('div', { class: 'rule-msg' }, m.message || ''), m.severity ? h('span', { class: `sev sev-${String(m.severity).toLowerCase()}` }, String(m.severity).toLowerCase()) : null),
      h('td', null, m.variable ? h('span', { class: 'where mono' }, m.key ? `${m.variable}:${m.key}` : m.variable) : h('span', { class: 'muted' }, '—')),
      h('td', { class: 'col-value' }, m.value || m.data ? h('code', { class: 'value mono wrap' }, m.value || m.data) : h('span', { class: 'muted' }, '—')))))));
}

function exceptionLine(x) {
  return h('li', { class: 'ex-line' },
    h('span', { class: 'ex-rule mono' }, `#${x.rule_id}`),
    h('span', { class: 'ex-scope' },
      x.path ? h('span', { class: 'mono' }, x.path) : h('span', { class: 'muted' }, 'whole site'),
      h('span', { class: 'ex-sep', 'aria-hidden': 'true' }, icon('chevronRight', { size: 12 })),
      x.target ? h('span', { class: 'mono' }, x.target) : h('span', { class: 'muted' }, 'all fields')));
}

/**
 * unblockPanel replaces "Allow this" for requests refused by an access rule:
 * the fix there is to remove the rule, not to add an exception.
 */
function unblockPanel(e, det, ctx) {
  const panel = h('section', { class: 'card card-pad allow', 'aria-labelledby': 'unblock-title' });
  const cidr = det.access_cidr || e.client_ip;
  const cc = det.access_country || '';
  const kind = det.access_kind || (cc ? 'country' : 'ip');
  const label = ruleLabel({ kind, cidr, country: cc, value: det.access_value || '' });
  const why = {
    country: `${countryName(cc)} is on your block list, so requests from there are refused without inspection.`,
    asn: `The visitor's network, ${label}, is on your block list, so its requests are refused without inspection.`,
    host: `The visitor's checked hostname${det.access_host ? ` (${det.access_host})` : ''} is under ${label}, which is on your block list.`,
    ua: 'The request’s user agent matches a rule on your block list, so it was refused without inspection.',
    path: `Requests for ${label} are on your block list, so they are refused without inspection.`,
  }[kind] || 'This address is on your block list, so its requests are refused without inspection.';
  const head = h('div', { class: 'allow-head' },
    h('span', { class: 'allow-ic' }, icon('ban', { size: 18 })),
    h('div', null, h('h2', { id: 'unblock-title' }, 'Blocked by an access rule'),
      h('p', { class: 'muted small' }, why)));
  const manage = h('a', { class: 'link small', href: '#/access' }, 'Manage access rules');
  if (det.access_preset) {
    // A ready-made rule: it's turned off on the Access rules page, not deleted.
    clear(panel,
      h('div', { class: 'allow-head' },
        h('span', { class: 'allow-ic' }, icon('ban', { size: 18 })),
        h('div', null, h('h2', { id: 'unblock-title' }, 'Blocked by a ready-made rule'),
          h('p', { class: 'muted small' }, kind === 'path'
            ? `Requests for ${label} are covered by a ready-made rule you turned on, so they are refused without inspection.`
            : kind === 'asn'
              ? `The visitor's network, ${label}, is covered by a ready-made rule you turned on.`
              : kind === 'feed' || kind === 'dnsbl'
                ? 'The visitor’s address is on a public threat list that a ready-made rule you turned on uses.'
                : 'The request’s user agent matches a ready-made rule you turned on, so it was refused without inspection.'))),
      h('p', { class: 'small' }, 'To let these requests through, turn the rule off or limit it to other sites, or always allow the visitor’s address.'),
      h('a', { class: 'btn btn-block', href: '#/access' }, icon('shield', { size: 14 }), 'Ready-made rules'));
    return panel;
  }
  clear(panel, head, skeleton('lines', 2));
  (async () => {
    let rule = null;
    try {
      const data = await api('/api/access');
      rule = (data.rules || []).find((r) => r.id === det.access_rule) || null;
    } catch { /* show the generic text */ }
    if (!ctx.alive) return;
    if (!rule) {
      clear(panel, head, h('div', { class: 'banner banner-ok' }, icon('checkCircle', { size: 18 }), h('div', { class: 'banner-body' },
        h('strong', null, 'The rule has been removed'),
        h('span', { class: 'small' }, kind === 'path' || kind === 'ua' ? 'Matching requests are inspected as usual.' : `New requests from ${e.client_ip} are inspected as usual.`))), manage);
      return;
    }
    const btn = h('button', { class: 'btn btn-primary btn-block edit-only', type: 'button' }, icon('check', { size: 16 }), 'Unblock');
    btn.addEventListener('click', async () => {
      const ok = await confirmDialog({
        title: `Unblock ${label}?`,
        text: `The rule is deleted and ${kind === 'ip' ? label : kind === 'path' ? `requests for ${label}` : `visitors matching ${label}`} can reach ${rule.site || 'your sites'} again. They are still inspected for attacks.`,
        confirm: 'Unblock',
        danger: false,
      });
      if (!ok) return;
      busy(btn, async () => {
        try {
          await api(`/api/access/${Number(rule.id)}`, { method: 'DELETE' });
          toast(`${label} unblocked`, 'success');
          if (ctx.alive) panel.replaceWith(unblockPanel(e, { ...det, access_rule: -1 }, ctx));
        } catch (ex) { reportError(ex); }
      });
    });
    clear(panel, head,
      h('dl', { class: 'props' },
        prop('Rule', ruleTarget(rule)),
        prop('Applies to', rule.site || 'all sites'),
        rule.note ? prop('Note', rule.note) : null,
        prop('Added', h('span', { title: fullDate(rule.created_at) }, `${relTime(rule.created_at)}${rule.created_by ? ` by ${rule.created_by}` : ''}`))),
      btn, manage);
  })();
  return panel;
}

function allowPanel(d, e, ctx) {
  const scopes = d.scopes || {};
  const available = SCOPES.filter(([k]) => Array.isArray(scopes[k]) && scopes[k].length);
  const existing = d.exceptions || [];
  const panel = h('section', { class: 'card card-pad allow', 'aria-labelledby': 'allow-title' });
  const head = () => h('div', { class: 'allow-head' },
    h('span', { class: 'allow-ic' }, icon('exceptions', { size: 18 })),
    h('div', null, h('h2', { id: 'allow-title' }, 'Allow this'),
      h('p', { class: 'muted small' }, 'A real visitor or your own app? Add an exception so requests like this get through.')));
  const existingBox = existing.length
    ? h('div', { class: 'banner banner-ok' }, icon('checkCircle', { size: 18 }), h('div', { class: 'banner-body' },
      h('strong', null, `Already allowed (${plural(existing.length, 'exception')})`),
      h('ul', { class: 'ex-list' }, existing.map(exceptionLine)),
      h('a', { class: 'link small', href: '#/exceptions' }, 'Manage exceptions')))
    : null;
  if (!available.length) {
    clear(panel, head(), existingBox, h('p', { class: 'muted small' }, "This event can't be turned into an exception automatically."));
    return panel;
  }
  const err = formError();
  const preview = h('ul', { class: 'ex-list' });
  const previewCount = h('span', { class: 'muted small' });
  const name = 'scope';
  const showPreview = (k) => {
    preview.replaceChildren(...(scopes[k] || []).map(exceptionLine));
    previewCount.textContent = `Will create ${plural((scopes[k] || []).length, 'exception')}`;
  };
  const radios = available.map(([k, label, tag, text], i) => h('label', { class: 'scope-card' },
    h('input', { type: 'radio', name, value: k, checked: i === 0, onChange: () => showPreview(k) }),
    h('span', { class: 'scope-radio', 'aria-hidden': 'true' }),
    h('span', { class: 'scope-text' },
      h('span', { class: 'scope-title' }, label, tag ? h('span', { class: `tag tag-${tag.toLowerCase()}` }, tag) : null),
      h('span', { class: 'muted small' }, text))));
  showPreview(available[0][0]);
  const note = h('input', { type: 'text', maxlength: '200', placeholder: 'e.g. Rich-text editor on the blog', id: 'allow-note' });
  const btn = h('button', { class: 'btn btn-primary btn-block', type: 'submit' }, icon('check', { size: 16 }), 'Allow this');
  const form = h('form', {
    class: 'allow-form',
    onSubmit: (ev) => {
      ev.preventDefault();
      showFormError(err, null);
      const scope = form.querySelector(`input[name="${name}"]:checked`)?.value;
      busy(btn, async () => {
        try {
          const r = await api(`/api/events/${Number(e.id)}/allow`, { method: 'POST', body: { scope, note: note.value.trim() } });
          if (!ctx.alive) return;
          const created = r.created || [];
          toast(`Created ${plural(created.length, 'exception')}`, 'success');
          panel.replaceChildren(head(),
            h('div', { class: ['banner banner-ok', !reducedMotion() && 'pop'], role: 'status' }, icon('checkCircle', { size: 18 }), h('div', { class: 'banner-body' },
              h('strong', null, `Done: ${plural(created.length, 'exception')} created`),
              h('span', { class: 'small' }, 'Matching requests are no longer blocked. The change is already active.'),
              h('ul', { class: 'ex-list' }, [...existing, ...created].map(exceptionLine)),
              h('a', { class: 'link small', href: '#/exceptions' }, 'Manage exceptions'))));
        } catch (ex) { showFormError(err, ex); }
      });
    },
  },
  h('fieldset', { class: 'fieldset' }, h('legend', { class: 'eyebrow' }, 'What should be allowed?'), h('div', { class: 'scope-list' }, radios)),
  h('div', { class: 'preview-box' }, previewCount, preview),
  h('div', { class: 'field' }, h('label', { for: 'allow-note' }, 'Note ', h('span', { class: 'muted' }, '(optional)')), note),
  err, btn);
  clear(panel, head(), existingBox, form);
  return panel;
}
