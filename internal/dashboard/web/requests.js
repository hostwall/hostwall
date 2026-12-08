// Requests: the request log. Every request a site received, clean or not,
// with filters, live updates and a detail dialog.
import {
  h, api, qs, num, stamp, ago, fullDate, badge, bytes, skeleton, empty, errorBox, busy, siteNames, copyButton,
  openDialog, clear,
} from './lib.js';
import { icon } from './icons.js';
import { ruleDialog } from './access.js';
import { loadGeo, countryName, countryChip } from './geo.js';

const STATUSES = [['', 'Any status'], ['2xx', '2xx success'], ['3xx', '3xx redirect'], ['4xx', '4xx client error'], ['5xx', '5xx server error']];
const ACTIONS = [['', 'Any result'], ['allowed', 'Allowed'], ['blocked', 'Blocked'], ['monitored', 'Would block'], ['challenged', 'Checked'], ['error', 'Error']];
const METHODS = [['', 'Any method'], ...['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].map((m) => [m, m])];
const FILTER_KEYS = ['site', 'status', 'action', 'method', 'ip', 'country', 'q'];
const MAX_ROWS = 1000; // rows kept on screen while live
const LIVE_MS = 3000;

function filterChip(ic, label, options, value, onChange) {
  const sel = h('select', {
    class: 'chip-select', 'aria-label': label,
    onChange: (e) => { wrap.classList.toggle('is-active', !!e.target.value); onChange(e.target.value); },
  }, options.map(([v, l]) => h('option', { value: v, selected: v === value }, l)));
  const wrap = h('label', { class: ['chip', value && 'is-active'] }, icon(ic, { size: 14 }), sel, icon('chevronDown', { size: 12, cls: 'chip-chev' }));
  return wrap;
}

/** ms formats a duration in microseconds for people. */
export function ms(us) {
  const n = Number(us) || 0;
  if (n <= 0) return '—'; // refused before reaching the app or the firewall: nothing to time
  if (n < 1000) return `${n} µs`;
  if (n < 10000) return `${(n / 1000).toFixed(1)} ms`;
  if (n < 1e6) return `${Math.round(n / 1000)} ms`;
  return `${(n / 1e6).toFixed(2)} s`;
}

function statusPill(code) {
  const n = Number(code) || 0;
  const tone = n >= 500 ? 'err' : n >= 400 ? 'warn' : n >= 300 ? 'info' : n >= 200 ? 'ok' : 'off';
  return h('span', { class: `status-code sc-${tone} mono-num`, title: `HTTP ${n || '—'}` }, n ? String(n) : '—');
}

function resultBadge(action) {
  switch (action) {
    case 'blocked': return badge('block', 'Blocked', true);
    case 'monitored': return badge('monitor', 'Would block', true);
    case 'challenged': return badge('check', 'Checked', true);
    case 'error': return badge('block', 'Error', true);
    default: return badge('ok', 'Allowed', true);
  }
}

export async function renderRequests(main, ctx, params) {
  const f = Object.fromEntries(FILTER_KEYS.map((k) => [k, params.get(k) || '']));
  const tbody = h('tbody');
  const table = h('table', { class: 'table events-table requests-table' },
    h('caption', { class: 'sr-only' }, 'Requests, newest first. Select a row to see details.'),
    h('thead', null, h('tr', null,
      h('th', { scope: 'col', class: 'col-time' }, 'Time'),
      h('th', { scope: 'col', class: 'col-status' }, 'Status'),
      h('th', { scope: 'col', class: 'col-req' }, 'Request'),
      h('th', { scope: 'col', class: 'col-action' }, 'Result'),
      h('th', { scope: 'col', class: 'col-dur num' }, 'Time taken'),
      h('th', { scope: 'col', class: 'col-site' }, 'Site'),
      h('th', { scope: 'col', class: 'col-ip' }, 'Client IP'))),
    tbody);
  const tableCard = h('div', { class: 'card table-card', hidden: true }, h('div', { class: 'table-scroll' }, table));
  const more = h('div', { class: 'more' });
  const status = h('div', { class: 'list-status' });
  const notice = h('div');
  const count = h('span', { class: 'count-pill mono-num', hidden: true });

  let live = true;
  const liveBtn = h('button', {
    class: 'btn btn-sm live-btn', type: 'button', 'aria-pressed': 'true',
    onClick: () => { live = !live; renderLive(); if (live) pollNow(); },
  });
  const renderLive = () => {
    liveBtn.setAttribute('aria-pressed', String(live));
    liveBtn.classList.toggle('is-live', live);
    liveBtn.replaceChildren(h('span', { class: 'live-dot', 'aria-hidden': 'true' }), live ? 'Live' : 'Paused');
    liveBtn.title = live ? 'New requests appear automatically. Click to pause.' : 'Click to show new requests as they arrive.';
  };
  renderLive();

  const apply = () => {
    history.replaceState(null, '', '#/requests' + qs(f));
    renderActiveFilters();
    load();
  };
  const search = h('input', {
    type: 'search', value: f.q, placeholder: 'Search path, user agent, request ID or IP', 'aria-label': 'Search requests', class: 'search-input',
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
    if (FILTER_KEYS.some((k) => f[k])) chips.push(h('a', { class: 'link small clear-all', href: '#/requests' }, 'Clear all filters'));
    activeRow.replaceChildren(...chips);
    activeRow.hidden = !chips.length;
  }

  clear(main,
    h('div', { class: 'page-head' },
      h('div', null,
        h('h1', null, 'Requests', count),
        h('p', { class: 'page-sub' }, 'Every request your sites received, allowed or not.')),
      h('div', { class: 'page-actions' }, liveBtn)),
    notice,
    h('form', {
      class: 'filterbar', role: 'search',
      onSubmit: (e) => { e.preventDefault(); clearTimeout(debounce); f.q = search.value.trim(); apply(); },
    },
    h('div', { class: 'search' }, icon('search', { size: 16, cls: 'search-ic' }), search, h('kbd', { class: 'search-kbd', 'aria-hidden': 'true' }, '/')),
    h('div', { class: 'chips' },
      siteSlot,
      filterChip('activity', 'Status', STATUSES, f.status, (v) => { f.status = v; apply(); }),
      filterChip('shield', 'Result', ACTIONS, f.action, (v) => { f.action = v; apply(); }),
      filterChip('code', 'Method', METHODS, f.method, (v) => { f.method = v; apply(); }))),
    activeRow,
    status, tableCard, more);
  renderActiveFilters();

  siteNames().then((names) => {
    if (!ctx.alive) return;
    siteSlot.replaceChildren(filterChip('sites', 'Site', [['', 'All sites'], ...names.map((n) => [n, n])], f.site, (v) => { f.site = v; apply(); }));
  }).catch(() => {});

  const showNotice = (enabled, days) => {
    notice.replaceChildren(enabled ? '' : h('div', { class: 'banner banner-warn', role: 'status' }, icon('info', { size: 18 }), h('div', { class: 'banner-body' },
      h('strong', null, 'The request log is off'),
      h('span', { class: 'small' }, 'New requests are not recorded. Attacks are still logged on the Attacks page. '),
      h('a', { class: 'link small', href: '#/settings' }, 'Turn it on in Settings'))));
    status.dataset.days = String(days || '');
  };

  let seq = 0;
  let topId = 0;
  let shown = 0;
  async function load(before = 0) {
    const my = ++seq;
    if (!before) { tableCard.hidden = true; tbody.replaceChildren(); shown = 0; topId = 0; status.replaceChildren(skeleton('table', 10)); }
    more.replaceChildren();
    try {
      const [data] = await Promise.all([api('/api/requests' + qs({ ...f, before: before || '', limit: 100 })), loadGeo().catch(() => null)]);
      if (!ctx.alive || my !== seq) return;
      showNotice(data.enabled, data.days);
      status.replaceChildren();
      const list = data.requests || [];
      if (!before) topId = list[0]?.id || 0;
      if (!before && !list.length) {
        count.hidden = true;
        const filtered = FILTER_KEYS.some((k) => f[k]);
        status.replaceChildren(h('div', { class: 'card' }, filtered
          ? empty({ icon: 'search', title: 'No matching requests' }, 'Remove some filters, or wait for new traffic.', h('a', { class: 'btn', href: '#/requests' }, 'Clear filters'))
          : empty({ icon: 'activity', title: 'No requests yet' }, data.enabled
            ? `Requests appear here as soon as your sites get traffic. They are kept for ${data.days} ${data.days === 1 ? 'day' : 'days'}.`
            : 'The request log is off, so nothing is recorded.')));
        return;
      }
      tableCard.hidden = false;
      tbody.append(...list.map(row));
      shown += list.length;
      updateCount(!!data.next_before);
      if (data.next_before) {
        const btn = h('button', { class: 'btn', type: 'button', onClick: () => busy(btn, () => load(data.next_before)) }, 'Load more');
        more.replaceChildren(btn);
      } else if (shown > 20) {
        more.replaceChildren(h('p', { class: 'muted small' }, "You've reached the end."));
      }
    } catch (err) {
      if (ctx.alive && my === seq) status.replaceChildren(errorBox(err, () => load(before)));
    }
  }
  let hasMore = false;
  function updateCount(more) {
    hasMore = more || hasMore;
    count.textContent = hasMore ? `${num(shown)}+` : num(shown);
    count.hidden = false;
  }

  // Live: fetch what is newer than the top row and put it on top.
  let polling = false;
  async function pollNow() {
    if (!live || polling || document.hidden || !ctx.alive) return;
    polling = true;
    const my = seq;
    try {
      const data = await api('/api/requests' + qs({ ...f, after: topId || '', limit: 200 }));
      if (!ctx.alive || my !== seq) return;
      const list = (data.requests || []).filter((r) => r.id > topId);
      if (!list.length) return;
      if (!topId) { load(); return; }
      topId = list[0].id;
      tableCard.hidden = false;
      status.replaceChildren();
      const rows = list.map((r) => { const tr = row(r); tr.classList.add('row-new'); return tr; });
      tbody.prepend(...rows);
      shown += list.length;
      while (tbody.rows.length > MAX_ROWS) { tbody.lastElementChild.remove(); shown--; hasMore = true; }
      updateCount(false);
    } catch { /* try again on the next tick */ } finally { polling = false; }
  }
  const timer = setInterval(pollNow, LIVE_MS);
  ctx.onDispose(() => clearInterval(timer));
  await load();
}

function row(r) {
  const tr = h('tr', {
    class: `ev-row rq-row rq-${r.action}`, tabindex: '0',
    onClick: (ev) => { if (!ev.target.closest('a') && !window.getSelection()?.toString()) showRequest(r.id); },
    onKeydown: (ev) => { if (ev.key === 'Enter') showRequest(r.id); },
  },
  h('td', { class: 'col-time' }, h('time', { datetime: r.time, title: fullDate(r.time), class: 'mono-num' }, stamp(r.time)), h('span', { class: 'ev-ago' }, ` · ${ago(r.time)}`)),
  h('td', { class: 'col-status' }, statusPill(r.status)),
  h('td', { class: 'col-req' }, h('span', { class: 'req mono', title: `${r.method} ${r.host}${r.uri}` }, h('span', { class: 'method' }, r.method), h('span', { class: 'req-uri' }, r.uri))),
  h('td', { class: 'col-action' }, resultBadge(r.action)),
  h('td', { class: 'col-dur num mono-num' }, ms(r.duration_us)),
  h('td', { class: 'col-site' }, h('span', { class: 'truncate', title: r.host }, r.site || r.host)),
  h('td', { class: 'col-ip' }, h('span', { class: 'ip-cell' }, countryChip(r.country), h('span', { class: 'mono' }, r.client_ip))));
  return tr;
}

async function showRequest(id) {
  openDialog('Request', (close) => {
    const body = h('div', { class: 'stack' }, skeleton('lines', 6));
    api(`/api/requests/${Number(id)}`).then((d) => body.replaceChildren(...detail(d, close))).catch((err) => body.replaceChildren(errorBox(err)));
    return body;
  }, { wide: true, iconName: 'activity' });
}

function detail(d, close) {
  const r = d.request;
  const go = (href) => () => { close(); location.hash = href; };
  const rows = [
    ['Time', h('span', { title: r.time }, fullDate(r.time))],
    ['Status', h('span', null, statusPill(r.status))],
    ['Result', resultBadge(r.action)],
    ['Inspected', r.inspected ? 'Yes' : h('span', { class: 'muted' }, 'No (static file, skipped path or mode off)')],
    ['Time taken', h('span', { class: 'mono-num' }, `${ms(r.duration_us)}${r.inspected ? ` · WAF ${ms(r.waf_us)}` : ''}`)],
    ['Response size', h('span', { class: 'mono-num' }, bytes(r.bytes))],
    ['Site', r.site || '—'],
    ['Client IP', h('span', { class: 'mono' }, r.client_ip)],
    r.country ? ['Country', countryChip(r.country, { withName: true })] : null,
    ['User agent', r.user_agent ? h('span', { class: 'mono wrap small' }, r.user_agent) : h('span', { class: 'muted' }, 'none')],
    ['Referer', r.referer ? h('span', { class: 'mono wrap small' }, r.referer) : h('span', { class: 'muted' }, 'none')],
    ['Request ID', h('span', { class: 'path-row' }, h('span', { class: 'mono small' }, r.request_id), copyButton(r.request_id, 'Copy request ID', { cls: 'icon-btn icon-btn-sm' }))],
  ];
  return [
    h('div', { class: 'req-line' }, h('span', { class: 'method method-lg' }, r.method),
      h('span', { class: 'req-url mono' }, h('span', { class: 'req-host' }, r.host), r.uri)),
    h('table', { class: 'kv' }, h('tbody', null, rows.filter(Boolean).map(([k, v]) => h('tr', null, h('th', { scope: 'row' }, k), h('td', null, v))))),
    d.curl ? h('div', { class: 'req-section' },
      h('div', { class: 'card-title-row' }, h('h3', { class: 'eyebrow' }, 'Replay with cURL'), copyButton(d.curl, 'Copy', { withText: true })),
      h('pre', { class: 'code-block mono small wrap' }, d.curl)) : null,
    h('div', { class: 'form-actions' },
      h('button', { class: 'btn btn-danger-soft edit-only', type: 'button', onClick: () => { close(); ruleDialog({ ip: r.client_ip, site: r.site }); } }, icon('ban', { size: 14 }), 'Block this IP'),
      h('button', { class: 'btn', type: 'button', onClick: go(`#/requests?ip=${encodeURIComponent(r.client_ip)}`) }, icon('filter', { size: 14 }), 'Requests from this IP'),
      d.event_id ? h('button', { class: 'btn btn-primary', type: 'button', onClick: go(`#/attacks/${Number(d.event_id)}`) }, icon('shield', { size: 14 }), 'View attack details') : null),
  ];
}


