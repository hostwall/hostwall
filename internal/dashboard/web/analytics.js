// Analytics: insights, visitors, live traffic, countries, status codes,
// browsers and bots, paths, referrers and sites, from the request log.
import { h, clear, api, qs, num, num1, short, bytes, skeleton, errorBox, segmented, siteSelect, siteNames } from './lib.js';
import { icon } from './icons.js';
import { loadGeo, countryName, countryChip, worldMap, liveChart } from './geo.js';
import { watchWidth } from './charts.js';
import { ruleDialog } from './access.js';

const RANGES = [['1h', '1H'], ['24h', '24H'], ['7d', '7D'], ['30d', '30D']];
const RANGE_NAMES = { '1h': 'hour', '24h': '24 hours', '7d': '7 days', '30d': '30 days' };
const view = { range: '24h', site: '', metric: 'requests' };

export async function renderAnalytics(main, ctx, params) {
  if (RANGE_NAMES[params.get('range')]) view.range = params.get('range');
  if (params.has('site')) view.site = params.get('site');
  const body = h('div', { class: 'stack' }, skeleton('cards', 4), skeleton('chart'));
  const siteSlot = h('div', { class: 'site-slot' });
  const sync = () => history.replaceState(null, '', '#/analytics' + qs({ range: view.range === '24h' ? '' : view.range, site: view.site }));
  clear(main,
    h('div', { class: 'page-head' },
      h('div', null, h('h1', null, 'Analytics'),
        h('p', { class: 'page-sub' }, 'Who visits your sites, from where, and what needs your attention.')),
      h('div', { class: 'toolbar' }, siteSlot,
        segmented(RANGES, view.range, (v) => { view.range = v; sync(); load(); }, 'Time range'))),
    body);
  siteNames().then((names) => {
    if (ctx.alive && names.length > 1) siteSlot.replaceChildren(siteSelect(names, view.site, (v) => { view.site = v; sync(); load(); }));
  }).catch(() => {});

  // Live requests per second, polled while the page is visible.
  const liveBox = h('div', { class: 'live-box' });
  const liveNow = h('span', { class: 'mono-num' }, '–');
  let livePoints = [];
  const drawLive = () => { if (livePoints.length) liveChart(liveBox, livePoints); };
  async function pollLive() {
    if (document.hidden) return;
    try {
      const d = await api('/api/live');
      if (!ctx.alive) return;
      livePoints = d.points || [];
      const last5 = livePoints.slice(-5);
      liveNow.textContent = num1(last5.reduce((a, p) => a + p.requests, 0) / Math.max(1, last5.length));
      drawLive();
    } catch { /* keep the last chart */ }
  }
  const liveTimer = setInterval(pollLive, 2000);
  ctx.onDispose(() => clearInterval(liveTimer));
  ctx.onDispose(watchWidth(liveBox, drawLive));

  let seq = 0;
  async function load() {
    const my = ++seq;
    try {
      const [d] = await Promise.all([api('/api/analytics' + qs({ range: view.range, site: view.site })), loadGeo().catch(() => null)]);
      if (!ctx.alive || my !== seq) return;
      body.replaceChildren(...content(d, ctx, { liveBox, liveNow, reload: load }));
      pollLive();
    } catch (err) {
      if (ctx.alive) body.replaceChildren(errorBox(err, load));
    }
  }
  await load();
}

function content(d, ctx, { liveBox, liveNow, reload }) {
  const sm = d.summary || {};
  const rangeName = RANGE_NAMES[d.range] || '24 hours';
  const nodes = [];
  nodes.push(insightsCard(d.insights || [], reload));
  if (!d.enabled) {
    nodes.push(h('div', { class: 'banner banner-info' }, icon('info', { size: 18 }), h('div', { class: 'banner-body' },
      h('strong', null, 'The request log is off'),
      h('span', { class: 'small' }, 'Visitor numbers, countries and clients come from the request log. ', h('a', { class: 'link', href: '#/settings' }, 'Turn it on in Settings'), '.'))));
  }
  const rate = (n) => (sm.requests ? `${num1((n / sm.requests) * 100)}%` : '0%');
  nodes.push(h('div', { class: 'stat-grid' },
    stat('activity', 'Requests', short(sm.requests), `last ${rangeName}`),
    stat('user', 'Visitors', short(sm.visitors), 'distinct IP and browser'),
    stat('globe', 'Unique IPs', short(sm.unique_ips), `${countriesSeen(d.countries)} countries`),
    stat('ban', 'Blocked', rate(sm.blocked), `${num(sm.blocked)} requests`, sm.blocked ? 'bad' : ''),
    stat('search', '4xx responses', rate(sm.status_4xx), `${num(sm.status_4xx)} not found or refused`),
    stat('xCircle', '5xx errors', rate(sm.status_5xx), `${num(sm.status_5xx)} server errors`, sm.status_5xx && sm.status_5xx / Math.max(1, sm.requests) >= 0.02 ? 'bad' : ''),
    stat('clock', 'Avg response', sm.avg_duration_us ? `${num(Math.round(sm.avg_duration_us / 1000))} ms` : '–', 'including your app'),
    stat('database', 'Data served', bytes(sm.bytes), 'response bodies')));

  nodes.push(h('div', { class: 'grid-2' },
    h('section', { class: 'card card-pad' },
      h('div', { class: 'card-title-row' }, h('h2', { class: 'h-sm' }, 'Live requests'),
        h('span', { class: 'live-now' }, h('span', { class: 'live-pulse', 'aria-hidden': 'true' }), liveNow, ' / s')),
      h('p', { class: 'muted small' }, 'Requests per second over the last minute, all sites. Blocked requests are the red line.'),
      liveBox),
    statusCard(d.statuses || [], sm.requests)));

  nodes.push(mapCard(d, ctx));

  nodes.push(h('div', { class: 'grid-2' },
    clientsCard(d.clients || [], sm.requests),
    listCard('Most requested paths', 'Requests that weren\'t blocked', 'link', d.paths || [], (l) => `#/requests${qs({ q: l, site: view.site })}`, true),
    listCard('Referrers', 'Sites that send you visitors', 'external', d.referrers || [], null),
    listCard('Sites', 'Requests per site', 'sites', d.sites || [], (l) => `#/analytics${qs({ site: l, range: view.range })}`)));

  const geo = d.geo || {};
  nodes.push(h('p', { class: 'muted small analytics-foot' },
    geo.loaded ? [icon('globe', { size: 13 }), ' Countries from ', geo.attribution ? h('a', { class: 'link', href: 'https://db-ip.com', target: '_blank', rel: 'noopener' }, 'DB-IP') : geo.type || 'your database',
      geo.attribution ? ' (CC BY 4.0)' : '', '. Map data: Natural Earth.'] : 'Country lookup is off or still loading.',
    ' Figures come from the request log, which keeps ', `${d.days || 3} days.`));
  return nodes;
}

/** mapSubtitle explains the map, including why it may be empty. */
function mapSubtitle(d, list, unknown) {
  const n = countriesSeen(list);
  if (n) return `${n} ${n === 1 ? 'country' : 'countries'}. Click a country to see its requests.`;
  if (!d.geo?.loaded) return 'Country lookup is off or still loading, so visitors can’t be placed on the map yet.';
  if (unknown?.requests) return `All ${num(unknown.requests)} requests in this period came from local or private addresses (such as 127.0.0.1 or 192.168.x.x), which have no country. Visitors from the internet show up here.`;
  return 'No requests in this period yet. Visitors from the internet show up here.';
}

function countriesSeen(list) {
  return (list || []).filter((c) => c.country).length;
}

function stat(ic, label, value, sub, tone = '') {
  return h('section', { class: `card stat${tone ? ` stat-${tone}` : ''}` },
    h('div', { class: 'stat-head' }, h('span', { class: 'stat-ic', 'aria-hidden': 'true' }, icon(ic, { size: 14 })), h('span', null, label)),
    h('div', { class: 'stat-value mono-num' }, value),
    h('div', { class: 'stat-sub muted small' }, sub));
}

// ---------- insights ----------

export function insightsCard(list, reload, { compact = false } = {}) {
  if (!list.length) return h('span', { hidden: true });
  const act = (a) => {
    if (!a) return null;
    if (a.href) return h('a', { class: 'btn btn-sm', href: a.href }, a.label, icon('arrowRight', { size: 13 }));
    if (a.kind === 'block_ip') return h('button', { class: 'btn btn-sm btn-danger-soft edit-only', type: 'button', onClick: () => ruleDialog({ ip: a.ip, site: a.site, onDone: reload }) }, icon('ban', { size: 13 }), a.label);
    if (a.kind === 'block_country') return h('button', { class: 'btn btn-sm btn-danger-soft edit-only', type: 'button', onClick: () => ruleDialog({ country: a.country, site: a.site, onDone: reload }) }, icon('ban', { size: 13 }), a.label);
    return null;
  };
  return h('section', { class: `card insights${compact ? ' insights-compact' : ''}`, 'aria-labelledby': 'insights-title' },
    h('div', { class: 'card-head' }, h('div', { class: 'card-title-row' }, icon('pulse', { size: 16 }), h('h2', { id: 'insights-title' }, 'Insights')),
      h('p', { class: 'card-sub' }, 'What HostWall noticed, and what you can do about it')),
    h('ul', { class: 'insight-list' }, list.map((i) => h('li', { class: `insight insight-${i.level}` },
      h('span', { class: 'insight-ic', 'aria-hidden': 'true' }, icon(i.icon || 'info', { size: 16 })),
      h('div', { class: 'insight-body' },
        h('div', { class: 'insight-title' }, h('span', { class: 'sr-only' }, i.level === 'warn' ? 'Warning: ' : i.level === 'good' ? 'Good news: ' : ''), i.title),
        h('p', { class: 'insight-text' }, i.text)),
      h('div', { class: 'insight-act' }, act(i.action))))));
}

// ---------- status codes ----------

function statusClass(code) {
  const c = Number(code);
  if (c >= 500) return ['5xx', 'Server error'];
  if (c >= 400) return ['4xx', 'Client error'];
  if (c >= 300) return ['3xx', 'Redirect'];
  return ['2xx', 'Success'];
}

const STATUS_TEXT = { 200: 'OK', 201: 'Created', 204: 'No content', 301: 'Moved', 302: 'Found', 304: 'Not modified', 400: 'Bad request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not found', 405: 'Method not allowed', 408: 'Timeout', 413: 'Too large', 429: 'Too many requests', 499: 'Client closed', 500: 'Server error', 502: 'Bad gateway', 503: 'Unavailable', 504: 'Gateway timeout' };

function statusCard(items, total) {
  const max = Math.max(1, ...items.map((i) => i.count));
  return h('section', { class: 'card list-card' },
    h('div', { class: 'card-head' }, h('div', null, h('h2', null, 'Status codes'), h('p', { class: 'card-sub' }, 'What your sites answered'))),
    items.length ? h('ol', { class: 'bars' }, items.map((i) => {
      const [cls, kind] = statusClass(i.label);
      return h('li', null, h('a', { class: 'bar-row', href: `#/requests${qs({ status: i.label })}`, title: `${i.label} ${STATUS_TEXT[i.label] || kind}: ${num(i.count)}` },
        h('span', { class: `status-code sc-${{ '5xx': 'err', '4xx': 'warn', '3xx': 'info', '2xx': 'ok' }[cls]} mono-num` }, i.label),
        h('span', { class: 'bar-main' },
          h('span', { class: 'bar-top' }, h('span', { class: 'bar-label truncate' }, STATUS_TEXT[i.label] || kind),
            h('span', { class: 'bar-count mono-num' }, num(i.count), h('span', { class: 'bar-pct' }, `${Math.round((i.count / Math.max(1, total)) * 100)}%`))),
          h('span', { class: 'bar-track', 'aria-hidden': 'true' }, h('span', { class: `bar-fill bf-${{ '5xx': 'err', '4xx': 'warn', '3xx': 'info', '2xx': 'ok' }[cls]}`, style: { width: `${Math.max(2, (i.count / max) * 100)}%` } })))));
    })) : emptyList('No requests in this period'));
}

// ---------- countries ----------

function mapCard(d, ctx) {
  const list = (d.countries || []).filter((c) => c.country);
  const unknown = (d.countries || []).find((c) => !c.country);
  const box = h('div', { class: 'map-box' });
  const side = h('div', { class: 'map-side' });
  const draw = () => {
    const key = view.metric;
    const values = Object.fromEntries(list.map((c) => [c.country, c[key]]));
    worldMap(box, {
      values, title: key === 'blocked' ? 'Blocked' : 'Requests', tone: key === 'blocked' ? 'red' : '',
      tip: (cc) => {
        const c = list.find((x) => x.country === cc);
        return c ? [['Requests', num(c.requests)], ['Blocked', `${num(c.blocked)} (${Math.round((c.blocked / Math.max(1, c.requests)) * 100)}%)`]] : [['Requests', '0']];
      },
      onSelect: (cc) => { location.hash = `#/requests${qs({ country: cc })}`; },
    });
    const sorted = [...list].sort((a, b) => b[key] - a[key]).filter((c) => c[key] > 0).slice(0, 10);
    const max = Math.max(1, ...sorted.map((c) => c[key]));
    const total = list.reduce((a, c) => a + c[key], 0) + (unknown ? unknown[key] : 0);
    side.replaceChildren(sorted.length ? h('ol', { class: 'bars' }, sorted.map((c) => h('li', null,
      h('a', { class: 'bar-row', href: `#/${key === 'blocked' ? 'attacks' : 'requests'}${qs({ country: c.country })}`, title: `${countryName(c.country)}: ${num(c[key])}` },
        countryChip(c.country),
        h('span', { class: 'bar-main' },
          h('span', { class: 'bar-top' }, h('span', { class: 'bar-label truncate' }, countryName(c.country)),
            h('span', { class: 'bar-count mono-num' }, short(c[key]), h('span', { class: 'bar-pct' }, `${Math.round((c[key] / Math.max(1, total)) * 100)}%`))),
          h('span', { class: 'bar-track', 'aria-hidden': 'true' }, h('span', { class: key === 'blocked' ? 'bar-fill' : 'bar-fill bf-accent', style: { width: `${Math.max(2, (c[key] / max) * 100)}%` } }))))))) : emptyList(key === 'blocked' ? 'Nothing blocked in this period' : 'No traffic with a known country yet'),
    unknown && unknown[key] ? h('p', { class: 'muted small' }, `${num(unknown[key])} from private or unknown addresses.`) : null);
  };
  draw();
  return h('section', { class: 'card map-card' },
    h('div', { class: 'card-head' },
      h('div', null, h('h2', null, 'Where visitors come from'), h('p', { class: 'card-sub' }, mapSubtitle(d, list, unknown))),
      h('div', { class: 'card-tools' }, segmented([['requests', 'Requests'], ['blocked', 'Blocked']], view.metric, (v) => { view.metric = v; draw(); }, 'Map shows'))),
    h('div', { class: 'map-layout' }, box, side));
}

// ---------- browsers and bots ----------

const KIND = { browser: ['Browser', 'tag-browser'], bot: ['Bot', 'tag-bot'], tool: ['Script', 'tag-tool'], scanner: ['Scanner', 'tag-scanner'], unknown: ['', ''] };

function clientsCard(items, total) {
  const max = Math.max(1, ...items.map((i) => i.count));
  const humans = items.filter((i) => i.kind === 'browser').reduce((a, i) => a + i.count, 0);
  return h('section', { class: 'card list-card' },
    h('div', { class: 'card-head' }, h('div', null, h('h2', null, 'Browsers and bots'),
      h('p', { class: 'card-sub' }, total ? `${Math.round((humans / total) * 100)}% from browsers` : 'From the user agent'))),
    items.length ? h('ol', { class: 'bars' }, items.map((i) => {
      const [tag, cls] = KIND[i.kind] || KIND.unknown;
      return h('li', null, h('div', { class: 'bar-row', title: `${i.name}: ${num(i.count)}` },
        h('span', { class: 'bar-main' },
          h('span', { class: 'bar-top' }, h('span', { class: 'bar-label truncate' }, i.name, tag ? h('span', { class: `tag ${cls}` }, tag) : null),
            h('span', { class: 'bar-count mono-num' }, short(i.count), h('span', { class: 'bar-pct' }, `${Math.round((i.count / Math.max(1, total)) * 100)}%`))),
          h('span', { class: 'bar-track', 'aria-hidden': 'true' }, h('span', { class: `bar-fill ${i.kind === 'scanner' ? '' : 'bf-accent'}`, style: { width: `${Math.max(2, (i.count / max) * 100)}%` } })))));
    })) : emptyList('No requests in this period'));
}

function listCard(title, sub, ic, items, link, mono = false) {
  const max = Math.max(1, ...items.map((i) => i.count));
  return h('section', { class: 'card list-card' },
    h('div', { class: 'card-head' }, h('div', null, h('h2', null, title), h('p', { class: 'card-sub' }, sub))),
    items.length ? h('ol', { class: 'toplist' }, items.map((i, n) => h('li', null,
      h(link ? 'a' : 'div', { href: link ? link(i.label) : undefined, class: 'toplist-row', title: i.label },
        h('span', { class: 'toplist-rank mono-num' }, String(n + 1)),
        h('span', { class: `toplist-label truncate${mono ? ' mono' : ''}` }, i.label || '(empty)'),
        h('span', { class: 'toplist-count mono-num' }, short(i.count)),
        h('span', { class: 'toplist-bar', style: { width: `${(i.count / max) * 100}%` }, 'aria-hidden': 'true' }))))) : emptyList('Nothing in this period', ic));
}

function emptyList(text, ic = 'info') {
  return h('div', { class: 'list-empty' }, h('span', { class: 'list-empty-ic' }, icon(ic, { size: 16 })), h('span', null, text));
}
