// Overview: getting-started checklist, KPIs, traffic chart, top lists and a
// live feed of recent attacks.
import {
  h, clear, api, qs, num, num2, short, ago, fullDate, actionBadge, skeleton, empty, errorBox, siteNames, siteSelect,
  plural, reportError, segmented, copyButton, cachedSites, reducedMotion,
} from './lib.js';
import { icon, categoryIcon } from './icons.js';
import { sparkline, trafficChart, legend, watchWidth } from './charts.js';
import { enable2fa } from './admin.js';
import { loadGeo, countryName, countryChip, worldMap } from './geo.js';
import { insightsCard } from './analytics.js';

const RANGES = [['1h', '1H'], ['24h', '24H'], ['7d', '7D'], ['30d', '30D']];
const RANGE_NAMES = { '1h': 'hour', '24h': '24 hours', '7d': '7 days', '30d': '30 days' };
const view = { range: '24h', site: '', attacksOnly: false };

export async function renderOverview(main, ctx, params) {
  if (params.get('range') && RANGE_NAMES[params.get('range')]) view.range = params.get('range');
  if (params.has('site')) view.site = params.get('site');
  const body = h('div', { class: 'stack' }, skeleton('cards', 4), skeleton('chart'));
  const siteSlot = h('div', { class: 'site-slot' });
  const syncUrl = () => history.replaceState(null, '', '#/overview' + qs({ range: view.range === '24h' ? '' : view.range, site: view.site }));
  clear(main,
    h('div', { class: 'page-head' },
      h('div', null,
        h('h1', null, 'Overview'),
        h('p', { class: 'page-sub' }, 'Traffic and attacks across your protected sites.')),
      h('div', { class: 'toolbar' },
        siteSlot,
        segmented(RANGES, view.range, (v) => { view.range = v; syncUrl(); load(); }, 'Time range'))),
    body);

  siteNames().then((names) => {
    if (!ctx.alive) return;
    if (view.site && !names.includes(view.site)) view.site = '';
    if (names.length > 1) siteSlot.replaceChildren(siteSelect(names, view.site, (v) => { view.site = v; syncUrl(); load(); }));
  }).catch(reportError);

  let seq = 0;
  let feed = null;
  async function load(quiet = false) {
    const my = ++seq;
    if (!quiet) body.replaceChildren(skeleton('cards', 4), skeleton('chart'));
    try {
      const [data, , an] = await Promise.all([
        api('/api/overview' + qs({ range: view.range, site: view.site })),
        siteNames().catch(() => []),
        api('/api/analytics' + qs({ range: view.range, site: view.site })).catch(() => null),
        loadGeo().catch(() => null),
      ]);
      if (!ctx.alive || my !== seq) return;
      const parts = content(data, ctx, an?.insights || [], () => load(true));
      feed = parts.feed;
      body.replaceChildren(...parts.nodes);
    } catch (err) {
      if (!ctx.alive || my !== seq) return;
      if (quiet) return; // keep the last good data on a failed refresh
      body.replaceChildren(errorBox(err, () => load()));
    }
  }

  // The feed refreshes often; everything else once a minute.
  const feedTimer = setInterval(() => { if (!document.hidden && feed) feed.refresh(); }, 8000);
  const fullTimer = setInterval(() => { if (!document.hidden) load(true); }, 60000);
  const onVis = () => { if (!document.hidden) load(true); };
  document.addEventListener('visibilitychange', onVis);
  ctx.onDispose(() => { clearInterval(feedTimer); clearInterval(fullTimer); document.removeEventListener('visibilitychange', onVis); });
  await load();
}

function content(d, ctx, insights, reload) {
  const t = d.totals || {};
  const p = d.previous || null;
  const series = d.series || [];
  const nodes = [];

  if (d.health !== 'ok' && (d.problems || []).length) {
    nodes.push(h('div', { class: 'banner banner-warn', role: 'alert' }, icon('alert', { size: 18 }),
      h('div', { class: 'banner-body' }, h('strong', null, 'Needs attention'),
        h('ul', { class: 'banner-list' }, d.problems.map((x) => h('li', null, x))))));
  }
  const tfa = twoFactorNudge(ctx);
  if (tfa) nodes.push(tfa);
  const list = checklist(d.checklist || {}, d.sites);
  if (list) nodes.push(list);
  // Insights are worth reading only once something is set up.
  if (!list && insights.length) nodes.push(insightsCard(insights, reload, { compact: true }));

  const col = (k) => series.map((x) => Number(x[k]) || 0);
  const attacksSeries = series.map((x) => (Number(x.blocked) || 0) + (Number(x.monitored) || 0));
  const rangeName = RANGE_NAMES[view.range];
  nodes.push(h('div', { class: 'kpis' },
    kpi({ label: 'Requests', ic: 'activity', value: t.requests, prev: p?.requests, spark: col('requests'), tone: 'accent', rangeName }),
    kpi({ label: 'Blocked', ic: 'ban', value: t.blocked, prev: p?.blocked, spark: col('blocked'), tone: 'red', rangeName, upIsBad: true }),
    kpi({ label: 'Would block', ic: 'eye', value: t.monitored, prev: p?.monitored, spark: col('monitored'), tone: 'amber', rangeName, upIsBad: true,
      hint: d.monitor_sites ? `${plural(d.monitor_sites, 'site')} in monitor mode` : 'Sites in monitor mode' }),
    kpi({
      label: 'Attack rate', ic: 'pulse', tone: 'violet', rangeName,
      display: t.requests ? `${num2(((t.blocked + t.monitored) / t.requests) * 100)}%` : '0%',
      spark: attacksSeries,
      foot: h('span', { class: 'kpi-foot-text' }, h('span', { class: 'mono-num' }, `${num2(t.avg_waf_ms)} ms`), ' avg inspection',
        t.errors ? h('span', { class: 'text-amber' }, ` · ${num(t.errors)} upstream errors`) : null),
    })));

  nodes.push(trafficCard(series, d.bucket_minutes, ctx, t));
  if (d.geo && (d.top_countries || []).some((i) => i.label)) nodes.push(attackMapCard(d.top_countries || [], ctx));

  const anyTop = (d.top_categories || []).length || (d.top_ips || []).length;
  if (anyTop || t.blocked || t.monitored) nodes.push(h('div', { class: 'grid-3' },
    categoryCard(d.top_categories || []),
    topList('Top attacking IPs', 'Source addresses with the most attacks', d.top_ips, (l) => `#/attacks${qs({ ip: l })}`, 'globe', (l) => countryChip((d.ip_countries || {})[l])),
    topList('Most attacked paths', 'Where attackers aim', d.top_paths, (l) => `#/attacks${qs({ q: l.split('?')[0] })}`, 'link')));

  const feed = recentFeed(d.recent || [], ctx);
  nodes.push(feed.el);
  return { nodes, feed };
}

// ---------- KPI cards ----------

function delta(value, prev, upIsBad) {
  if (prev == null) return null;
  value = Number(value) || 0; prev = Number(prev) || 0;
  if (!prev && !value) return null;
  if (!prev) return h('span', { class: 'delta delta-flat' }, 'new');
  const pct = ((value - prev) / prev) * 100;
  if (Math.abs(pct) < 0.5) return h('span', { class: 'delta delta-flat' }, '0%');
  const up = pct > 0;
  const tone = upIsBad ? (up ? 'bad' : 'good') : 'flat';
  return h('span', { class: `delta delta-${tone}`, title: `Previous period: ${num(prev)}` },
    icon(up ? 'arrowUp' : 'arrowDown', { size: 12 }), `${Math.abs(pct) >= 100 ? short(Math.abs(pct)) : num2(Math.abs(pct))}%`);
}

function kpi({ label, ic, value, display, prev, spark, tone, rangeName, upIsBad = false, hint, foot }) {
  return h('section', { class: `card kpi kpi-${tone}`, 'aria-label': label },
    h('div', { class: 'kpi-head' },
      h('span', { class: 'kpi-ic', 'aria-hidden': 'true' }, icon(ic, { size: 15 })),
      h('span', { class: 'kpi-label' }, label),
      hint ? h('span', { class: 'kpi-hint', title: hint }, icon('info', { size: 13 })) : null),
    h('div', { class: 'kpi-row' },
      h('div', { class: 'kpi-value mono-num' }, display ?? num(value)),
      delta(value, prev, upIsBad)),
    h('div', { class: 'kpi-spark' }, sparkline(spark || [], { tone })),
    h('div', { class: 'kpi-foot' }, foot || h('span', { class: 'kpi-foot-text' }, prev != null ? `vs previous ${rangeName}` : `last ${rangeName}`)));
}

// ---------- traffic chart ----------

function trafficCard(series, bucketMin, ctx, totals) {
  const box = h('div', { class: 'chart-box' });
  const hasTraffic = series.some((p) => Number(p.requests) > 0);
  const legendSlot = h('div', { class: 'legend-slot' });
  const draw = () => {
    legendSlot.replaceChildren(legend(view.attacksOnly ? [['blocked', 'Blocked'], ['monitored', 'Would block']] : [['allowed', 'Allowed'], ['monitored', 'Would block'], ['blocked', 'Blocked']]));
    if (!hasTraffic) {
      box.replaceChildren(h('div', { class: 'chart-empty' },
        h('div', { class: 'chart-ghost', 'aria-hidden': 'true' }),
        h('div', { class: 'chart-empty-msg' }, icon('activity', { size: 18 }), h('strong', null, 'No traffic yet'),
          h('span', { class: 'muted small' }, 'Requests show up here within a few seconds of reaching HostWall.'))));
      return;
    }
    trafficChart(box, series, bucketMin, { attacksOnly: view.attacksOnly });
  };
  ctx.onDispose(watchWidth(box, draw));
  const onTheme = () => draw();
  document.addEventListener('hw:theme', onTheme);
  ctx.onDispose(() => document.removeEventListener('hw:theme', onTheme));
  return h('section', { class: 'card chart-card' },
    h('div', { class: 'card-head' },
      h('div', null,
        h('h2', null, 'Traffic'),
        h('p', { class: 'card-sub' }, hasTraffic
          ? `${num(totals.requests)} requests · ${num(totals.blocked + totals.monitored)} attacks`
          : 'Waiting for the first request')),
      h('div', { class: 'card-tools' },
        legendSlot,
        segmented([['all', 'All traffic'], ['attacks', 'Attacks only']], view.attacksOnly ? 'attacks' : 'all',
          (v) => { view.attacksOnly = v === 'attacks'; draw(); }, 'Chart series'))),
    box);
}

// ---------- top lists ----------

function categoryCard(items) {
  const total = items.reduce((a, i) => a + i.count, 0);
  const max = Math.max(1, ...items.map((i) => i.count));
  return h('section', { class: 'card list-card' },
    h('div', { class: 'card-head' }, h('div', null, h('h2', null, 'Attack types'), h('p', { class: 'card-sub' }, total ? `${plural(total, 'attack')} by category` : 'By category'))),
    items.length
      ? h('ol', { class: 'bars' }, items.map((i) => h('li', null,
        h('a', { href: `#/attacks${qs({ category: i.label })}`, class: 'bar-row', title: `${i.label}: ${num(i.count)}` },
          h('span', { class: 'bar-ic' }, categoryIcon(i.label, 15)),
          h('span', { class: 'bar-main' },
            h('span', { class: 'bar-top' }, h('span', { class: 'bar-label truncate' }, i.label || 'Suspicious request'),
              h('span', { class: 'bar-count mono-num' }, num(i.count), h('span', { class: 'bar-pct' }, `${Math.round((i.count / total) * 100)}%`))),
            h('span', { class: 'bar-track', 'aria-hidden': 'true' }, h('span', { class: 'bar-fill', style: { width: `${Math.max(2, (i.count / max) * 100)}%` } })))))))
      : listEmpty('shield', 'No attacks in this period'));
}

function topList(title, sub, items, link, ic, prefix) {
  items = items || [];
  const max = Math.max(1, ...items.map((i) => i.count));
  return h('section', { class: 'card list-card' },
    h('div', { class: 'card-head' }, h('div', null, h('h2', null, title), h('p', { class: 'card-sub' }, sub))),
    items.length
      ? h('ol', { class: 'toplist' }, items.map((i, n) => h('li', null,
        h('a', { href: link(i.label), class: 'toplist-row', title: i.label },
          h('span', { class: 'toplist-rank mono-num' }, String(n + 1)),
          prefix ? prefix(i.label) : null,
          h('span', { class: 'toplist-label truncate mono' }, i.label || '(empty)'),
          h('span', { class: 'toplist-count mono-num' }, num(i.count)),
          h('span', { class: 'toplist-bar', style: { width: `${(i.count / max) * 100}%` }, 'aria-hidden': 'true' })))))
      : listEmpty(ic, 'Nothing in this period'));
}

/**
 * attackMapCard shows where this period's attacks came from: a map shaded by
 * attack count, with the top countries listed beside it (the list doubles as
 * the accessible view of the map).
 */
function attackMapCard(items, ctx) {
  const known = items.filter((i) => i.label);
  const unknown = items.find((i) => !i.label);
  const values = Object.fromEntries(known.map((i) => [i.label, i.count]));
  const total = items.reduce((a, i) => a + i.count, 0);
  const box = h('div', { class: 'map-box' });
  const draw = () => worldMap(box, {
    values, title: 'Attacks', tone: 'red',
    tip: (cc) => [['Attacks', num(values[cc] || 0)], ['Share', `${Math.round(((values[cc] || 0) / Math.max(1, total)) * 100)}%`]],
    onSelect: (cc) => { location.hash = `#/attacks${qs({ country: cc })}`; },
  });
  draw();
  const onTheme = () => draw();
  document.addEventListener('hw:theme', onTheme);
  ctx.onDispose(() => document.removeEventListener('hw:theme', onTheme));
  const top = known.slice(0, 8);
  const max = Math.max(1, ...top.map((i) => i.count));
  const lead = top[0];
  return h('section', { class: 'card map-card' },
    h('div', { class: 'card-head' },
      h('div', null, h('h2', null, 'Where attacks come from'),
        h('p', { class: 'card-sub' }, lead
          ? `${plural(known.length, 'country', 'countries')} · most from ${countryName(lead.label)} (${Math.round((lead.count / Math.max(1, total)) * 100)}%)`
          : 'Countries of attacking addresses')),
      h('div', { class: 'card-tools' }, h('a', { class: 'link small', href: '#/analytics' }, 'Traffic analytics'))),
    h('div', { class: 'map-layout' }, box,
      h('div', { class: 'map-side' },
        top.length ? h('ol', { class: 'bars' }, top.map((i) => h('li', null,
          h('a', { class: 'bar-row', href: `#/attacks${qs({ country: i.label })}`, title: `${countryName(i.label)}: ${num(i.count)}` },
            countryChip(i.label),
            h('span', { class: 'bar-main' },
              h('span', { class: 'bar-top' }, h('span', { class: 'bar-label truncate' }, countryName(i.label)),
                h('span', { class: 'bar-count mono-num' }, num(i.count), h('span', { class: 'bar-pct' }, `${Math.round((i.count / Math.max(1, total)) * 100)}%`))),
              h('span', { class: 'bar-track', 'aria-hidden': 'true' }, h('span', { class: 'bar-fill', style: { width: `${Math.max(2, (i.count / max) * 100)}%` } }))))))) : listEmpty('globe', 'No attacks with a known country'),
        unknown && unknown.count ? h('p', { class: 'muted small' }, `${num(unknown.count)} from private or unknown addresses.`) : null)));
}

function listEmpty(ic, text) {
  return h('div', { class: 'list-empty' }, h('span', { class: 'list-empty-ic' }, icon(ic, { size: 16 })), h('span', null, text));
}

// ---------- live feed ----------

function feedRow(e, fresh) {
  return h('li', { class: fresh ? 'feed-new' : '' },
    h('a', { href: `#/attacks/${Number(e.id)}`, class: 'feed-row' },
      h('span', { class: `feed-ic feed-${e.action}` }, categoryIcon(e.category, 15)),
      h('span', { class: 'feed-main' },
        h('span', { class: 'feed-top' },
          h('span', { class: 'feed-cat' }, e.category || 'Suspicious request'),
          actionBadge(e.action)),
        h('span', { class: 'feed-req mono truncate', title: `${e.method} ${e.uri}` }, h('span', { class: 'method' }, e.method), ' ', e.uri)),
      h('span', { class: 'feed-meta' },
        h('span', { class: 'feed-site truncate' }, e.site),
        h('span', { class: 'feed-ip mono' }, countryChip(e.country), e.client_ip)),
      h('time', { class: 'feed-time mono-num', datetime: e.time, title: fullDate(e.time) }, ago(e.time))));
}

function recentFeed(initial, ctx) {
  const seen = new Set(initial.map((e) => e.id));
  const ul = h('ul', { class: 'feed' }, initial.map((e) => feedRow(e, false)));
  const bodyEl = h('div', { class: 'feed-body' }, initial.length ? ul : feedEmpty());
  const live = h('span', { class: 'live', title: 'Updates automatically' }, h('span', { class: 'live-dot', 'aria-hidden': 'true' }), 'Live');
  const el = h('section', { class: 'card feed-card' },
    h('div', { class: 'card-head' },
      h('div', null, h('h2', null, 'Recent attacks'), h('p', { class: 'card-sub' }, 'The newest blocked and flagged requests')),
      h('div', { class: 'card-tools' }, live, h('a', { href: '#/attacks', class: 'btn btn-sm btn-ghost' }, 'View all', icon('arrowRight', { size: 14 })))),
    bodyEl);
  let busyNow = false;
  async function refresh() {
    if (busyNow) return;
    busyNow = true;
    try {
      const data = await api('/api/events' + qs({ limit: 8, site: view.site }));
      if (!ctx.alive) return;
      const events = data.events || [];
      if (!events.length) return;
      const fresh = events.filter((e) => !seen.has(e.id));
      events.forEach((e) => seen.add(e.id));
      ul.replaceChildren(...events.map((e) => feedRow(e, fresh.includes(e) && !reducedMotion())));
      if (!ul.isConnected) bodyEl.replaceChildren(ul);
    } catch { /* keep the last good list */ } finally { busyNow = false; }
  }
  return { el, refresh };
}

function feedEmpty() {
  return empty({ icon: 'shield', title: 'No attacks yet' },
    'When HostWall blocks or flags a request, it appears here in real time. Send a test attack to see it work.');
}

// ---------- getting started ----------

function checklist(c, siteCount) {
  let hidden = false;
  try { hidden = localStorage.getItem('hw-checklist-hidden') === '1'; } catch { /* ignore */ }
  const sites = cachedSites();
  const first = sites.find((x) => x.mode !== 'off') || sites[0];
  const domain = first?.domain || '';
  const httpsSkip = !c.https_listener;
  const scheme = c.https_active ? 'https' : 'http';
  const testUrl = domain ? `${scheme}://${domain}/?q=%3Cscript%3Ealert(1)%3C/script%3E` : '';
  const steps = [
    {
      done: !!c.site_added, title: 'Add a site', ic: 'globe',
      text: 'Tell HostWall which domain to protect and where your app runs.',
      action: h('a', { class: 'btn btn-primary btn-sm', href: '#/sites/new' }, icon('plus', { size: 14 }), 'Add site'),
    },
    {
      done: !!c.traffic_seen, title: 'Point your domain here', ic: 'server',
      text: domain ? `Create a DNS A/AAAA record for ${domain} that points at this server's IP address.` : 'Create a DNS record that points your domain at this server.',
      action: [h('a', { class: 'btn btn-sm', href: '#/sites' }, 'Check DNS'), h('a', { class: 'link small', href: 'https://www.hostwall.io/docs/' }, 'Learn more')],
    },
    {
      done: !!c.https_active, skipped: httpsSkip, title: 'HTTPS is active', ic: 'lock',
      text: httpsSkip ? 'The HTTPS listener is off in the config file, so this step is skipped.' : "HostWall gets a free Let's Encrypt certificate once DNS points here.",
    },
    {
      done: !!c.attack_seen, title: 'Send a test attack', ic: 'zap',
      text: 'Open this harmless test URL. HostWall will catch it and show it under Attacks.',
      extra: testUrl ? h('div', { class: 'test-url' },
        h('code', { class: 'mono', title: testUrl }, `${domain}/?q=<script>alert(1)</script>`),
        copyButton(testUrl, 'Copy test URL', { cls: 'icon-btn icon-btn-sm' }),
        h('a', { class: 'icon-btn icon-btn-sm', href: testUrl, title: 'Open in a new tab', 'aria-label': 'Open test URL in a new tab' }, icon('external', { size: 14 }))) : null,
    },
    {
      done: !!c.block_mode, title: 'Switch to block mode', ic: 'shield',
      text: 'After checking for false alarms, let HostWall stop attacks instead of only logging them.',
      action: h('a', { class: 'btn btn-sm', href: '#/sites' }, 'Open Sites'),
    },
  ];
  const doneCount = steps.filter((x) => x.done || x.skipped).length;
  if (doneCount === steps.length || (hidden && siteCount)) return null;
  const activeIdx = steps.findIndex((x) => !x.done && !x.skipped);
  const pct = Math.round((doneCount / steps.length) * 100);
  const card = h('section', { class: 'card onboard', 'aria-labelledby': 'onboard-title' },
    h('div', { class: 'onboard-head' },
      h('div', { class: 'onboard-titles' },
        h('span', { class: 'eyebrow' }, 'Getting started'),
        h('h2', { id: 'onboard-title' }, siteCount ? 'Finish setting up HostWall' : 'Protect your first site in a few minutes'),
        h('p', { class: 'muted' }, `${doneCount} of ${steps.length} steps done`)),
      h('div', { class: 'onboard-progress' },
        h('div', { class: 'ring', style: { '--p': String(pct) }, role: 'img', 'aria-label': `${pct}% complete` }, h('span', { class: 'mono-num' }, `${pct}%`)),
        siteCount ? h('button', {
          class: 'icon-btn', type: 'button', 'aria-label': 'Hide the getting started checklist', title: 'Hide',
          onClick: () => { try { localStorage.setItem('hw-checklist-hidden', '1'); } catch { /* ignore */ } card.remove(); },
        }, icon('close', { size: 16 })) : null)),
    h('ol', { class: 'steps-list' }, steps.map((st, i) => h('li', { class: ['ob-step', st.done && 'is-done', st.skipped && 'is-skipped', i === activeIdx && 'is-active'] },
      h('span', { class: 'ob-mark', 'aria-hidden': 'true' }, st.done ? icon('check', { size: 14 }) : st.skipped ? icon('arrowRight', { size: 12 }) : icon(st.ic, { size: 14 })),
      h('div', { class: 'ob-body' },
        h('div', { class: 'ob-title' }, st.title,
          st.done ? h('span', { class: 'sr-only' }, ' (done)') : st.skipped ? h('span', { class: 'ob-tag' }, 'Skipped') : null),
        !st.done && h('p', { class: 'ob-text' }, st.text),
        !st.done && st.extra,
        i === activeIdx && st.action ? h('div', { class: 'ob-actions' }, st.action) : null)))));
  return card;
}

// ---------- two-factor recommendation ----------

function twoFactorNudge(ctx) {
  const u = ctx.state.user;
  if (!u || u.totp_enabled !== false) return null;
  try { if (localStorage.getItem('hw-2fa-dismissed') === '1') return null; } catch { /* ignore */ }
  const el = h('section', { class: 'nudge', role: 'region', 'aria-label': 'Security recommendation' },
    h('span', { class: 'nudge-ic' }, icon('shield', { size: 20 })),
    h('div', { class: 'nudge-body' },
      h('strong', null, 'Turn on two-factor sign-in'),
      h('span', null, 'Your dashboard is protected by a password only. Add a code from an authenticator app so a leaked password is not enough to get in.')),
    h('div', { class: 'nudge-actions' },
      h('button', { class: 'btn btn-primary btn-sm', type: 'button', onClick: () => enable2fa(ctx, () => el.remove()) }, 'Turn on'),
      h('button', {
        class: 'icon-btn icon-btn-sm', type: 'button', 'aria-label': 'Dismiss this recommendation', title: 'Dismiss',
        onClick: () => { try { localStorage.setItem('hw-2fa-dismissed', '1'); } catch { /* ignore */ } el.remove(); },
      }, icon('close', { size: 14 }))));
  return el;
}
