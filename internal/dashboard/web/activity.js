// Activity page: the audit log of administrator actions.
import { h, clear, api, qs, fullDate, relTime, toDate, skeleton, empty, errorBox, segmented } from './lib.js';
import { icon } from './icons.js';
import { loadGeo, countryChip } from './geo.js';

// action -> [label, icon, tone]
const ACTIONS = {
  'auth.login': ['Signed in', 'user', 'ok'],
  'auth.login_failed': ['Failed sign-in', 'alert', 'bad'],
  'auth.logout': ['Signed out', 'logout', ''],
  'account.password': ['Changed password', 'key', ''],
  'account.2fa_on': ['Turned on two-factor sign-in', 'shield', 'ok'],
  'account.2fa_off': ['Turned off two-factor sign-in', 'unlock', 'warn'],
  'account.reset': ['Reset admin access', 'key', 'warn'],
  'site.create': ['Added site', 'plus', 'ok'],
  'site.update': ['Changed site', 'edit', ''],
  'site.reset': ['Reset site to the config file', 'refresh', ''],
  'site.certificate': ['Added an HTTPS certificate', 'lock', ''],
  'site.delete': ['Deleted site', 'trash', 'bad'],
  'exception.create': ['Added exception', 'exceptions', ''],
  'exception.delete': ['Deleted exception', 'trash', 'warn'],
  'access.create': ['Added access rule', 'ban', ''],
  'access.delete': ['Deleted access rule', 'trash', 'warn'],
  'access.ban': ['Banned an address', 'ban', 'bad'],
  'settings.request_log': ['Changed request log', 'activity', ''],
  'settings.block_page': ['Changed block page', 'fileWarn', ''],
  'settings.error_page': ['Changed error page', 'fileWarn', ''],
  'settings.challenge': ['Changed visitor check', 'shield', ''],
  'settings.bans': ['Changed automatic bans', 'ban', ''],
  'settings.under_attack': ['Under attack mode', 'shield', 'warn'],
  'site.flood': ['Flood detected', 'zap', 'bad'],
  'site.flood_end': ['Stopped flood protection', 'shield', ''],
};

const GROUPS = [['', 'All'], ['auth', 'Sign-ins'], ['site', 'Sites'], ['access', 'Access'], ['exception', 'Exceptions'], ['settings', 'Settings'], ['account', 'Account']];

export async function renderActivity(main, ctx, params) {
  let group = GROUPS.some(([v]) => v === params.get('action')) ? params.get('action') : '';
  let q = params.get('q') || '';
  const list = h('div', { class: 'stack' }, skeleton('lines', 8));
  const more = h('div', { class: 'load-more' });
  const search = h('input', { type: 'search', class: 'search-input', placeholder: 'Search site, IP, user or details', value: q, 'aria-label': 'Search activity' });
  let timer = 0;
  search.addEventListener('input', () => {
    clearTimeout(timer);
    timer = setTimeout(() => { q = search.value.trim(); sync(); load(); }, 300);
  });
  ctx.onDispose(() => clearTimeout(timer));
  const sync = () => history.replaceState(null, '', `#/activity${qs({ action: group, q })}`);
  clear(main,
    h('div', { class: 'page-head' },
      h('div', null, h('h1', null, 'Activity'),
        h('p', { class: 'page-sub' }, 'Who changed what, and when. Sign-ins, site changes, rules and settings, from the dashboard and the command line.'))),
    h('div', { class: 'filterbar' },
      segmented(GROUPS, group, (v) => { group = v; sync(); load(); }, 'Show'),
      h('div', { class: 'search' }, icon('search', { size: 16, cls: 'search-ic' }), search, h('kbd', { class: 'search-kbd', 'aria-hidden': 'true' }, '/'))),
    list, more);

  let keepDays = 365;
  let seq = 0;
  async function load(before = 0) {
    const my = ++seq;
    if (!before) list.replaceChildren(skeleton('lines', 8));
    more.replaceChildren();
    try {
      const [data] = await Promise.all([api('/api/audit' + qs({ action: group, q, before: before || '', limit: 50 })), loadGeo().catch(() => null)]);
      if (!ctx.alive || my !== seq) return;
      keepDays = data.keep_days || keepDays;
      const entries = data.entries || [];
      if (!before) list.replaceChildren();
      if (!before && !entries.length) {
        list.replaceChildren(h('div', { class: 'card' }, empty({ icon: 'clock', title: q || group ? 'Nothing matches' : 'No activity yet' },
          q || group ? 'Try another filter or search.' : 'Changes made in the dashboard or with the hostwall command appear here.')));
        return;
      }
      appendDays(entries);
      if (entries.length === 50) {
        const btn = h('button', { class: 'btn', type: 'button', onClick: () => load(entries[entries.length - 1].id) }, 'Load more');
        more.replaceChildren(btn);
      } else {
        more.replaceChildren(h('p', { class: 'muted small center' }, `Activity is kept for ${keepDays} days.`));
      }
    } catch (err) {
      if (ctx.alive) list.replaceChildren(errorBox(err, () => load()));
    }
  }

  // Entries are grouped by day; a later page may continue the last day.
  function appendDays(entries) {
    for (const e of entries) {
      const d = toDate(e.time);
      const key = d ? d.toDateString() : '';
      let card = list.lastElementChild;
      if (!card || card.dataset.day !== key) {
        card = h('section', { class: 'card activity-day', 'data-day': key },
          h('div', { class: 'card-head' }, h('h2', { class: 'h-sm' }, dayLabel(d))),
          h('ol', { class: 'activity-list' }));
        list.append(card);
      }
      card.querySelector('.activity-list').append(entryRow(e));
    }
  }
  await load();
}

function dayLabel(d) {
  if (!d) return 'Unknown date';
  const today = new Date();
  const y = new Date(); y.setDate(today.getDate() - 1);
  if (d.toDateString() === today.toDateString()) return 'Today';
  if (d.toDateString() === y.toDateString()) return 'Yesterday';
  return d.toLocaleDateString(undefined, { weekday: 'long', day: 'numeric', month: 'long', year: d.getFullYear() === today.getFullYear() ? undefined : 'numeric' });
}

function entryRow(e) {
  const [label, ic, tone] = ACTIONS[e.action] || [e.action, 'info', ''];
  const d = toDate(e.time);
  return h('li', { class: 'activity-item' },
    h('span', { class: `activity-ic${tone ? ` activity-${tone}` : ''}`, 'aria-hidden': 'true' }, icon(ic, { size: 15 })),
    h('div', { class: 'activity-body' },
      h('div', { class: 'activity-line' },
        h('strong', null, label),
        e.target ? h('span', { class: 'activity-target mono' }, e.target) : null),
      e.details ? h('div', { class: 'activity-details small' }, e.details) : null,
      h('div', { class: 'activity-meta small muted' },
        h('span', null, icon(e.actor === 'cli' ? 'terminal' : 'user', { size: 12 }), ' ', e.actor === 'cli' ? 'Command line' : (e.actor || 'unknown')),
        e.ip ? h('span', { class: 'ip-cell' }, countryChip(e.country), h('span', { class: 'mono' }, e.ip)) : null)),
    h('time', { class: 'activity-time small muted', datetime: e.time, title: d ? fullDate(d) : '' },
      d ? d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }) : '', d ? h('span', { class: 'sr-only' }, ` (${relTime(d)})`) : null));
}
