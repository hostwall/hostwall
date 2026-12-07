// Activity page: the audit log of administrator actions.
import { h, clear, api, qs, fullDate, relTime, toDate, skeleton, empty, errorBox, segmented, toast, reportError, busy } from './lib.js';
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
  'account.password_failed': ['Wrong password when changing it', 'alert', 'bad'],
  'account.2fa_off_failed': ['Failed to turn off two-factor sign-in', 'alert', 'bad'],
  'account.reset': ['Reset admin access', 'key', 'warn'],
  'user.create': ['Added a user', 'user', 'ok'],
  'user.role': ['Changed a user’s role', 'user', ''],
  'user.reset': ['Reset a user’s password', 'key', 'warn'],
  'user.delete': ['Deleted a user', 'trash', 'warn'],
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
  'access.preset': ['Changed a ready-made rule', 'shield', ''],
  'settings.request_log': ['Changed request log', 'activity', ''],
  'settings.block_page': ['Changed block page', 'fileWarn', ''],
  'settings.error_page': ['Changed error page', 'fileWarn', ''],
  'settings.challenge': ['Changed visitor check', 'shield', ''],
  'settings.bans': ['Changed automatic bans', 'ban', ''],
  'settings.alerts': ['Changed alerts', 'send', ''],
  'settings.under_attack': ['Under attack mode', 'shield', 'warn'],
  'site.flood': ['Flood detected', 'zap', 'bad'],
  'site.flood_end': ['Stopped flood protection', 'shield', ''],
};

const GROUPS = [['', 'All'], ['auth', 'Sign-ins'], ['site', 'Sites'], ['access', 'Access'], ['exception', 'Exceptions'], ['settings', 'Settings'], ['account', 'Account']];

/** RANGES are the "When" choices: [value, label, how far back in hours ('' for none)]. */
const RANGES = [['', 'Any time'], ['today', 'Today'], ['24h', 'Last 24 hours'], ['7d', 'Last 7 days'], ['30d', 'Last 30 days'], ['90d', 'Last 90 days'], ['custom', 'Choose dates…']];

/** actorName is how an actor is shown: "cli" is the command line, "HostWall" its automatic actions. */
const actorName = (a) => (a === 'cli' ? 'Command line' : a === 'HostWall' ? 'HostWall (automatic)' : a || 'unknown');

/** dayInput formats a date for an <input type="date">, in local time. */
const dayInput = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;

/** parseDay turns "2026-12-05" into local midnight, or null. */
function parseDay(s) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s || '');
  return m ? new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3])) : null;
}

export async function renderActivity(main, ctx, params) {
  // The action filter is a group ("site") or, more narrowly, one action ("site.update").
  const initial = params.get('action') || '';
  let group = GROUPS.some(([v]) => v === initial) ? initial : (ACTIONS[initial] ? initial.split('.')[0] : '');
  let kind = ACTIONS[initial] ? initial : '';
  let q = params.get('q') || '';
  let actor = params.get('actor') || '';
  let range = RANGES.some(([v]) => v === params.get('range')) ? params.get('range') : '';
  let from = params.get('from') || '';
  let to = params.get('to') || '';
  let actors = [];

  const list = h('div', { class: 'stack' }, skeleton('lines', 8));
  const more = h('div', { class: 'load-more' });
  const count = h('span', { class: 'muted small', 'aria-live': 'polite' });
  const search = h('input', { type: 'search', class: 'search-input', placeholder: 'Search site, IP, user or details', value: q, 'aria-label': 'Search activity' });
  let timer = 0;
  search.addEventListener('input', () => {
    clearTimeout(timer);
    timer = setTimeout(() => { q = search.value.trim(); changed(); }, 300);
  });
  ctx.onDispose(() => clearTimeout(timer));

  const kindSel = h('select', { class: 'select select-sm', 'aria-label': 'Action' });
  kindSel.addEventListener('change', () => { kind = kindSel.value; changed(); });
  const whoSel = h('select', { class: 'select select-sm', 'aria-label': 'Who' });
  whoSel.addEventListener('change', () => { actor = whoSel.value; changed(); });
  const whenSel = h('select', { class: 'select select-sm', 'aria-label': 'When' },
    RANGES.map(([v, label]) => h('option', { value: v, selected: v === range }, label)));
  const today = dayInput(new Date());
  const fromIn = h('input', { type: 'date', class: 'select select-sm date-input', value: from, max: today, 'aria-label': 'From' });
  const toIn = h('input', { type: 'date', class: 'select select-sm date-input', value: to, max: today, 'aria-label': 'To' });
  const dates = h('div', { class: 'date-range' }, fromIn, h('span', { class: 'muted small' }, 'to'), toIn);
  whenSel.addEventListener('change', () => {
    range = whenSel.value;
    if (range === 'custom' && !from && !to) {
      const week = new Date(); week.setDate(week.getDate() - 6);
      from = dayInput(week); to = today;
      fromIn.value = from; toIn.value = to;
    }
    changed();
  });
  fromIn.addEventListener('change', () => { from = fromIn.value; changed(); });
  toIn.addEventListener('change', () => { to = toIn.value; changed(); });
  const clearBtn = h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onClick: () => {
    group = ''; kind = ''; q = ''; actor = ''; range = ''; from = ''; to = '';
    search.value = ''; whenSel.value = ''; fromIn.value = ''; toIn.value = '';
    seg.querySelectorAll('.seg-btn').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.v === '')));
    changed();
  } }, icon('close', { size: 14 }), 'Clear filters');
  const exportBtn = h('button', { class: 'btn btn-sm', type: 'button', onClick: () => busy(exportBtn, exportCSV) }, icon('arrowDown', { size: 14 }), 'Export CSV');

  const seg = segmented(GROUPS, group, (v) => { group = v; kind = ''; changed(); }, 'Show');
  clear(main,
    h('div', { class: 'page-head' },
      h('div', null, h('h1', null, 'Activity'),
        h('p', { class: 'page-sub' }, 'Who changed what, and when. Sign-ins, site changes, rules and settings, from the dashboard and the command line.'))),
    h('div', { class: 'filterbar' },
      seg,
      h('div', { class: 'search' }, icon('search', { size: 16, cls: 'search-ic' }), search, h('kbd', { class: 'search-kbd', 'aria-hidden': 'true' }, '/'))),
    h('div', { class: 'activity-filters' },
      h('label', { class: 'filter-field' }, h('span', { class: 'filter-label' }, 'When'), whenSel),
      dates,
      h('label', { class: 'filter-field' }, h('span', { class: 'filter-label' }, 'Who'), whoSel),
      h('label', { class: 'filter-field' }, h('span', { class: 'filter-label' }, 'Action'), kindSel),
      h('div', { class: 'activity-filters-end' }, count, clearBtn, exportBtn)),
    list, more);

  /** filters returns the API query for the current filters, without paging. */
  function filters() {
    const out = { action: kind || group, actor, q };
    const now = new Date();
    const back = { '24h': 24, '7d': 24 * 7, '30d': 24 * 30, '90d': 24 * 90 }[range];
    if (back) out.since = new Date(now.getTime() - back * 3600e3).toISOString();
    if (range === 'today') out.since = new Date(now.getFullYear(), now.getMonth(), now.getDate()).toISOString();
    if (range === 'custom') {
      const a = parseDay(from);
      const b = parseDay(to);
      if (a) out.since = a.toISOString();
      if (b) { b.setDate(b.getDate() + 1); out.until = b.toISOString(); }
    }
    return out;
  }
  const filtered = () => Boolean(group || kind || q || actor || range);

  function drawControls() {
    // Actions: those of the chosen group, or all of them by group.
    const opts = [h('option', { value: '' }, group ? `All ${GROUPS.find(([v]) => v === group)[1].toLowerCase()}` : 'All actions')];
    const groups = group ? GROUPS.filter(([v]) => v === group) : GROUPS.filter(([v]) => v);
    const kinds = (g) => Object.entries(ACTIONS).filter(([a]) => a.split('.')[0] === g || (g === 'site' && a.startsWith('site.')));
    for (const [g, label] of groups) {
      const items = kinds(g).map(([a, [l]]) => h('option', { value: a, selected: a === kind }, l));
      if (!items.length) continue;
      opts.push(group ? items : h('optgroup', { label }, items));
    }
    kindSel.replaceChildren(...opts.flat());
    kindSel.value = kind;
    const who = actors.includes(actor) || !actor ? actors : [actor, ...actors];
    whoSel.replaceChildren(h('option', { value: '' }, 'Anyone'), ...who.map((a) => h('option', { value: a, selected: a === actor }, actorName(a))));
    dates.hidden = range !== 'custom';
    if (to) fromIn.max = to; else fromIn.max = today;
    toIn.min = from || '';
    clearBtn.hidden = !filtered();
  }

  function changed() {
    history.replaceState(null, '', `#/activity${qs({ action: kind || group, actor, range, from: range === 'custom' ? from : '', to: range === 'custom' ? to : '', q })}`);
    drawControls();
    load();
  }

  let keepDays = 365;
  let seq = 0;
  async function load(before = 0) {
    const my = ++seq;
    if (!before) list.replaceChildren(skeleton('lines', 8));
    more.replaceChildren();
    try {
      const [data] = await Promise.all([api('/api/audit' + qs({ ...filters(), before: before || '', limit: 50 })), loadGeo().catch(() => null)]);
      if (!ctx.alive || my !== seq) return;
      keepDays = data.keep_days || keepDays;
      const entries = data.entries || [];
      if (!before) {
        list.replaceChildren();
        actors = data.actors || actors;
        drawControls();
        const n = Number(data.total || 0);
        count.textContent = `${n.toLocaleString()} ${n === 1 ? 'entry' : 'entries'}`;
        exportBtn.disabled = n === 0;
      }
      if (!before && !entries.length) {
        list.replaceChildren(h('div', { class: 'card' }, empty({ icon: 'clock', title: filtered() ? 'Nothing matches' : 'No activity yet' },
          filtered() ? 'Try another date, person or action, or clear the filters.' : 'Changes made in the dashboard or with the hostwall command appear here.')));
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

  // Exports everything the filters select (up to 10,000 entries) as CSV.
  async function exportCSV() {
    try {
      const rows = [];
      let before = 0;
      for (;;) {
        const data = await api('/api/audit' + qs({ ...filters(), before: before || '', limit: 1000 }));
        const entries = data.entries || [];
        rows.push(...entries);
        if (entries.length < 1000 || rows.length >= 10000) break;
        before = entries[entries.length - 1].id;
      }
      const cell = (v) => {
        const s = String(v ?? '');
        return /[",\n\r]/.test(s) || /^[=+\-@]/.test(s) ? `"${(/^[=+\-@]/.test(s) ? "'" : '') + s.replace(/"/g, '""')}"` : s;
      };
      const lines = [['Time', 'Action', 'Action code', 'Target', 'Details', 'Who', 'IP address', 'Country'].join(',')];
      for (const e of rows) {
        lines.push([e.time, (ACTIONS[e.action] || [e.action])[0], e.action, e.target, e.details, actorName(e.actor), e.ip, e.country].map(cell).join(','));
      }
      const url = URL.createObjectURL(new Blob(['\ufeff' + lines.join('\r\n') + '\r\n'], { type: 'text/csv;charset=utf-8' }));
      const a = h('a', { href: url, download: `hostwall-activity-${dayInput(new Date())}.csv` });
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
      toast(`Exported ${rows.length.toLocaleString()} ${rows.length === 1 ? 'entry' : 'entries'}${rows.length >= 10000 ? ' (the first 10,000; narrow the dates for the rest)' : ''}`, 'success');
    } catch (err) { reportError(err); }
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
  drawControls();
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
        h('span', null, icon(e.actor === 'cli' ? 'terminal' : e.actor === 'HostWall' ? 'shield' : 'user', { size: 12 }), ' ', actorName(e.actor)),
        e.ip ? h('span', { class: 'ip-cell' }, countryChip(e.country), h('span', { class: 'mono' }, e.ip)) : null)),
    h('time', { class: 'activity-time small muted', datetime: e.time, title: d ? fullDate(d) : '' },
      d ? d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }) : '', d ? h('span', { class: 'sr-only' }, ` (${relTime(d)})`) : null));
}
