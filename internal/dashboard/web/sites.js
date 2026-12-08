// Sites page: site cards, the add/edit site page, quick mode switch, delete,
// and the DNS/app reachability check (also used by the setup wizard).
import {
  h, clear, api, num, dateOnly, badge, skeleton, empty, errorBox, toast, reportError, field, busy,
  formError, showFormError, confirmDialog, invalidateSites, canEdit, lockForm, editOnly,
} from './lib.js';
import { icon } from './icons.js';
import { sparkline } from './charts.js';

export async function renderSites(main, ctx, params) {
  if (params.get('add') === '1') { location.replace('#/sites/new'); return; }
  const sub = h('p', { class: 'page-sub' }, 'Websites HostWall protects, and the apps behind them.');
  const body = h('div', { class: 'stack' }, skeleton('lines', 3), skeleton('lines', 5));
  clear(main,
    h('div', { class: 'page-head' },
      h('div', null, h('h1', null, 'Sites'), sub),
      h('a', { class: 'btn btn-primary edit-only', href: '#/sites/new' }, icon('plus', { size: 16 }), 'Add site')),
    body);

  let filter = ['all', 'blocking', 'monitoring', 'off', 'problems'].includes(params.get('show')) ? params.get('show') : 'all';
  let query = params.get('q') || '';
  let sites = [];
  let configPath = '';

  const search = h('input', { type: 'search', class: 'search-input', placeholder: 'Search by domain, app or address', value: query, 'aria-label': 'Search sites', spellcheck: 'false', autocomplete: 'off' });
  const seg = h('div', { class: 'seg seg-sm', role: 'radiogroup', 'aria-label': 'Show' });
  const listEl = h('div', { class: 'site-list', role: 'list' });
  const attention = h('div');
  const remember = () => {
    const q = new URLSearchParams();
    if (filter !== 'all') q.set('show', filter);
    if (query) q.set('q', query);
    history.replaceState(null, '', `#/sites${q.toString() ? `?${q}` : ''}`);
  };
  search.addEventListener('input', () => { query = search.value.trim(); remember(); draw(); });

  const kinds = {
    all: () => true,
    blocking: (st) => st.mode === 'block',
    monitoring: (st) => st.mode === 'monitor',
    off: (st) => st.mode === 'off',
    problems: (st) => siteHealth(st)[0] === 'err',
  };
  const labels = { all: 'All', blocking: 'Blocking', monitoring: 'Monitoring', off: 'Off', problems: 'Problems' };

  function draw() {
    const counts = Object.fromEntries(Object.keys(kinds).map((k) => [k, sites.filter(kinds[k]).length]));
    if (filter !== 'all' && !counts[filter]) filter = 'all';
    seg.replaceChildren(...Object.keys(kinds).filter((k) => k === 'all' || counts[k]).map((k) => h('button', {
      type: 'button', class: `seg-btn ${k === 'problems' ? 'seg-problems' : ''}`, role: 'radio', 'aria-checked': String(filter === k),
      onClick: () => { filter = k; remember(); draw(); },
    }, labels[k], h('span', { class: 'seg-count mono-num' }, String(counts[k])))));
    const q = query.toLowerCase();
    const shown = sites.filter(kinds[filter]).filter((st) => !q || [st.domain, ...(st.aliases || []), ...(st.upstream || []), appName(st.app || '')].some((x) => String(x).toLowerCase().includes(q)));
    listEl.replaceChildren(...(shown.length ? shown.map((st) => siteRow(st, configPath, reload)) : [h('div', { class: 'site-list-empty muted' }, `No sites match${query ? ` “${query}”` : ''}.`)]));
    attention.replaceChildren(...attentionBox(sites, reload));
  }

  async function reload() {
    invalidateSites();
    try {
      const data = await api('/api/sites');
      if (!ctx.alive) return;
      configPath = data.config_path || 'the config file';
      rememberApps(data);
      sites = data.sites || [];
      if (!sites.length) {
        body.replaceChildren(h('div', { class: 'card' }, empty({ icon: 'globe', title: 'No sites yet' },
          'Add the domain of a website and the address of the app behind it. HostWall starts inspecting its traffic right away.',
          editOnly(h('a', { class: 'btn btn-primary', href: '#/sites/new' }, icon('plus', { size: 16 }), 'Add your first site')))));
        return;
      }
      const blocking = sites.filter((x) => x.mode === 'block').length;
      const attacks = sites.reduce((n, x) => n + (x.stats_24h?.blocked || 0), 0);
      sub.textContent = `${sites.length} ${sites.length === 1 ? 'site' : 'sites'} · ${blocking} blocking attacks · ${num(attacks)} ${attacks === 1 ? 'attack' : 'attacks'} blocked in 24 hours`;
      body.replaceChildren(attention,
        h('section', { class: 'card site-list-card' },
          h('div', { class: 'site-list-tools' }, h('div', { class: 'search' }, icon('search', { size: 16, cls: 'search-ic' }), search), seg),
          h('div', { class: 'site-list-head', 'aria-hidden': 'true' },
            h('span', null, 'Site'), h('span', null, 'Status'), h('span', null, 'HTTPS'), h('span', null, 'Last 24 hours'), h('span', null, 'Mode'), h('span')),
          listEl));
      draw();
    } catch (err) {
      if (ctx.alive) body.replaceChildren(errorBox(err, reload));
    }
  }
  await reload();
}

/** attentionBox lists what a user should look at, with a fix for each. */
function attentionBox(sites, reload) {
  const items = [];
  for (const st of sites) {
    const href = siteHref(st.domain);
    const [tone, text] = siteHealth(st);
    if (tone === 'err') {
      items.push(h('li', { class: 'attn attn-err' }, icon('alert', { size: 16 }),
        h('span', null, h('strong', null, st.domain), ` — ${text}.`),
        h('a', { class: 'btn btn-sm', href }, 'Open site')));
      continue;
    }
    if (st.mode === 'monitor' && st.configurable) {
      const would = st.stats_24h?.monitored || 0;
      items.push(h('li', { class: 'attn attn-warn' }, icon('eye', { size: 16 }),
        h('span', null, h('strong', null, st.domain), ' only records attacks. ',
          would ? `${num(would)} would have been blocked in the last 24 hours. ` : 'Nothing would have been blocked in the last 24 hours. ',
          would ? h('a', { class: 'link', href: `#/attacks?site=${encodeURIComponent(st.domain)}&action=monitored` }, 'Check them for false alarms') : null,
          would ? ', then switch to block.' : 'If the site works as usual, switch to block.'),
        modeButton(st, 'block', 'Switch to block', reload)));
    } else if (st.mode === 'off' && st.configurable) {
      items.push(h('li', { class: 'attn attn-warn' }, icon('close', { size: 16 }),
        h('span', null, h('strong', null, st.domain), ' isn’t inspected: attacks reach your app unchecked.'),
        modeButton(st, 'monitor', 'Turn on monitoring', reload)));
    }
  }
  if (!items.length) return [];
  return [h('section', { class: 'card card-pad attention', 'aria-label': 'Needs attention' },
    h('h2', { class: 'h-sm' }, 'Needs attention'),
    h('ul', { class: 'attn-list' }, ...items))];
}

function modeButton(st, mode, label, reload) {
  const btn = h('button', { class: 'btn btn-sm btn-primary edit-only', type: 'button' }, label);
  btn.addEventListener('click', () => busy(btn, async () => {
    try {
      await api(`/api/sites/${encodeURIComponent(st.domain)}`, { method: 'PUT', body: siteBody(st, { mode }) });
      toast(mode === 'block' ? `${st.domain} now blocks attacks` : `${st.domain} now records attacks`, 'success');
      await reload();
    } catch (err) { reportError(err); }
  }));
  return btn;
}

function siteHealth(st) {
  const down = (st.upstream_health || []).filter((u) => !u.up).length;
  if (down && down === (st.upstream_health || []).length) return ['err', 'App not answering'];
  if (down) return ['err', down === 1 ? 'An app address is down' : 'Some app addresses are down'];
  if (st.flood_until) return ['err', 'Flood: checking every visitor'];
  if ((st.certs || []).some((c) => c.state === 'error')) return ['err', 'HTTPS certificate problem'];
  if (st.mode === 'off') return ['off', 'Inspection off'];
  if (st.mode === 'monitor') return ['warn', 'Monitoring only'];
  return ['ok', 'Protected'];
}

/** httpsShort is a site's HTTPS state in a few words, with details on hover. */
function httpsShort(st) {
  const certs = st.certs || [];
  const bad = certs.find((c) => c.state === 'error');
  if (bad) return h('span', { class: 'https-cell text-red', title: bad.error || '' }, icon('alert', { size: 14 }), 'Certificate error');
  if (!st.https) {
    if (st.tls === 'custom' && st.certificate && !st.certificate.covers.length) return h('span', { class: 'https-cell text-amber' }, icon('clock', { size: 14 }), 'Waiting for certificate');
    if (st.tls === 'off') return h('span', { class: 'https-cell muted' }, 'Off');
    return h('span', { class: 'https-cell muted', title: 'The HTTPS listener is turned off (server.https: off), so this site is served over plain HTTP' }, 'Off on server');
  }
  if (certs.some((c) => c.state === 'pending')) return h('span', { class: 'https-cell text-amber' }, icon('clock', { size: 14 }), 'Getting certificate…');
  const valid = certs.filter((c) => c.state === 'valid');
  const title = valid.map((c) => `${c.domain}: valid until ${dateOnly(c.expires)}`).join('\n');
  const name = st.tls === 'custom' ? 'Your certificate' : 'Let’s Encrypt';
  return h('span', { class: 'https-cell', title }, icon('lock', { size: 14, cls: 'text-green' }), name);
}

function siteRow(st, configPath, reload) {
  const stats = st.stats_24h || {};
  const [tone, healthText] = siteHealth(st);
  const series = (st.series_24h || []).slice(0, -1).map((p) => p.requests);
  const href = siteHref(st.domain);
  const changed = !st.editable && (st.overrides || []).length > 0;
  const ups = st.upstream || [];
  const down = (st.upstream_health || []).some((u) => !u.up);
  const detail = [st.app ? appName(st.app) : null, ups.length ? `${ups[0]}${ups.length > 1 ? ` +${ups.length - 1}` : ''}` : null].filter(Boolean).join(' · ');
  const modeCtl = st.configurable ? modeSwitch(st, reload)
    : h('span', { class: 'mode-static' }, st.mode === 'block' ? badge('block', 'Block', true) : st.mode === 'monitor' ? badge('monitor', 'Monitor', true) : badge('off', 'Off', true));
  const row = h('div', { class: `site-row site-${tone}`, role: 'listitem' },
    h('div', { class: 'site-cell-name' },
      h('span', { class: `status-dot dot-${tone}`, role: 'img', 'aria-label': healthText }),
      h('div', { class: 'site-names' },
        h('a', { class: 'site-domain truncate', href, title: st.domain }, st.domain),
        h('div', { class: `site-detail truncate ${down ? 'text-red' : ''}`, title: [...(st.aliases || []).map((a) => `+ ${a}`), ...ups].join('\n') },
          detail || 'No app address',
          (st.aliases || []).length ? ` · +${st.aliases.length} ${st.aliases.length === 1 ? 'name' : 'names'}` : ''),
        st.editable ? null : h('span', { class: changed ? 'override-tag' : 'file-tag', title: changed ? `Defined in ${configPath}. Changed here: ${st.overrides.join(', ').replace(/_/g, ' ')}.` : `Defined in ${configPath}.` },
          icon(changed ? 'edit' : 'fileCode', { size: 12 }), changed ? 'Changed here' : 'Config file'))),
    h('div', { class: `site-cell-status text-${tone === 'ok' ? 'green' : tone === 'warn' ? 'amber' : tone === 'err' ? 'red' : 'muted'}` }, healthText),
    h('div', { class: 'site-cell-https' }, httpsShort(st)),
    h('div', { class: 'site-cell-traffic' },
      h('span', { class: 'site-num' }, h('strong', { class: 'mono-num' }, num(stats.requests)), ' requests'),
      h('a', { class: `site-num ${stats.blocked ? 'text-red' : 'muted'}`, href: `#/attacks?site=${encodeURIComponent(st.domain)}` }, h('strong', { class: 'mono-num' }, num(stats.blocked)), ' blocked'),
      stats.monitored ? h('a', { class: 'site-num text-amber', href: `#/attacks?site=${encodeURIComponent(st.domain)}` }, h('strong', { class: 'mono-num' }, num(stats.monitored)), ' would block') : null,
      h('span', { class: 'site-spark', title: 'Requests per hour, last 24 hours' },
        sparkline(series, { tone: tone === 'warn' ? 'amber' : 'accent', label: `Requests per hour over the last 24 hours for ${st.domain}` }))),
    h('div', { class: 'site-cell-mode' }, modeCtl),
    h('div', { class: 'site-cell-actions' },
      changed ? h('button', { class: 'icon-btn icon-btn-sm edit-only', type: 'button', 'aria-label': `Reset ${st.domain} to the config file`, title: 'Reset to the config file', onClick: () => resetSite(st, configPath, reload) }, icon('refresh', { size: 14 })) : null,
      st.configurable ? h('a', { class: 'icon-btn icon-btn-sm', href, 'aria-label': `Settings for ${st.domain}`, title: 'Settings' }, icon('chevronRight', { size: 16 })) : null));
  // The whole row opens the site, except its links and buttons.
  row.addEventListener('click', (e) => {
    if (e.target.closest('a, button, input, select, [role="radio"]')) return;
    if (st.configurable) location.hash = href;
  });
  return row;
}

async function resetSite(st, configPath, reload) {
  const ok = await confirmDialog({
    title: `Reset ${st.domain}?`,
    text: `Settings changed in the dashboard (${(st.overrides || []).join(', ').replace(/_/g, ' ')}) are removed, and the site goes back to what ${configPath} says.`,
    confirm: 'Reset to config file', danger: false,
  });
  if (!ok) return;
  try {
    await api(`/api/sites/${encodeURIComponent(st.domain)}/overrides`, { method: 'DELETE' });
    toast(`${st.domain} now uses the config file settings`, 'success');
    await reload();
  } catch (err) { reportError(err); }
}

function modeSwitch(st, reload) {
  const opts = [['off', 'Off', 'close'], ['monitor', 'Monitor', 'eye'], ['block', 'Block', 'ban']];
  const titles = { off: 'Proxy only, no inspection', monitor: 'Log attacks, never block', block: 'Block attacks' };
  const done = { off: `Inspection is off for ${st.domain}`, monitor: `${st.domain} now logs attacks without blocking`, block: `${st.domain} now blocks attacks` };
  const group = h('div', { class: `seg seg-sm mode-seg mode-${st.mode}`, role: 'radiogroup', 'aria-label': `Protection mode for ${st.domain}` });
  const btns = opts.map(([v, label, ic]) => h('button', {
    type: 'button', class: `seg-btn seg-${v}`, role: 'radio', 'aria-checked': String(st.mode === v), disabled: !canEdit() && st.mode !== v,
    title: titles[v],
    onClick: async (e) => {
      if (st.mode === v) return;
      const btn = e.currentTarget;
      if (v === 'off' && !(await confirmDialog({
        title: `Turn off inspection for ${st.domain}?`,
        text: 'HostWall keeps proxying traffic but stops checking it for attacks. Nothing is blocked or logged as an attack. Monitor mode logs attacks without blocking.',
        confirm: 'Turn off inspection',
      }))) return;
      await busy(btn, async () => {
        try {
          await api(`/api/sites/${encodeURIComponent(st.domain)}`, { method: 'PUT', body: siteBody(st, { mode: v }) });
          toast(done[v], 'success');
          await reload();
        } catch (err) { reportError(err); }
      });
    },
  }, icon(ic, { size: 13 }), label));
  group.append(...btns);
  return group;
}

export function certLine(c) {
  const host = h('span', { class: 'mono' }, c.domain);
  switch (c.state) {
    case 'valid': return [h('span', { class: 'dot dot-ok', 'aria-hidden': 'true' }), host, h('span', { class: 'muted' }, ` · ${c.custom ? 'your certificate, ' : ''}valid until ${dateOnly(c.expires)}`)];
    case 'pending': return [h('span', { class: 'dot dot-warn', 'aria-hidden': 'true' }), host, h('span', { class: 'muted' }, ' · certificate pending…')];
    case 'error': return [h('span', { class: 'dot dot-err', 'aria-hidden': 'true' }), host, h('span', { class: 'text-red' }, ` · error: ${c.error || 'unknown'}`)];
    default: return [h('span', { class: 'dot dot-off', 'aria-hidden': 'true' }), host, h('span', { class: 'muted' }, ' · no certificate')];
  }
}

function siteBody(st, overrides = {}) {
  return {
    domain: st.domain, aliases: st.aliases || [], upstream: st.upstream || [], mode: st.mode,
    paranoia: st.paranoia || 1, app: st.app || '', fail: st.fail || 'open', tls: st.tls || 'auto', headers: st.headers || 'basic',
    // Always sent, so changing one setting keeps the others (and their overrides).
    compress: st.compress !== false, skip_paths: st.skip_paths || [], inspect_static: !!st.inspect_static, log_requests: st.log_requests !== false,
    rate_limit: st.rate_limit || 0, rate_limits: st.rate_limits || [], challenge: st.challenge || 'off', flood_threshold: st.flood_threshold || 0, bots: { ai_crawlers: 'allow', seo_tools: 'allow', fake_bots: 'block', ...(st.bots || {}) }, password: st.password || null, host_header: st.host_header || '', health_check: st.health_check || null, redirects: st.redirects || [], cors: st.cors || null, tls_skip_verify: !!st.tls_skip_verify, timeout: st.timeout || 0,
    max_body: st.max_body || '', load_balance: st.load_balance || 'round_robin', request_headers: st.request_headers || [], response_headers: st.response_headers || [],
    ...overrides,
  };
}

async function removeSite(st, reload) {
  const ok = await confirmDialog({
    title: `Delete ${st.domain}?`,
    text: 'HostWall stops serving this site immediately. Its exceptions are removed; its attack history is kept.',
    confirm: 'Delete site',
  });
  if (!ok) return;
  try {
    await api(`/api/sites/${encodeURIComponent(st.domain)}`, { method: 'DELETE' });
    toast(`${st.domain} deleted`, 'success');
    await reload();
  } catch (err) { reportError(err); }
}

// ---------- check ----------

function checkRow(label, ic) {
  const status = h('span', { class: 'check-status' }, icon('clock', { size: 16 }));
  const msg = h('span', { class: 'check-msg muted' }, 'Not checked yet');
  const row = h('div', { class: 'check-row check-idle' }, h('span', { class: 'check-label' }, icon(ic, { size: 15 }), label), status, msg);
  return {
    row,
    set(kind, text) {
      row.className = `check-row check-${kind}`;
      const ics = { ok: 'checkCircle', warn: 'alert', err: 'xCircle', idle: 'clock', run: 'refresh' };
      status.replaceChildren(icon(ics[kind], { size: 16, cls: kind === 'run' ? 'spin-ic' : '' }));
      msg.className = `check-msg ${kind === 'idle' || kind === 'run' ? 'muted' : ''}`;
      msg.textContent = text;
    },
  };
}

/** checkPanel renders a "Check" button that tests DNS and the app address. */
/** onApp(id, name) is called when the check recognises the app. */
export function checkPanel(getDomain, getUpstream, onApp) {
  const dns = checkRow('DNS', 'globe');
  const app = checkRow('App', 'server');
  const btn = h('button', {
    class: 'btn btn-sm', type: 'button',
    onClick: () => busy(btn, async () => {
      const domain = getDomain();
      const upstream = getUpstream();
      if (!domain && !upstream) { dns.set('idle', 'Enter a domain first.'); app.set('idle', 'Enter an app address first.'); return; }
      dns.set(domain ? 'run' : 'idle', domain ? 'Looking up the domain…' : 'Enter a domain to check DNS.');
      app.set(upstream ? 'run' : 'idle', upstream ? 'Connecting to your app…' : 'Enter an app address to check it.');
      try {
        const r = await api('/api/sites/check', { method: 'POST', body: { domain, upstream } });
        const kind = (c) => (c.ok && !c.warning ? 'ok' : c.ok || c.warning ? 'warn' : 'err');
        if (r.dns) dns.set(kind(r.dns), r.dns.message || '');
        if (r.upstream) {
          const extra = r.upstream.app && onApp ? onApp(r.upstream.app, r.upstream.app_name) : '';
          app.set(kind(r.upstream), [r.upstream.message, extra].filter(Boolean).join(' '));
        }
      } catch (err) {
        dns.set('err', err.message);
        app.set('idle', '');
      }
    }),
  }, icon('play', { size: 13 }), 'Run check');
  return {
    el: h('div', { class: 'check', 'aria-live': 'polite' },
      h('div', { class: 'check-head' },
        h('div', null, h('div', { class: 'check-title' }, 'Connection check'),
          h('div', { class: 'muted small' }, 'Does the domain point here, and does your app answer?')),
        btn),
      dns.row, app.row),
  };
}

// ---------- add / edit form ----------

// ---------- apps ----------

/** Names of the apps HostWall has rules for, filled from /api/sites. */
let APPS = [];
const rememberApps = (data) => { if (Array.isArray(data?.apps)) APPS = data.apps; };
const appName = (id) => APPS.find((a) => a.id === id)?.name || id;

const APP_INFO = {
  wordpress: 'Blocks wp-config.php, PHP files in uploads, logs, backups and user-name lookups by visitors who aren\u2019t signed in. Signed-in editors can save HTML in posts, widgets and the Customizer.',
  magento: 'Blocks app/etc, var, vendor, setup and other folders that should never be public, and scripts in media. Admins can save HTML and Page Builder content in products, categories, CMS pages and blocks.',
  drupal: 'Blocks settings.php, private files, scripts in files, and source and version files. Signed-in editors can save HTML in body and text fields.',
  joomla: 'Blocks configuration.php, the install, log and tmp folders, and scripts in images. Administrators can save HTML in articles and custom modules.',
  prestashop: 'Blocks parameters.php, the var, install and log folders, and scripts in img and upload. Admins can save HTML in products, categories and CMS pages.',
  opencart: 'Blocks config.php, the system, storage and install folders, and scripts in image. Admins can save HTML in product, category and information descriptions.',
  laravel: 'Blocks .env files, Ignition, Debugbar, logs, vendor and other files that should never be public.',
  nextcloud: 'Blocks the data, config and code folders that Nextcloud\u2019s own server setup keeps private.',
};

function loginText(app) {
  const logins = app?.logins || [];
  if (!logins.length) return '';
  const list = logins.map((l) => `${l.path} (${l.requests} a ${l.per})`).join(', ');
  return ` Login and sign-up forms are limited per address: ${list}, unless you set your own limit for the path below.`;
}

/** appPicker is the "What runs there" select with a line on what it turns on. */
function appPicker(value) {
  const sel = h('select', { name: 'app', class: 'select', id: 'site-app' },
    h('option', { value: '' }, 'Something else (general protection only)'),
    APPS.map((a) => h('option', { value: a.id, selected: a.id === value }, a.name)));
  const hint = h('div', { class: 'hint' });
  const sync = () => {
    const app = APPS.find((a) => a.id === sel.value);
    hint.textContent = app ? (APP_INFO[app.id] || '') + loginText(app) : 'Pick your app to turn on rules made for it. HostWall\u2019s general rules protect every site either way.';
  };
  sel.addEventListener('change', sync);
  sync();
  return { sel, hint, sync };
}

// ---------- form ----------

const PARANOIA = {
  1: 'Level 1: few false positives. Recommended for most sites.',
  2: 'Level 2: catches more attacks; occasional false positives.',
  3: 'Level 3: strict; expect to add exceptions for your app.',
  4: 'Level 4: strictest; many false positives. For high-security sites.',
};

function select(name, options, value) {
  return h('select', { name, class: 'select' }, options.map(([v, label]) => h('option', { value: v, selected: v === value }, label)));
}

const splitList = (str) => str.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);

function switchRow(checked, title, text) {
  const input = h('input', { type: 'checkbox', role: 'switch', class: 'switch', checked });
  return { input, el: h('label', { class: 'switch-row' }, input, h('span', null, h('strong', null, title), h('span', { class: 'muted small' }, text))) };
}

/** siteHref links to a site's settings page. */
export const siteHref = (domain) => `#/sites/${encodeURIComponent(domain)}`;

const NEW_SITE = {
  domain: '', aliases: [], upstream: [], mode: 'monitor', paranoia: 1, app: '', fail: 'open', tls: 'auto', headers: 'basic',
  compress: true, skip_paths: [], inspect_static: false, log_requests: true,
  rate_limit: 0, rate_limits: [], challenge: 'off', flood_threshold: 0, bots: { ai_crawlers: 'allow', seo_tools: 'allow', fake_bots: 'block' }, password: null, host_header: '', health_check: null, redirects: [], cors: null, tls_skip_verify: false, timeout: 0, max_body: '', load_balance: 'round_robin', request_headers: [], response_headers: [],
};

/**
 * pathLimitsEditor edits a site's path rate limits as rows of path,
 * requests, window and methods. value() returns the rules to save.
 */
function pathLimitsEditor(rules) {
  const list = h('div', { class: 'rl-rows' });
  const empty = h('p', { class: 'muted small rl-empty' }, 'No path limits. A login page with 10 requests a minute is a good start.');
  const sync = () => { empty.hidden = list.children.length > 0; add.disabled = list.children.length >= 20; };
  const row = (r = { path: '', requests: 10, per: 'minute', methods: [] }) => {
    const path = h('input', { type: 'text', value: r.path, placeholder: '/login', spellcheck: 'false', autocomplete: 'off', 'aria-label': 'Path' });
    const requests = h('input', { type: 'number', min: '1', max: '1000000', value: String(r.requests), 'aria-label': 'Requests' });
    const per = select('per', [['second', 'a second'], ['minute', 'a minute'], ['hour', 'an hour']], r.per || 'minute');
    per.setAttribute('aria-label', 'Window');
    const method = select('method', [['', 'Any method'], ['POST', 'POST only'], ['GET', 'GET only']], (r.methods || []).join(','));
    if (r.methods?.length && !['POST', 'GET'].includes(r.methods.join(','))) method.append(h('option', { value: r.methods.join(','), selected: true }, r.methods.join(', ')));
    method.setAttribute('aria-label', 'Methods');
    const del = h('button', { type: 'button', class: 'icon-btn icon-btn-sm danger', title: 'Remove', 'aria-label': 'Remove this limit',
      onClick: () => { el.remove(); sync(); list.dispatchEvent(new Event('input', { bubbles: true })); } }, icon('trash', { size: 14 }));
    const el = h('div', { class: 'rl-row' }, path, requests, per, method, del);
    el.value = () => ({ path: path.value.trim(), requests: Number(requests.value), per: per.value, methods: method.value ? method.value.split(',') : [] });
    return el;
  };
  const add = h('button', { type: 'button', class: 'btn btn-sm', onClick: () => { const r = row(); list.append(r); sync(); r.querySelector('input').focus(); } },
    icon('plus', { size: 14 }), 'Add a path limit');
  rules.forEach((r) => list.append(row(r)));
  sync();
  return {
    el: h('div', { class: 'rl-editor' }, list, empty, add),
    value: () => [...list.children].map((r) => r.value()).filter((r) => r.path),
  };
}

/**
 * passwordEditor edits a site's password gate: a switch, the paths it
 * covers and its users. Saved passwords are never sent to the browser; a
 * user left without a new password keeps the saved one. value() returns
 * what to save, or null when the gate is off.
 */
function passwordEditor(pw) {
  const on = switchRow(Boolean(pw), 'Ask for a password',
    'Visitors need a user name and password to reach the site, or the paths you list. Handy for a staging site or an admin area. Wrong passwords from one address are limited.');
  const paths = h('textarea', { rows: '2', placeholder: '/admin\n/wp-admin', spellcheck: 'false', class: 'mono' });
  paths.value = (pw?.paths || []).join('\n');
  const list = h('div', { class: 'pw-rows' });
  const sync = () => { add.disabled = list.children.length >= 100; };
  const row = (u = { name: '' }, saved = false) => {
    const name = h('input', { type: 'text', value: u.name, placeholder: 'User name', spellcheck: 'false', autocomplete: 'off', 'aria-label': 'User name', maxlength: '64' });
    const pass = h('input', { type: 'password', value: '', placeholder: saved ? 'Saved \u2014 type to change' : 'Password (10+ characters)', autocomplete: 'new-password', 'aria-label': 'Password' });
    const del = h('button', { type: 'button', class: 'icon-btn icon-btn-sm danger', title: 'Remove', 'aria-label': 'Remove this user',
      onClick: () => { el.remove(); sync(); list.dispatchEvent(new Event('input', { bubbles: true })); } }, icon('trash', { size: 14 }));
    const el = h('div', { class: 'pw-row' }, name, pass, del);
    el.value = () => ({ name: name.value.trim(), password: pass.value });
    return el;
  };
  const add = h('button', { type: 'button', class: 'btn btn-sm', onClick: () => { const r = row(); list.append(r); sync(); r.querySelector('input').focus(); } },
    icon('plus', { size: 14 }), 'Add a user');
  (pw?.users || []).forEach((u) => list.append(row(u, true)));
  if (!list.children.length) list.append(row());
  sync();
  const body = h('div', { class: 'pw-body' },
    field('Paths (optional)', paths, 'One per line, like /admin; each covers everything below it, in any case. Leave empty to protect the whole site.'),
    h('div', { class: 'field' }, h('span', { class: 'label' }, 'Users'), list, add));
  const toggle = () => { body.hidden = !on.input.checked; };
  on.input.addEventListener('change', toggle);
  toggle();
  return {
    el: h('div', { class: 'option-list' }, on.el, body),
    value: () => (on.input.checked ? {
      paths: paths.value.split('\n').map((x) => x.trim()).filter(Boolean),
      users: [...list.children].map((r) => r.value()).filter((u) => u.name || u.password),
    } : null),
  };
}

/**
 * certEditor shows a site's own certificate (tls: custom) and takes a new
 * one: PEM text pasted or read from files. The private key is never sent
 * back to the browser. value() returns { cert, key } to save, or null to
 * keep the saved one.
 */
function certEditor(info) {
  const pem = (placeholder, label) => h('textarea', { rows: '4', placeholder, spellcheck: 'false', class: 'mono cert-pem', 'aria-label': label, autocomplete: 'off' });
  const cert = pem('-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----', 'Certificate');
  const key = pem('-----BEGIN PRIVATE KEY-----\n…\n-----END PRIVATE KEY-----', 'Private key');
  const fromFile = (target, label) => {
    const input = h('input', { type: 'file', accept: '.pem,.crt,.cer,.key,.txt', hidden: true });
    input.addEventListener('change', async () => {
      const f = input.files?.[0];
      if (!f) return;
      if (f.size > 1 << 20) { toast('That file is too large for a certificate', 'error'); return; }
      target.value = await f.text();
      target.dispatchEvent(new Event('input', { bubbles: true }));
      input.value = '';
    });
    return h('span', null, input, h('button', { type: 'button', class: 'btn btn-sm', onClick: () => input.click() }, icon('upload', { size: 14 }), label));
  };
  const saved = Boolean(info && info.source && !info.error && info.names.length);
  const soon = (d) => new Date(d) < new Date(Date.now() + 14 * 864e5);
  const details = (c) => h('dl', { class: 'props cert-props' },
    h('div', { class: 'prop' }, h('dt', null, 'For'), h('dd', { class: 'mono small' }, c.names.join(', '))),
    h('div', { class: 'prop' }, h('dt', null, 'Issued by'), h('dd', null, c.issuer || '\u2014')),
    h('div', { class: 'prop' }, h('dt', null, 'Valid until'), h('dd', { class: soon(c.not_after) ? 'text-red' : '' }, dateOnly(c.not_after))),
    c.missing.length ? h('div', { class: 'prop' }, h('dt', null, 'Not covered'), h('dd', null, h('span', { class: 'text-amber' }, c.missing.join(', ')), h('span', { class: 'muted small' }, ' \u00b7 these names stay on plain HTTP'))) : null,
    c.source === 'upload' && c.uploaded_by ? h('div', { class: 'prop' }, h('dt', null, 'Added'), h('dd', { class: 'muted' }, `${dateOnly(c.uploaded_at)} by ${c.uploaded_by}`)) : null);
  if (info?.source === 'file') {
    return {
      el: h('div', { class: 'cert-box' },
        h('div', { class: 'locked-note' }, icon('fileCode', { size: 16 }), h('span', null, 'Your certificate comes from ', h('span', { class: 'mono' }, info.file),
          ' in the config file. Replace the file and reload to change it.')),
        info.error ? h('p', { class: 'text-red small' }, info.error) : details(info)),
      value: () => null, needsUpload: () => false,
    };
  }
  const inputs = h('div', { class: 'cert-inputs' },
    h('div', { class: 'field' }, h('div', { class: 'cert-label' }, h('span', { class: 'label' }, 'Certificate'), fromFile(cert, 'Choose file')), cert,
      h('div', { class: 'hint' }, 'PEM, with the intermediate certificates after yours (often called fullchain.pem).')),
    h('div', { class: 'field' }, h('div', { class: 'cert-label' }, h('span', { class: 'label' }, 'Private key'), fromFile(key, 'Choose file')), key,
      h('div', { class: 'hint' }, 'PEM, not protected by a passphrase. It is stored in HostWall\u2019s database and never shown again.')));
  const replace = h('button', { type: 'button', class: 'btn btn-sm', onClick: () => { inputs.hidden = false; replace.hidden = true; cert.focus(); } }, icon('refresh', { size: 14 }), 'Replace certificate');
  inputs.hidden = saved;
  replace.hidden = !saved;
  return {
    el: h('div', { class: 'cert-box' },
      saved ? details(info) : h('p', { class: 'muted small' }, 'Paste your certificate and its private key, or choose the files. HostWall serves it for this site and doesn\u2019t renew it, so replace it before it expires.'),
      info?.error ? h('p', { class: 'text-red small' }, `The saved certificate can\u2019t be used: ${info.error}`) : null,
      replace, inputs),
    value: () => (cert.value.trim() || key.value.trim() ? { cert: cert.value, key: key.value } : null),
    needsUpload: () => !saved,
  };
}

/**
 * corsEditor edits a site's CORS policy: the websites allowed, the paths
 * it covers, cookies and request headers. Methods, exposed headers and
 * max age from the config are kept as they are. value() is null when off.
 */
function corsEditor(c, disabled) {
  const on = switchRow(Boolean(c), 'Let other websites call this site (CORS)',
    'For an API used by a web app on another domain. HostWall answers the browser\u2019s preflight checks and sets the Access-Control headers; your app\u2019s own are replaced on the paths you list.');
  on.input.disabled = disabled;
  const lines = (rows, placeholder, value) => {
    const ta = h('textarea', { rows, placeholder, spellcheck: 'false', class: 'mono', disabled });
    ta.value = (value || []).join('\n');
    return ta;
  };
  const origins = lines('2', 'https://app.example.com\nhttps://*.example.com', c?.origins);
  const paths = lines('2', '/api', c?.paths);
  const headers = h('input', { type: 'text', value: (c?.headers || []).join(', '), placeholder: 'Any the page asks for', spellcheck: 'false', autocomplete: 'off', class: 'mono', disabled });
  const creds = switchRow(Boolean(c?.credentials), 'Allow cookies and sign-in',
    'Lets the listed websites send the visitor\u2019s cookies. Only for websites you trust; not possible with *.');
  creds.input.disabled = disabled;
  const body = h('div', { class: 'pw-body' },
    field('Websites allowed', origins, 'One per line, like https://app.example.com. https://*.example.com allows every subdomain; * allows any website.'),
    field('Paths (optional)', paths, 'One per line, like /api; each covers everything below it. Leave empty for the whole site.'),
    field('Request headers allowed (optional)', headers, 'Comma separated, like Content-Type, Authorization. Leave empty to allow the ones the page asks for.'),
    h('div', { class: 'option-list' }, creds.el));
  const toggle = () => { body.hidden = !on.input.checked; };
  on.input.addEventListener('change', toggle);
  toggle();
  const list = (s, sep) => s.split(sep).map((x) => x.trim()).filter(Boolean);
  return {
    el: h('div', { class: 'option-list' }, on.el, body),
    value: () => (on.input.checked ? {
      ...(c || {}),
      origins: list(origins.value, '\n'),
      paths: list(paths.value, '\n'),
      headers: list(headers.value, ','),
      credentials: creds.input.checked,
    } : null),
  };
}

/** parseRedirects reads "from to [status]" lines. */
function parseRedirects(text) {
  return text.split('\n').map((l) => l.trim()).filter(Boolean).map((l) => {
    const [from, to, status] = l.split(/\s+/);
    return { from, to: to || '', status: status ? Number(status) : 301 };
  });
}

/** presetSelect is a select of presets that keeps a custom current value. */
function presetSelect(presets, value, disabled) {
  const opts = presets.some(([v]) => String(v) === String(value)) ? presets : [...presets, [value, String(value)]];
  return h('select', { class: 'select', disabled }, opts.map(([v, label]) => h('option', { value: String(v), selected: String(v) === String(value) }, label)));
}

/**
 * renderSiteEditor is the add / edit site page (#/sites/new, #/sites/<domain>):
 * the settings in numbered cards, with the connection check and, when
 * editing, the site's status and delete beside them.
 */
export async function renderSiteEditor(main, ctx, arg, params) {
  const adding = arg === 'new';
  const crumbs = (label) => h('nav', { class: 'crumbs', 'aria-label': 'Breadcrumb' },
    h('a', { href: '#/sites', class: 'crumb-link' }, icon('arrowLeft', { size: 14 }), 'Sites'),
    h('span', { class: 'crumb-sep', 'aria-hidden': 'true' }, '/'),
    h('span', { class: 'truncate' }, label));
  clear(main, crumbs(adding ? 'Add a site' : arg), skeleton('lines', 4), skeleton('lines', 6));
  let data;
  try { data = await api('/api/sites'); } catch (err) {
    if (ctx.alive) clear(main, crumbs(adding ? 'Add a site' : arg), errorBox(err, () => renderSiteEditor(main, ctx, arg)));
    return;
  }
  if (!ctx.alive) return;
  const configPath = data.config_path || 'the config file';
  rememberApps(data);
  const st = adding ? null : (data.sites || []).find((x) => x.domain === arg);
  if (!adding && !st) {
    clear(main, crumbs(arg), h('div', { class: 'card' }, empty({ icon: 'globe', title: 'Site not found' },
      `There is no site called ${arg}. It may have been deleted.`,
      h('a', { class: 'btn', href: '#/sites' }, icon('arrowLeft', { size: 16 }), 'Back to sites'))));
    return;
  }
  if (st && !st.configurable) {
    clear(main, crumbs(arg), h('div', { class: 'card card-pad' }, h('div', { class: 'locked-note' }, icon('fileCode', { size: 16 }), h('span', null,
      `${st.domain} is defined in `, h('span', { class: 'mono' }, configPath), ' and can only be changed there.'))));
    return;
  }
  if (adding && !canEdit()) {
    clear(main, crumbs('Add a site'), h('div', { class: 'card card-pad' }, h('div', { class: 'locked-note' }, icon('lock', { size: 16 }),
      h('span', null, 'Your account can only view. Ask an admin to make you an editor to add sites.'))));
    return;
  }
  document.title = `${adding ? 'Add a site' : st.domain} · HostWall`;

  const editing = !!st;
  const locked = new Set(st?.locked || []);
  const fromFile = editing && !st.editable;
  const v = st ? siteBody(st) : { ...NEW_SITE };
  const err = formError();
  const domain = h('input', { type: 'text', required: true, value: v.domain, placeholder: 'shop.example.com', disabled: editing, spellcheck: 'false', autocomplete: 'off' });
  const aliases = h('input', { type: 'text', value: v.aliases.join(', '), placeholder: 'www.example.com', spellcheck: 'false', autocomplete: 'off', disabled: locked.has('aliases') });
  const upstream = h('textarea', { rows: '2', required: true, placeholder: 'localhost:3000', spellcheck: 'false', class: 'mono', disabled: locked.has('upstream') });
  upstream.value = v.upstream.join('\n');
  const modeName = 'site-mode';
  const modeCard = (value, title, text, ic) => h('label', { class: 'choice-card' },
    h('input', { type: 'radio', name: modeName, value, checked: v.mode === value }),
    h('span', { class: 'choice-ic' }, icon(ic, { size: 18 })),
    h('span', { class: 'choice-text' }, h('strong', null, title), h('span', { class: 'muted small' }, text)));
  const paranoia = h('input', { type: 'range', min: '1', max: '4', step: '1', value: String(v.paranoia), id: 'site-paranoia' });
  const parHint = h('div', { class: 'hint' }, PARANOIA[v.paranoia]);
  const parValue = h('output', { class: 'range-value mono-num' }, String(v.paranoia));
  paranoia.addEventListener('input', () => { parHint.textContent = PARANOIA[paranoia.value]; parValue.textContent = paranoia.value; });
  const tls = select('tls', [['auto', "Let's Encrypt (automatic)"], ['custom', 'Your own certificate'], ['off', 'Off']], v.tls);
  tls.disabled = locked.has('tls');
  const certs = certEditor(st?.certificate);
  // With the server's HTTPS listener off, the certificate choice is kept but not used yet.
  const httpsOffNote = h('div', { class: 'banner banner-info' }, icon('info', { size: 18 }), h('div', { class: 'banner-body' },
    h('strong', null, 'HTTPS is off on this server'),
    h('span', { class: 'small' }, 'The HTTPS listener is turned off (server.https: off in the config file), so this site is served over plain HTTP. This choice applies once HTTPS is turned on.')));
  const syncTLS = () => {
    certs.el.hidden = tls.value !== 'custom';
    httpsOffNote.hidden = data.https_listener !== false || tls.value === 'off';
  };
  tls.addEventListener('change', syncTLS);
  syncTLS();
  const skipPaths = h('textarea', { rows: '3', placeholder: '/healthz\n/api/webhooks/stripe', spellcheck: 'false', class: 'mono' });
  skipPaths.value = v.skip_paths.join('\n');
  const logReq = switchRow(v.log_requests, 'Log every request', 'Show this site\'s traffic on the Requests and Analytics pages. Attacks are logged either way.');
  const inspectStatic = switchRow(v.inspect_static, 'Inspect static files', 'Images, scripts and styles are skipped by default to save CPU. Turn on if your app serves dynamic content under file extensions.');
  const compress = switchRow(v.compress, 'Compress responses', 'Gzip text responses (HTML, JSON, CSS, JS) for visitors that support it.');
  const headers = select('headers', [['basic', 'Basic (safe for every site)'], ['strict', 'Strict (adds a content security policy)'], ['off', 'Off']], v.headers);
  const fail = select('fail', [['open', 'Open: let traffic through'], ['closed', 'Closed: reject traffic']], v.fail);
  const lockHint = (name, text) => (locked.has(name) ? 'Set in the config file.' : text);
  const lb = select('load_balance', [['round_robin', 'Take turns (round robin)'], ['ip_hash', 'Same visitor, same address (sticky)']], v.load_balance);
  lb.disabled = locked.has('load_balance');
  const hostMode = v.host_header === '' ? 'visitor' : v.host_header === 'upstream' ? 'upstream' : 'custom';
  const hostSel = select('host_mode', [['visitor', "The visitor's domain (default)"], ['upstream', 'The app address'], ['custom', 'Custom']], hostMode);
  hostSel.disabled = locked.has('host_header');
  const hostCustom = h('input', { type: 'text', value: hostMode === 'custom' ? v.host_header : '', placeholder: 'internal.example.com', spellcheck: 'false', autocomplete: 'off', disabled: locked.has('host_header'), 'aria-label': 'Custom host header' });
  const verify = switchRow(!v.tls_skip_verify, "Verify the app's HTTPS certificate", 'Turn off only for an app on your own network with a self-signed certificate.');
  verify.input.disabled = locked.has('tls_skip_verify');
  const hcOn = switchRow(Boolean(v.health_check), 'Check that the app is up',
    'HostWall asks each app address for a page now and then. An address that stops answering (or answers with a server error) gets no traffic until it is back. Without this, only addresses that refuse connections are skipped.');
  hcOn.input.disabled = locked.has('health_check');
  const hcPath = h('input', { type: 'text', value: v.health_check?.path || '/', placeholder: '/healthz', spellcheck: 'false', autocomplete: 'off', class: 'mono', disabled: locked.has('health_check'), 'aria-label': 'Health check path' });
  const hcEvery = presetSelect([[5, 'Every 5 seconds'], [10, 'Every 10 seconds'], [30, 'Every 30 seconds'], [60, 'Every minute']], v.health_check?.interval || 10, locked.has('health_check'));
  hcEvery.setAttribute('aria-label', 'How often');
  const hcBody = h('div', { class: 'form-row hc-body' },
    field('Page to ask for', hcPath, 'Any answer below 500 counts as up, so a login redirect is fine.'),
    field('How often', hcEvery));
  const syncHC = () => { hcBody.hidden = !hcOn.input.checked; };
  hcOn.input.addEventListener('change', syncHC);
  syncHC();
  const lbField = field('Load balancing', lb, lockHint('load_balance', 'How requests are shared between your app addresses. Sticky keeps each visitor on one address, for apps that keep sessions in memory.'));
  const hostField = field('Host header sent to your app', hostSel,
    lockHint('host_header', 'Most apps want the visitor\'s domain. Choose the app address for hosted services that only answer to their own name.'));
  hostSel.after(hostCustom);
  const syncProxy = () => {
    const ups = splitList(upstream.value);
    lbField.hidden = ups.length < 2;
    verify.el.hidden = !ups.some((u) => /^https:\/\//i.test(u));
    hostCustom.hidden = hostSel.value !== 'custom';
  };
  upstream.addEventListener('input', syncProxy);
  hostSel.addEventListener('change', syncProxy);
  const rate = presetSelect([[0, 'Off'], [60, '60 a minute (1 a second)'], [120, '120 a minute'], [300, '300 a minute'], [600, '600 a minute (10 a second)'], [1200, '1,200 a minute'], [3000, '3,000 a minute']], v.rate_limit);
  const pathLimits = pathLimitsEditor(v.rate_limits);
  const password = passwordEditor(v.password);
  const aiBots = select('ai_crawlers', [['allow', 'Allow'], ['block', 'Block']], v.bots.ai_crawlers);
  const seoBots = select('seo_tools', [['allow', 'Allow'], ['block', 'Block']], v.bots.seo_tools);
  const fakeBots = switchRow(v.bots.fake_bots !== 'allow', 'Block fake search engine bots',
    'Requests that claim to be Googlebot, Bingbot or another search engine but don\u2019t come from it. Real crawlers are checked by their address and always get in.');
  const flood = presetSelect([[0, 'Off'], [100, 'Over 100 requests a second'], [300, 'Over 300 requests a second'], [1000, 'Over 1,000 requests a second'], [3000, 'Over 3,000 requests a second'], [10000, 'Over 10,000 requests a second']], v.flood_threshold);
  const checkAll = switchRow(v.challenge === 'all', 'Check every visitor',
    h('span', null, 'Visitors get a short browser check before they reach the site, then aren\u2019t asked again for a while. Use it during an attack or for a site that bots hammer. Paths to skip and always-allowed addresses aren\u2019t checked. ',
      h('a', { class: 'link', href: '#/settings?tab=security' }, 'Choose the kind of check'), '.'));
  const timeout = presetSelect([[0, 'No limit'], [10, '10 seconds'], [30, '30 seconds'], [60, '1 minute'], [120, '2 minutes'], [300, '5 minutes']], v.timeout, locked.has('timeout'));
  const maxBody = presetSelect([['', 'No limit'], ['1MB', '1 MB'], ['10MB', '10 MB'], ['50MB', '50 MB'], ['100MB', '100 MB'], ['1GB', '1 GB']], v.max_body, locked.has('max_body'));
  const reqHeaders = h('textarea', { rows: '3', placeholder: 'X-Served-By: hostwall\n-Cookie', spellcheck: 'false', class: 'mono', disabled: locked.has('request_headers') });
  reqHeaders.value = v.request_headers.join('\n');
  const redirects = h('textarea', { rows: '3', placeholder: '/old-page /new-page\n/blog/* https://blog.example.com/*\nwww.example.com/* https://example.com/*', spellcheck: 'false', class: 'mono', disabled: locked.has('redirects') });
  redirects.value = v.redirects.map((x) => `${x.from} ${x.to}${x.status && x.status !== 301 ? ` ${x.status}` : ''}`).join('\n');
  const cors = corsEditor(v.cors, locked.has('cors'));
  const respHeaders = h('textarea', { rows: '3', placeholder: 'Cache-Control: no-store\n-X-Powered-By', spellcheck: 'false', class: 'mono', disabled: locked.has('response_headers') });
  respHeaders.value = v.response_headers.join('\n');
  const picker = appPicker(v.app);
  const check = checkPanel(() => (editing ? v.domain : domain.value.trim()), () => splitList(upstream.value)[0] || '', (id, name) => {
    if (picker.sel.value === id) return '';
    if (picker.sel.value) return `If that\u2019s right, choose ${name} under What runs there.`;
    picker.sel.value = id;
    picker.sync();
    dirty = true;
    return 'Its rules are now selected below.';
  });
  const btn = h('button', { class: 'btn btn-primary', type: 'submit' }, icon(editing ? 'check' : 'shield', { size: 16 }), editing ? 'Save changes' : 'Protect site');
  const card = (title, sub, ...kids) => h('section', { class: 'card card-pad editor-section' },
    h('div', { class: 'editor-section-head' }, h('div', null, h('h2', null, title), sub ? h('p', { class: 'card-sub' }, sub) : null)),
    h('div', { class: 'editor-section-body' }, ...kids));
  // Tabs: every panel stays in the one form, so saving sends every setting.
  const TABS = [['general', 'General'], ['firewall', 'Firewall'], ['limits', 'Rate limits'], ['bots', 'Bots'], ['access', 'Password'], ['routing', 'Redirects & CORS'], ['proxy', 'Proxy']];
  const panels = {};
  const panel = (id, ...kids) => {
    panels[id] = h('div', { class: 'editor-panel', role: 'tabpanel', id: `panel-${id}`, 'aria-labelledby': `tab-${id}` }, ...kids);
    return panels[id];
  };
  let current = TABS.some(([id]) => id === params?.get('tab')) ? params.get('tab') : 'general';
  const tabBtns = TABS.map(([id, label]) => h('button', {
    type: 'button', role: 'tab', class: 'tab', id: `tab-${id}`, 'aria-controls': `panel-${id}`,
    onClick: () => showTab(id, true),
  }, label));
  const tabbar = h('div', { class: 'tabbar', role: 'tablist', 'aria-label': 'Site settings' }, ...tabBtns);
  let isTabbed = editing;
  function showTab(id, remember) {
    current = id;
    TABS.forEach(([tid], i) => {
      const on = !isTabbed ? tid === 'general' : tid === id;
      panels[tid].hidden = !on;
      tabBtns[i].setAttribute('aria-selected', String(isTabbed && tid === id));
      tabBtns[i].tabIndex = tid === id ? 0 : -1;
    });
    if (remember && editing) history.replaceState(null, '', `#/sites/${encodeURIComponent(v.domain)}${id === 'general' ? '' : `?tab=${id}`}`);
  }
  function tabbed(on) {
    isTabbed = on;
    tabbar.hidden = !on;
    const more = form.querySelector('.more-settings');
    if (more) more.hidden = on;
    showTab(on ? current : 'general');
  }
  tabbar.addEventListener('keydown', (e) => {
    const i = TABS.findIndex(([id]) => id === current);
    const j = e.key === 'ArrowRight' ? i + 1 : e.key === 'ArrowLeft' ? i - 1 : -1;
    if (j < 0 || j >= TABS.length) return;
    e.preventDefault();
    showTab(TABS[j][0], true);
    tabBtns[j].focus();
  });
  // bad shows a problem with a setting and opens the tab it is on.
  const bad = (tab, msg) => {
    if (tab && (tab !== current || !isTabbed) && !(tab === 'general' && !isTabbed)) { tabbed(true); showTab(tab, true); }
    showFormError(err, new Error(msg));
    err.scrollIntoView({ block: 'center', behavior: 'smooth' });
  };
  // tabFor guesses the tab of a setting the server rejected.
  const tabFor = (msg) => {
    const m = String(msg).toLowerCase();
    if (/rate limit|flood|challenge/.test(m)) return 'limits';
    if (/bot|crawler/.test(m)) return 'bots';
    if (/password/.test(m)) return 'access';
    if (/redirect|cors|origin/.test(m)) return 'routing';
    if (/health|header|timeout|max_body|upload|load_balance/.test(m)) return 'proxy';
    if (/paranoia|skip|inspection/.test(m)) return 'firewall';
    return 'general';
  };

  let dirty = false;
  const form = h('form', {
    class: 'form editor-form',
    onInput: () => { dirty = true; },
    onSubmit: (e) => {
      e.preventDefault();
      showFormError(err, null);
      const body = {
        domain: editing ? v.domain : domain.value.trim(),
        aliases: splitList(aliases.value),
        upstream: splitList(upstream.value),
        mode: form.querySelector(`input[name="${modeName}"]:checked`)?.value || v.mode,
        paranoia: Number(paranoia.value), app: picker.sel.value, fail: fail.value, tls: tls.value, headers: headers.value,
        compress: compress.input.checked, inspect_static: inspectStatic.input.checked, log_requests: logReq.input.checked,
        skip_paths: skipPaths.value.split('\n').map((x) => x.trim()).filter(Boolean),
        rate_limit: Number(rate.value), rate_limits: pathLimits.value(), challenge: checkAll.input.checked ? 'all' : 'off', flood_threshold: Number(flood.value), bots: { ai_crawlers: aiBots.value, seo_tools: seoBots.value, fake_bots: fakeBots.input.checked ? 'block' : 'allow' }, password: password.value(), timeout: Number(timeout.value), max_body: maxBody.value,
        load_balance: lb.value, tls_skip_verify: !verify.input.checked,
        redirects: parseRedirects(redirects.value),
        cors: cors.value(),
        health_check: hcOn.input.checked ? { path: hcPath.value.trim(), interval: Number(hcEvery.value) } : null,
        host_header: hostSel.value === 'visitor' ? '' : hostSel.value === 'upstream' ? 'upstream' : hostCustom.value.trim(),
        request_headers: reqHeaders.value.split('\n').map((x) => x.trim()).filter(Boolean),
        response_headers: respHeaders.value.split('\n').map((x) => x.trim()).filter(Boolean),
      };
      if (hostSel.value === 'custom' && !body.host_header) return bad('proxy', 'Enter the host header to send, or choose another option.');
      if (body.rate_limits.some((x) => !x.path.startsWith('/'))) return bad('limits', 'Each limited path starts with /, e.g. /login.');
      if (body.rate_limits.some((x) => !(x.requests >= 1))) return bad('limits', 'Each path limit needs at least 1 request.');
      if (body.password && !body.password.users.length) return bad('access', 'Add a user to the password, or turn it off.');
      if (body.password && body.password.users.some((u) => !u.name)) return bad('access', 'Every password user needs a name.');
      if (body.password && body.password.paths.some((x) => !x.startsWith('/'))) return bad('access', 'Each password path starts with /, e.g. /admin.');
      const badRedirect = body.redirects.find((x) => !x.to || Number.isNaN(x.status));
      if (badRedirect) return bad('routing', `Write each redirect as "from to", with an optional status: ${badRedirect.from}`);
      if (body.cors && !body.cors.origins.length) return bad('routing', 'List the websites allowed to call this site, or turn CORS off.');
      if (body.cors && body.cors.origins.includes('*') && body.cors.credentials) return bad('routing', 'Any website (*) can\u2019t be combined with cookies. List the websites that may send them.');
      if (body.health_check && !body.health_check.path.startsWith('/')) return bad('proxy', 'The health check page starts with /, e.g. /healthz.');
      if (body.skip_paths.some((x) => !x.startsWith('/'))) return bad('firewall', 'Each path to skip starts with /, e.g. /healthz.');
      if (body.tls === 'custom') {
        const c = certs.value();
        if (c && (!c.cert.trim() || !c.key.trim())) return bad('general', 'Add both your certificate and its private key.');
        if (!c && certs.needsUpload()) return bad('general', 'Add your certificate and its private key, or choose another HTTPS option.');
        if (c) body.certificate = c;
      }
      if (!body.domain) return bad('general', 'Enter the domain of the site.');
      if (!body.upstream.length) return bad('general', 'Enter the address of your app, e.g. localhost:3000.');
      busy(btn, async () => {
        try {
          if (editing) await api(`/api/sites/${encodeURIComponent(v.domain)}`, { method: 'PUT', body });
          else await api('/api/sites', { method: 'POST', body });
          toast(editing ? `${v.domain} saved` : `${body.domain} is now protected`, 'success');
          dirty = false;
          invalidateSites();
          location.hash = '#/sites';
        } catch (ex) {
          bad(tabFor(ex.message), ex.message);
        }
      });
    },
  },
  err,
  fromFile ? h('div', { class: 'locked-note' }, icon('fileCode', { size: 16 }), h('span', null,
    'This site is defined in ', h('span', { class: 'mono' }, configPath),
    '. The domain, app address and HTTPS are set there. Changes you make here are layered on top, and you can reset them any time.')) : null,
  panel('general',
    card('Your site', 'The domain people type, and where your app runs. HostWall forwards clean requests to the app.',
      field('Domain', domain, editing ? "The domain can't be changed. Add a new site instead." : 'The address visitors use.'),
      field('Other names (optional)', aliases, locked.has('aliases') ? 'Set in the config file.' : 'Comma separated, e.g. www.example.com'),
      field('App address', upstream, locked.has('upstream') ? 'Set in the config file.' : 'Where your app listens, e.g. localhost:3000 or https://10.0.0.5. Several addresses (one per line) share the traffic.'),
      h('div', { class: 'field' }, h('label', { for: 'site-app' }, 'What runs there'), picker.sel, picker.hint)),
    card('Protection mode', 'Start in monitor mode, check the Attacks page for false alarms, then switch to block.',
      h('fieldset', { class: 'fieldset' }, h('legend', { class: 'sr-only' }, 'Mode'),
        h('div', { class: 'choice-grid choice-grid-3' },
          modeCard('monitor', 'Monitor', 'Log attacks, never block.', 'eye'),
          modeCard('block', 'Block', 'Stop attacks.', 'ban'),
          modeCard('off', 'Off', 'Proxy only, no inspection.', 'close')))),
    card('HTTPS', null,
      field('Certificate', tls, locked.has('tls') ? 'Set in the config file.' : 'Let\u2019s Encrypt gets and renews a free certificate. Choose your own for one you bought or one from your company.'),
      httpsOffNote,
      certs.el)),
  panel('firewall',
    card('Attack detection', 'How strict the attack rules are, and what to do if they can\u2019t run.',
      h('div', { class: 'field' },
        h('label', { for: paranoia.id }, 'Paranoia level ', parValue),
        paranoia, parHint),
      field('If inspection fails', fail, 'Open keeps your site up if the firewall has a problem; closed is safer but can cause outages.')),
    card('What to inspect', null,
      field('Paths to skip (optional)', skipPaths, 'One per line. Requests to these paths, and anything below them, are passed to your app without inspection. Use for health checks and trusted webhooks.'),
      h('div', { class: 'option-list' }, inspectStatic.el)),
    h('p', { class: 'muted small panel-note' }, 'Exceptions you add with \u201cAllow this\u201d on the Attacks page are listed on the ', h('a', { class: 'link', href: '#/exceptions' }, 'Exceptions'), ' page.')),
  panel('limits',
    card('Rate limits', 'Slow down scrapers and password guessing. Counted per IP address; always-allowed addresses are never limited.',
      field('Whole site', rate, 'Visitors over the limit get "Too many requests" until the next minute (monitor mode only records them).'),
      h('div', { class: 'field' }, h('span', { class: 'label' }, 'Stricter limits for paths (optional)'), pathLimits.el,
        h('div', { class: 'hint' }, 'For pages that attract brute force, like /login. A path covers everything below it; the most specific path wins. Apps chosen under General add limits for their own login forms.'))),
    card('Floods and visitor checks', 'A short browser check stops most bots without bothering people.',
      field('Flood protection', flood, 'When the whole site gets more requests a second than this, every new visitor is checked for 10 minutes, and longer while the flood lasts. Visitors who already passed aren\u2019t affected. Choose a number well above your busiest real traffic.'),
      h('div', { class: 'option-list' }, checkAll.el))),
  panel('bots',
    card('Crawlers', 'Verified search engines skip visitor checks and the site\u2019s rate limit, so your pages stay in search results.',
      h('div', { class: 'form-row' },
        field('AI crawlers', aiBots, 'GPTBot, ClaudeBot, PerplexityBot, Common Crawl, Bytespider and others that collect pages for AI.'),
        field('SEO crawlers', seoBots, 'AhrefsBot, SemrushBot, Majestic and other SEO tools.')),
      h('div', { class: 'option-list' }, fakeBots.el))),
  panel('access',
    card('Password', 'Keep a staging site or an admin area private.', password.el),
    h('p', { class: 'muted small panel-note' }, 'To block or always allow addresses, countries, networks or user agents, use ', h('a', { class: 'link', href: '#/access' }, 'Access rules'), '.')),
  panel('routing',
    card('Redirects', null,
      field('Redirects (optional)', redirects, lockHint('redirects', 'One per line: from, to and an optional status (301 permanent by default, or 302, 307, 308). End both with /* to carry the rest of the path. Start from with a hostname to redirect only that name.'))),
    card('Cross-site requests (CORS)', null, h('div', { class: 'option-list' }, cors.el))),
  panel('proxy',
    card('Connection to your app', null,
      lbField, hostField, verify.el,
      h('div', { class: 'option-list' }, hcOn.el, hcBody),
      h('div', { class: 'form-row' },
        field('App response timeout', timeout, lockHint('timeout', 'How long to wait for your app to start answering. Visitors get "Website unavailable" after that.')),
        field('Largest upload', maxBody, lockHint('max_body', 'Bigger requests get "Request too large" before they reach your app.')))),
    card('Headers', null,
      field('Security headers', headers, 'Sent to visitors on every page. Basic is safe for every site.'),
      field('Headers sent to your app (optional)', reqHeaders, lockHint('request_headers', 'One per line. "Name: value" sets a header, "-Name" removes one. X-Forwarded-For, X-Real-IP and X-Request-Id are always sent.')),
      field('Headers sent to visitors (optional)', respHeaders, lockHint('response_headers', 'One per line, for example -X-Powered-By to hide what your app runs on.'))),
    card('Responses and logging', 'WebSockets and HTTP/2 work without any setting.',
      h('div', { class: 'option-list' }, compress.el, logReq.el))),
  adding ? h('button', { class: 'btn btn-ghost more-settings', type: 'button', onClick: () => { tabbed(true); } },
    icon('settings', { size: 15 }), 'More settings: rate limits, bots, password, redirects, proxy') : null,
  h('div', { class: 'editor-actions' },
    h('span', { class: 'muted small editor-actions-note' }, editing ? 'Changes apply immediately, without a restart.' : 'HostWall starts inspecting traffic as soon as you save.'),
    h('a', { class: 'btn', href: '#/sites' }, 'Cancel'),
    btn));

  // Warn before leaving with unsaved changes (only a browser close or
  // reload; in-app links are deliberate).
  const onUnload = (e) => { if (dirty) { e.preventDefault(); e.returnValue = ''; } };
  window.addEventListener('beforeunload', onUnload);
  ctx.onDispose(() => window.removeEventListener('beforeunload', onUnload));

  const aside = [h('section', { class: 'card card-pad' }, check.el)];
  if (editing && st.flood_until) {
    const stop = h('button', { class: 'btn btn-sm edit-only', type: 'button' }, 'Stop checking');
    stop.addEventListener('click', () => busy(stop, async () => {
      try {
        await api(`/api/floods/${encodeURIComponent(st.domain)}`, { method: 'DELETE' });
        toast(`${st.domain} no longer checks every visitor`, 'success');
        invalidateSites();
        renderSiteEditor(main, ctx, arg);
      } catch (ex) { reportError(ex); }
    }));
    aside.unshift(h('section', { class: 'card card-pad flood-note', role: 'status' },
      h('strong', null, 'Flood detected'),
      h('p', { class: 'muted small' }, `This site got more than ${num(st.flood_threshold)} requests a second, so every new visitor is checked until ${new Date(st.flood_until).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}. Visitors who passed aren\u2019t affected.`),
      stop));
  }
  if (editing) {
    const stats = st.stats_24h || {};
    const [tone, healthText] = siteHealth(st);
    aside.unshift(h('section', { class: 'card card-pad editor-status' },
      h('div', { class: 'editor-status-head' }, h('span', { class: `dot dot-${tone}`, 'aria-hidden': 'true' }), h('strong', null, healthText)),
      h('dl', { class: 'props' },
        h('div', { class: 'prop' }, h('dt', null, 'Requests (24 h)'), h('dd', { class: 'mono-num' }, num(stats.requests || 0))),
        h('div', { class: 'prop' }, h('dt', null, 'Blocked (24 h)'), h('dd', { class: 'mono-num' }, num(stats.blocked || 0))),
        h('div', { class: 'prop' }, h('dt', null, 'HTTPS'), h('dd', null, ...(st.certs?.length ? certLine(st.certs[0]) : [httpsShort(st)])))),
      h('div', { class: 'editor-links' },
        h('a', { class: 'link small', href: `#/attacks?site=${encodeURIComponent(st.domain)}` }, 'Attacks'),
        h('a', { class: 'link small', href: `#/requests?site=${encodeURIComponent(st.domain)}` }, 'Requests'),
        h('a', { class: 'link small', href: `#/analytics?site=${encodeURIComponent(st.domain)}` }, 'Analytics'))));
    if (st.editable) {
      aside.push(h('section', { class: 'card card-pad danger-zone edit-only' },
        h('h2', null, 'Delete site'),
        h('p', { class: 'muted small' }, 'HostWall stops serving this site immediately. Its attack history is kept.'),
        h('button', { class: 'btn btn-sm btn-danger-soft', type: 'button', onClick: () => removeSite(st, async () => { dirty = false; location.hash = '#/sites'; }) },
          icon('trash', { size: 14 }), 'Delete site')));
    }
  } else {
    aside.push(h('section', { class: 'card card-pad editor-help' },
      h('h2', null, 'Before you start'),
      h('ol', { class: 'editor-steps' },
        h('li', null, 'Point the domain\'s DNS record at this server.'),
        h('li', null, 'Make sure your app is running and answers on the app address.'),
        h('li', null, 'Run the connection check, then save. HTTPS certificates are requested automatically, unless you bring your own.'))));
  }

  clear(main,
    crumbs(adding ? 'Add a site' : st.domain),
    h('div', { class: 'page-head' },
      h('div', null,
        h('h1', null, adding ? 'Add a site' : st.domain),
        h('p', { class: 'page-sub' }, adding ? 'Put HostWall in front of a website. It takes about a minute: everything else has safe defaults you can change later.' : 'Where visitors go, where your app runs, and how it is protected.'))),
    tabbar,
    h('div', { class: 'site-editor' }, lockForm(form), h('aside', { class: 'site-editor-aside' }, ...aside)));
  tabbed(editing);
  syncProxy();
  if (adding) setTimeout(() => domain.focus(), 50);
}
