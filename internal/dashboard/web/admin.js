// Exceptions and Settings pages.
import {
  h, clear, api, num, num1, bytes, duration, fullDate, relTime, toDate, skeleton, empty, errorBox, toast, reportError,
  field, busy, formError, showFormError, confirmDialog, copyButton, openDialog, otpBoxes, passwordInputs, siteNames, badge, lockForm,
} from './lib.js';
import { icon } from './icons.js';
import { certLine } from './sites.js';

// ---------- exceptions ----------

export async function renderExceptions(main, ctx) {
  const body = h('div', { class: 'stack' }, skeleton('table', 5));
  clear(main,
    h('div', { class: 'page-head' },
      h('div', null, h('h1', null, 'Exceptions'),
        h('p', { class: 'page-sub' }, 'Rules you turned off for specific sites, paths or fields. Create them from an attack with "Allow this".'))),
    body);

  async function load() {
    try {
      const data = await api('/api/exceptions');
      if (!ctx.alive) return;
      const list = data.exceptions || [];
      if (!list.length) {
        body.replaceChildren(h('div', { class: 'card' }, empty({ icon: 'exceptions', title: 'No exceptions' },
          'If HostWall blocks something legitimate, open it on the Attacks page and choose "Allow this". Exceptions you create show up here.',
          h('a', { class: 'btn', href: '#/attacks' }, 'Go to Attacks', icon('arrowRight', { size: 14 })))));
        return;
      }
      const bySite = new Map();
      for (const x of list) {
        if (!bySite.has(x.site)) bySite.set(x.site, []);
        bySite.get(x.site).push(x);
      }
      body.replaceChildren(...[...bySite.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([site, items]) =>
        h('section', { class: 'card' },
          h('div', { class: 'card-head' },
            h('div', { class: 'card-title-row' }, icon('sites', { size: 16 }), h('h2', null, site), h('span', { class: 'count-pill mono-num' }, String(items.length)))),
          h('div', { class: 'table-scroll' }, h('table', { class: 'table ex-table' },
            h('thead', null, h('tr', null,
              h('th', { scope: 'col' }, 'Rule'), h('th', { scope: 'col' }, 'Path'), h('th', { scope: 'col' }, 'Field'), h('th', { scope: 'col' }, 'Note'),
              h('th', { scope: 'col' }, 'Created'), h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, 'Actions')))),
            h('tbody', null, items.map((x) => h('tr', null,
              h('td', { 'data-label': 'Rule' }, h('span', { class: 'rule-id mono' }, String(x.rule_id))),
              h('td', { 'data-label': 'Path' }, x.path ? h('span', { class: 'mono wrap' }, x.path) : h('span', { class: 'scope-all' }, 'whole site')),
              h('td', { 'data-label': 'Field' }, x.target ? h('span', { class: 'mono wrap' }, x.target) : h('span', { class: 'scope-all' }, 'all fields')),
              h('td', { 'data-label': 'Note', class: 'wrap' }, x.note || h('span', { class: 'muted' }, '—')),
              h('td', { 'data-label': 'Created', class: 'small' },
                h('time', { datetime: x.created_at, title: fullDate(x.created_at) }, relTime(x.created_at)),
                x.created_by ? h('div', { class: 'muted' }, x.created_by) : null,
                x.event_id ? h('a', { class: 'link', href: `#/attacks/${Number(x.event_id)}` }, 'Source event') : null),
              h('td', { class: 'right' },
                h('button', { class: 'icon-btn icon-btn-sm danger edit-only', type: 'button', 'aria-label': `Delete exception for rule ${x.rule_id}`, title: 'Delete', onClick: () => remove(x) }, icon('trash', { size: 14 })))))))))));
    } catch (err) {
      if (ctx.alive) body.replaceChildren(errorBox(err, load));
    }
  }

  async function remove(x) {
    const ok = await confirmDialog({
      title: 'Delete this exception?',
      text: `Rule ${x.rule_id} will apply again on ${x.site}${x.path ? ` (${x.path})` : ''}. Requests it matched may be blocked.`,
      confirm: 'Delete exception',
    });
    if (!ok) return;
    try {
      await api(`/api/exceptions/${Number(x.id)}`, { method: 'DELETE' });
      toast('Exception deleted', 'success');
      load();
    } catch (err) { reportError(err); }
  }
  await load();
}

// ---------- settings ----------

const SETTINGS_TABS = [
  ['general', 'General', 'System status, listeners, certificates and the request log.'],
  ['security', 'Visitor checks & bans', 'How visitors are checked, and when bad addresses are banned. Turn them on per site on the Sites page.'],
  ['pages', 'Block & error pages', 'What visitors see when HostWall answers instead of your app.'],
  ['alerts', 'Alerts', 'Messages to Slack, Discord, Telegram, ntfy, email or a webhook when something needs you.'],
  ['account', 'Account', 'Your sign-in: password and two-factor sign-in.'],
  ['users', 'Users', 'Who can sign in to this dashboard, and what they can do.'],
];

const ROLES = {
  admin: ['Admin', 'Everything, including managing users'],
  editor: ['Editor', 'Change sites, rules and settings; not users'],
  viewer: ['Viewer', 'Look only; can change their own password and 2FA'],
};
const roleName = (r) => ROLES[r]?.[0] || 'Admin';

export async function renderSettings(main, ctx, { signOut, params }) {
  const info = h('div', { class: 'stack' }, skeleton('lines', 6), skeleton('lines', 4));
  const banner = h('div');
  const panels = {
    general: h('div', { class: 'settings-grid' }, info, h('div', { class: 'stack' }, requestLogCard(ctx))),
    security: h('div', { class: 'settings-2col' }, challengeCard(ctx), bansCard(ctx)),
    pages: h('div', { class: 'stack' }, blockPageCard(ctx), errorPagesCard(ctx)),
    account: h('div', { class: 'settings-2col' },
      h('div', { class: 'stack' },
        h('section', { class: 'card card-pad' },
          h('h2', { class: 'h-sm' }, 'Signed in as'),
          h('div', { class: 'account' },
            h('span', { class: 'avatar avatar-lg', 'aria-hidden': 'true' }, userName(ctx)[0].toUpperCase()),
            h('div', { class: 'account-text' },
              h('div', { class: 'truncate' }, userName(ctx)),
              h('div', { class: 'muted small' }, roleName(ctx.state.user?.role)))),
          h('button', { class: 'btn btn-block', type: 'button', onClick: signOut }, icon('logout', { size: 14 }), 'Sign out')),
        securityCard(ctx)),
      passwordCard()),
    alerts: h('div', { class: 'stack' }, alertsCard(ctx)),
    users: h('div', { class: 'stack' }, usersCard(ctx)),
  };
  let current = SETTINGS_TABS.some(([id]) => id === params?.get('tab')) ? params.get('tab') : 'general';
  const sub = h('p', { class: 'page-sub' });
  const btns = SETTINGS_TABS.map(([id, label]) => h('button', { type: 'button', role: 'tab', class: 'tab', id: `stab-${id}`, 'aria-controls': `spanel-${id}`, onClick: () => show(id, true) }, label));
  const tabbar = h('div', { class: 'tabbar', role: 'tablist', 'aria-label': 'Settings' }, ...btns);
  function show(id, remember) {
    current = id;
    SETTINGS_TABS.forEach(([tid, , text], i) => {
      panels[tid].hidden = tid !== id;
      btns[i].setAttribute('aria-selected', String(tid === id));
      btns[i].tabIndex = tid === id ? 0 : -1;
      if (tid === id) sub.textContent = text;
    });
    if (remember) history.replaceState(null, '', id === 'general' ? '#/settings' : `#/settings?tab=${id}`);
  }
  tabbar.addEventListener('keydown', (e) => {
    const i = SETTINGS_TABS.findIndex(([id]) => id === current);
    const j = e.key === 'ArrowRight' ? i + 1 : e.key === 'ArrowLeft' ? i - 1 : -1;
    if (j < 0 || j >= SETTINGS_TABS.length) return;
    e.preventDefault();
    show(SETTINGS_TABS[j][0], true);
    btns[j].focus();
  });
  SETTINGS_TABS.forEach(([id]) => { panels[id].classList.add('settings-panel'); panels[id].setAttribute('role', 'tabpanel'); panels[id].id = `spanel-${id}`; panels[id].setAttribute('aria-labelledby', `stab-${id}`); });
  clear(main,
    h('div', { class: 'page-head' }, h('div', null, h('h1', null, 'Settings'), sub)),
    banner,
    tabbar,
    ...SETTINGS_TABS.map(([id]) => panels[id]));
  show(current);

  try {
    const sys = await api('/api/system');
    if (!ctx.alive) return;
    if (sys.reload_error) {
      banner.replaceChildren(h('div', { class: 'banner banner-error', role: 'alert' }, icon('xCircle', { size: 18 }), h('div', { class: 'banner-body' },
        h('strong', null, 'The last configuration change failed to apply'),
        h('code', { class: 'mono wrap small' }, sys.reload_error),
        h('span', { class: 'small' }, 'HostWall keeps running with the previous working configuration.'))));
    }
    info.replaceChildren(...systemCards(sys));
  } catch (err) {
    if (ctx.alive) info.replaceChildren(errorBox(err, () => renderSettings(main, ctx, { signOut, params })));
  }
}

function kv(rows) {
  return h('dl', { class: 'props props-grid' }, rows.filter(Boolean).map(([k, v]) => h('div', { class: 'prop' }, h('dt', null, k), h('dd', null, v))));
}

function tile(ic, label, value, sub) {
  return h('div', { class: 'tile' },
    h('span', { class: 'tile-ic' }, icon(ic, { size: 16 })),
    h('div', null, h('div', { class: 'tile-label' }, label), h('div', { class: 'tile-value mono-num' }, value), sub ? h('div', { class: 'tile-sub' }, sub) : null));
}

function systemCards(sys) {
  const started = toDate(sys.started_at);
  const l = sys.listeners || {};
  const httpsOff = !l.https || l.https === 'off';
  const d = sys.defaults || {};
  const certs = sys.certs || [];
  const listener = (name, ic, v) => {
    const on = v && v !== 'off';
    return h('li', { class: 'listener' },
      h('span', { class: 'listener-ic' }, icon(ic, { size: 15 })),
      h('span', { class: 'listener-name' }, name),
      on ? h('span', { class: 'mono listener-addr' }, v) : h('span', { class: 'muted' }, 'off'),
      h('span', { class: `dot ${on ? 'dot-ok' : 'dot-off'}`, role: 'img', 'aria-label': on ? 'on' : 'off' }));
  };
  return [
    h('section', { class: 'card card-pad' },
      h('div', { class: 'card-title-row' }, h('h2', { class: 'h-sm' }, 'System'), h('span', { class: 'badge badge-ok' }, h('span', { class: 'badge-dot' }), 'Running')),
      h('div', { class: 'tiles' },
        tile('logo', 'Version', String(sys.version || '—'), `${sys.go || ''}`),
        tile('clock', 'Uptime', started ? duration(Date.now() - started.getTime()) : '—', started ? `since ${fullDate(started)}` : ''),
        tile('cpu', 'Memory', `${num1(sys.memory_mb)} MB`, sys.os || ''),
        tile('database', 'Database', bytes(sys.database_size), `WAF compiled in ${num(sys.waf_build_ms)} ms`)),
      kv([
        ['Last reload', toDate(sys.last_reload) ? h('span', { title: fullDate(sys.last_reload) }, relTime(sys.last_reload)) : 'never'],
        ['Config file', h('span', { class: 'path-row' }, h('span', { class: 'mono wrap' }, sys.config_path || '—'), sys.config_path ? copyButton(sys.config_path, 'Copy path', { cls: 'icon-btn icon-btn-sm' }) : null)],
        ['Data directory', h('span', { class: 'path-row' }, h('span', { class: 'mono wrap' }, sys.data_dir || '—'), sys.data_dir ? copyButton(sys.data_dir, 'Copy path', { cls: 'icon-btn icon-btn-sm' }) : null)],
      ])),
    h('section', { class: 'card card-pad' },
      h('h2', { class: 'h-sm' }, 'Listeners'),
      h('ul', { class: 'listeners' },
        listener('HTTP', 'globe', l.http), listener('HTTPS', 'lock', l.https), listener('Dashboard', 'overview', l.dashboard), listener('Metrics', 'activity', l.metrics)),
      h('h3', { class: 'eyebrow mt' }, 'Defaults for new sites'),
      kv([
        ['Mode', d.mode || '—'], ['Paranoia', String(d.paranoia || '—')], ['If inspection fails', d.fail || '—'], ['Security headers', d.headers || '—'],
        ['Trusted proxies', (sys.trusted_proxies || []).length ? h('span', { class: 'mono wrap' }, sys.trusted_proxies.join(', ')) : 'none'],
      ])),
    h('section', { class: 'card' },
      h('div', { class: 'card-head' }, h('div', null, h('h2', null, 'Certificates'), h('p', { class: 'card-sub' }, httpsOff ? 'HTTPS is turned off on this server' : "Let's Encrypt and your own certificates"))),
      certs.length
        ? h('div', { class: 'table-scroll' }, h('table', { class: 'table' },
          h('thead', null, h('tr', null, h('th', { scope: 'col' }, 'Domain'), h('th', { scope: 'col' }, 'Issuer'), h('th', { scope: 'col' }, 'Updated'))),
          h('tbody', null, certs.map((c) => h('tr', null,
            h('td', null, certLine(c)),
            h('td', { class: 'small' }, c.issuer || '—'),
            h('td', { class: 'small' }, toDate(c.updated) ? h('span', { title: fullDate(c.updated) }, relTime(c.updated)) : '—'))))))
        : httpsOff
          ? empty({ icon: 'unlock', title: 'HTTPS is off' }, 'The HTTPS listener is turned off (server.https: off in the config file), so sites are served over plain HTTP and no certificates are used. Set server.https to an address such as ":443" and restart to turn it on.')
          : empty({ icon: 'lock', title: 'No certificates yet' }, 'Automatic HTTPS starts once a site with HTTPS on is reachable at its domain.')),
  ];
}

const RETENTION = [1, 3, 7, 14, 30, 90];

/** requestLogCard turns the request log on or off and sets how long it is kept. */
function requestLogCard(ctx) {
  const card = h('section', { class: 'card card-pad form' }, h('h2', { class: 'h-sm' }, 'Request log'), skeleton('lines', 3));
  const render = (st) => {
    const err = formError();
    const on = h('input', { type: 'checkbox', role: 'switch', class: 'switch', checked: st.enabled });
    const days = h('select', { class: 'select' }, [...new Set([...RETENTION, st.days])].sort((a, b) => a - b)
      .map((d) => h('option', { value: String(d), selected: d === st.days }, d === 1 ? '1 day' : `${d} days`)));
    const save = h('button', { class: 'btn btn-primary', type: 'button' }, 'Save');
    const reset = st.source === 'dashboard'
      ? h('button', { class: 'btn btn-ghost', type: 'button' }, 'Use config file')
      : null;
    const sync = () => { days.disabled = !on.checked; };
    on.addEventListener('change', sync);
    sync();
    save.addEventListener('click', () => busy(save, async () => {
      showFormError(err, null);
      try {
        await api('/api/settings/request-log', { method: 'PUT', body: { enabled: on.checked, days: Number(days.value) } });
        toast(on.checked ? `Request log on, kept for ${days.value} ${days.value === '1' ? 'day' : 'days'}` : 'Request log off', 'success');
        load();
      } catch (ex) { showFormError(err, ex); }
    }));
    reset?.addEventListener('click', () => busy(reset, async () => {
      try {
        await api('/api/settings/request-log', { method: 'DELETE' });
        toast('Request log now follows the config file', 'success');
        load();
      } catch (ex) { showFormError(err, ex); }
    }));
    card.replaceChildren(
      h('div', { class: 'card-title-row' }, h('h2', { class: 'h-sm' }, 'Request log'),
        st.enabled ? h('span', { class: 'badge badge-ok' }, h('span', { class: 'badge-dot' }), 'On') : h('span', { class: 'badge badge-off' }, 'Off')),
      err,
      h('label', { class: 'switch-row' }, on, h('span', null, h('strong', null, 'Log every request'),
        h('span', { class: 'muted small' }, 'Record all traffic for the ', h('a', { class: 'link', href: '#/requests' }, 'Requests'), ' page. Attacks are always logged.'))),
      field('Keep requests for', days, `Older entries are deleted. At most ${num(st.max_rows)} requests are kept.`),
      h('p', { class: 'muted small' }, st.source === 'dashboard' ? 'Set here; this overrides the config file.' : 'From the config file (request_log, request_log_days).'),
      h('div', { class: 'form-actions' }, reset, save));
    lockForm(card);
  };
  async function load() {
    try {
      const st = await api('/api/settings/request-log');
      if (ctx.alive) render(st);
    } catch (err) {
      if (ctx.alive) card.replaceChildren(h('h2', { class: 'h-sm' }, 'Request log'), errorBox(err, load));
    }
  }
  load();
  return card;
}

const PROVIDERS = [['pow', 'Built in (no account needed)'], ['turnstile', 'Cloudflare Turnstile'], ['hcaptcha', 'hCaptcha']];
const PROVIDER_NAME = { pow: 'Built in', turnstile: 'Turnstile', hcaptcha: 'hCaptcha' };
const DIFFICULTY = [[14, 'Light (a blink)'], [16, 'Quick (under a second)'], [18, 'Normal (about a second on a phone)'], [20, 'Strong (a few seconds)'], [22, 'Very strong (slow on phones)']];
const VALID_FOR = [['30m', '30 minutes'], ['1h', '1 hour'], ['6h', '6 hours'], ['24h', '1 day'], ['168h', '7 days']];

/**
 * challengeCard sets how visitors are checked when a site checks every
 * visitor or an access rule asks for a check.
 */
function challengeCard(ctx) {
  const title = 'Visitor check';
  const card = h('section', { class: 'card card-pad form', id: 'challenge' }, h('h2', { class: 'h-sm' }, title), skeleton('lines', 4));
  const opts = (list, value) => (list.some(([v]) => String(v) === String(value)) ? list : [...list, [value, String(value)]])
    .map(([v, label]) => h('option', { value: String(v), selected: String(v) === String(value) }, label));
  const render = (st) => {
    const err = formError();
    const provider = h('select', { class: 'select' }, opts(PROVIDERS, st.provider));
    const difficulty = h('select', { class: 'select' }, opts(DIFFICULTY, st.difficulty));
    const validFor = h('select', { class: 'select' }, opts(VALID_FOR, st.valid_for));
    const siteKey = h('input', { type: 'text', value: st.site_key || '', spellcheck: 'false', autocomplete: 'off', class: 'mono' });
    const secret = h('input', { type: 'password', value: '', autocomplete: 'new-password', class: 'mono' });
    const diffField = field('Difficulty', difficulty, 'How much work the browser does. Harder checks cost bots more but take longer on old phones.');
    const keyFields = h('div', { class: 'form' },
      field('Site key', siteKey),
      field('Secret key', secret, 'Leave empty to keep the saved key.'));
    const providerHint = h('div', { class: 'hint' });
    const sync = () => {
      const pow = provider.value === 'pow';
      diffField.hidden = !pow;
      keyFields.hidden = pow;
      secret.placeholder = st.secret_set && provider.value === st.provider ? 'Saved' : 'Paste the secret key';
      providerHint.textContent = pow
        ? 'The browser solves a small puzzle by itself. Visitors don’t click anything, and nothing is sent to another company.'
        : provider.value === 'turnstile'
          ? 'Create a widget in the Cloudflare dashboard (Turnstile) for your domains and paste its keys.'
          : 'Add your sites in the hCaptcha dashboard and paste the site key and your account secret.';
    };
    provider.addEventListener('change', sync);
    sync();
    const save = h('button', { class: 'btn btn-primary', type: 'button' }, 'Save');
    const reset = st.source === 'dashboard' ? h('button', { class: 'btn btn-ghost', type: 'button' }, 'Use config file') : null;
    save.addEventListener('click', () => busy(save, async () => {
      showFormError(err, null);
      try {
        await api('/api/settings/challenge', { method: 'PUT', body: {
          provider: provider.value, difficulty: Number(difficulty.value), valid_for: validFor.value,
          site_key: siteKey.value.trim(), secret_key: secret.value.trim(),
        } });
        toast('Visitor check saved', 'success');
        load();
      } catch (ex) { showFormError(err, ex); }
    }));
    reset?.addEventListener('click', () => busy(reset, async () => {
      try {
        await api('/api/settings/challenge', { method: 'DELETE' });
        toast('Visitor check now follows the config file', 'success');
        load();
      } catch (ex) { showFormError(err, ex); }
    }));
    card.replaceChildren(
      h('div', { class: 'card-title-row' }, h('h2', { class: 'h-sm' }, title), h('span', { class: 'badge badge-check' }, PROVIDER_NAME[st.provider] || st.provider)),
      h('p', { class: 'muted small' }, 'Used by sites that check every visitor and by ', h('a', { class: 'link', href: '#/access' }, 'access rules'),
        ' that check visitors. Visitors who pass aren’t asked again for a while.'),
      err,
      field('Kind of check', provider), providerHint,
      diffField, keyFields,
      field('Visitors who pass are trusted for', validFor),
      h('p', { class: 'muted small' }, st.source === 'dashboard' ? 'Set here; this overrides the config file.' : 'From the config file (challenge).'),
      h('div', { class: 'form-actions' }, reset, save));
    lockForm(card);
  };
  async function load() {
    try {
      const st = await api('/api/settings/challenge');
      if (ctx.alive) render(st);
    } catch (err) {
      if (ctx.alive) card.replaceChildren(h('h2', { class: 'h-sm' }, title), errorBox(err, load));
    }
  }
  load();
  return card;
}

const BAN_ATTACKS = [[0, 'Off'], [5, '5 attacks'], [10, '10 attacks'], [20, '20 attacks'], [50, '50 attacks'], [100, '100 attacks']];
const BAN_NOT_FOUND = [[0, 'Off'], [30, '30 not found'], [50, '50 not found'], [100, '100 not found'], [300, '300 not found']];
const BAN_WINDOW = [['1m', '1 minute'], ['5m', '5 minutes'], ['10m', '10 minutes'], ['30m', '30 minutes'], ['1h', '1 hour']];
const BAN_DURATION = [['10m', '10 minutes'], ['1h', '1 hour'], ['6h', '6 hours'], ['24h', '24 hours'], ['168h', '7 days']];

/**
 * bansCard sets when HostWall bans an address by itself: after many
 * blocked attacks or many "not found" answers within a time window.
 */
function bansCard(ctx) {
  const title = 'Automatic bans';
  const card = h('section', { class: 'card card-pad form', id: 'bans' }, h('h2', { class: 'h-sm' }, title), skeleton('lines', 4));
  const opts = (list, value) => (list.some(([v]) => String(v) === String(value)) ? list : [...list, [value, String(value)]])
    .map(([v, label]) => h('option', { value: String(v), selected: String(v) === String(value) }, label));
  const render = (st) => {
    const err = formError();
    const attacks = h('select', { class: 'select' }, opts(BAN_ATTACKS, st.attacks));
    const notFound = h('select', { class: 'select' }, opts(BAN_NOT_FOUND, st.not_found));
    const windowSel = h('select', { class: 'select' }, opts(BAN_WINDOW, st.window));
    const duration = h('select', { class: 'select' }, opts(BAN_DURATION, st.duration));
    const on = st.attacks > 0 || st.not_found > 0;
    const save = h('button', { class: 'btn btn-primary', type: 'button' }, 'Save');
    const reset = st.source === 'dashboard' ? h('button', { class: 'btn btn-ghost', type: 'button' }, 'Use config file') : null;
    save.addEventListener('click', () => busy(save, async () => {
      showFormError(err, null);
      try {
        await api('/api/settings/bans', { method: 'PUT', body: {
          attacks: Number(attacks.value), not_found: Number(notFound.value), window: windowSel.value, duration: duration.value,
        } });
        toast('Automatic bans saved', 'success');
        load();
      } catch (ex) { showFormError(err, ex); }
    }));
    reset?.addEventListener('click', () => busy(reset, async () => {
      try {
        await api('/api/settings/bans', { method: 'DELETE' });
        toast('Automatic bans now follow the config file', 'success');
        load();
      } catch (ex) { showFormError(err, ex); }
    }));
    card.replaceChildren(
      h('div', { class: 'card-title-row' }, h('h2', { class: 'h-sm' }, title), on ? badge('ok', 'On', true) : badge('off', 'Off', true)),
      h('p', { class: 'muted small' }, 'An address that goes over a limit is blocked on every site for a while. Bans appear on the ',
        h('a', { class: 'link', href: '#/access' }, 'Access rules'), ' page, where you can remove one early, and on the Activity page. Only sites in block mode count; verified search engines and always-allowed addresses are never banned.'),
      err,
      h('div', { class: 'form-row' },
        field('Ban after', attacks, 'Requests blocked as attacks.'),
        field('Or after', notFound, 'Pages not found: scanners probing for files get many.')),
      h('div', { class: 'form-row' },
        field('Within', windowSel),
        field('Ban for', duration)),
      h('p', { class: 'muted small' }, st.source === 'dashboard' ? 'Set here; this overrides the config file.' : 'From the config file (bans).'),
      h('div', { class: 'form-actions' }, reset, save));
    lockForm(card);
  };
  async function load() {
    try {
      const st = await api('/api/settings/bans');
      if (ctx.alive) render(st);
    } catch (err) {
      if (ctx.alive) card.replaceChildren(h('h2', { class: 'h-sm' }, title), errorBox(err, load));
    }
  }
  load();
  return card;
}

/**
 * blockPageCard edits the text of the page blocked visitors see, for all
 * sites or one site, with a live preview. Empty fields fall back to the
 * all-sites text, then to the built-in text.
 */
function blockPageCard(ctx) {
  const card = h('section', { class: 'card card-pad', id: 'block-page' }, h('h2', { class: 'h-sm' }, 'Block page'), skeleton('lines', 4));
  let scope = '';
  const render = (pages, defaults, names) => {
    const err = formError();
    const stored = () => pages[scope] || {};
    const inherited = () => {
      const all = scope ? (pages[''] || {}) : {};
      return { title: all.title || defaults.title, message: all.message || defaults.message, contact: all.contact || '' };
    };
    const siteSel = h('select', { class: 'select' },
      h('option', { value: '' }, pages[''] ? 'All sites (customised)' : 'All sites'),
      names.map((n) => h('option', { value: n, selected: n === scope }, pages[n] ? `${n} (customised)` : n)));
    const title = h('input', { type: 'text', maxlength: '80' });
    const message = h('textarea', { rows: '4', maxlength: '600' });
    const contact = h('input', { type: 'text', maxlength: '200', spellcheck: 'false', autocomplete: 'off' });
    const save = h('button', { class: 'btn btn-primary', type: 'submit' }, 'Save');
    const reset = h('button', { class: 'btn btn-ghost', type: 'button' }, 'Use default text');
    const pvTitle = h('h3');
    const pvMsg = h('p');
    const pvContact = h('p');
    const pvHost = h('span');
    const scopeNote = h('p', { class: 'muted small' });
    const preview = () => {
      const inh = inherited();
      pvTitle.textContent = title.value.trim() || inh.title;
      pvMsg.textContent = message.value.trim() || inh.message;
      const c = contact.value.trim() || inh.contact;
      pvContact.replaceChildren(...(c ? ['Think this is a mistake? ', h('a', { href: '#/settings', onClick: (e) => e.preventDefault() }, c)] : []));
      pvContact.hidden = !c;
      pvHost.textContent = `https://${scope || names[0] || 'example.com'}/…`;
    };
    const fill = () => {
      const s = stored();
      const inh = inherited();
      title.value = s.title || '';
      message.value = s.message || '';
      contact.value = s.contact || '';
      title.placeholder = inh.title;
      message.placeholder = inh.message;
      contact.placeholder = inh.contact || 'security@example.com or https://example.com/contact';
      reset.hidden = !pages[scope];
      scopeNote.textContent = scope
        ? `Only for ${scope}. Empty fields use the all-sites text.`
        : 'Used by every site that has no text of its own. Empty fields use the built-in text.';
      showFormError(err, null);
      preview();
    };
    for (const el of [title, message, contact]) el.addEventListener('input', preview);
    siteSel.addEventListener('change', () => { scope = siteSel.value; fill(); });
    const put = (btn, body, msg) => busy(btn, async () => {
      showFormError(err, null);
      try {
        await api('/api/settings/block-page', { method: 'PUT', body: { site: scope, ...body } });
        toast(msg, 'success');
        load();
      } catch (ex) { showFormError(err, ex); }
    });
    reset.addEventListener('click', async () => {
      const ok = await confirmDialog({
        title: 'Use the default text?',
        text: scope ? `${scope} will show the all-sites block page again.` : 'Sites without their own text will show the built-in block page.',
        confirm: 'Use default text',
      });
      if (ok) put(reset, {}, 'Block page text reset');
    });
    const form = h('form', {
      class: 'form',
      onSubmit: (e) => {
        e.preventDefault();
        const body = { title: title.value.trim(), message: message.value.trim(), contact: contact.value.trim() };
        if (!body.title && !body.message && !body.contact) {
          if (!pages[scope]) return showFormError(err, 'Enter a title, message or contact first.');
          return put(save, {}, 'Block page text reset');
        }
        put(save, body, scope ? `Block page saved for ${scope}` : 'Block page saved');
      },
    },
    field('Applies to', siteSel),
    scopeNote,
    field('Title', title),
    field('Message', message),
    field('Contact (optional)', contact, 'An email address or a link to a contact page, shown as "Think this is a mistake?".'),
    err,
    h('div', { class: 'form-actions' }, reset, save));
    card.replaceChildren(
      h('div', { class: 'card-title-row' }, h('h2', { class: 'h-sm' }, 'Block page'),
        Object.keys(pages).length ? h('span', { class: 'badge badge-ok' }, h('span', { class: 'badge-dot' }), 'Customised') : h('span', { class: 'badge badge-off' }, 'Default')),
      h('p', { class: 'muted small' }, 'What visitors see when a request is blocked, by an attack rule or by your ',
        h('a', { class: 'link', href: '#/access' }, 'access rules'), '. Every block page also shows a reference you can search for on the Attacks page.'),
      h('div', { class: 'bp-grid' },
        form,
        h('div', null,
          h('div', { class: 'eyebrow bp-label' }, 'Preview'),
          h('div', { class: 'bp-preview', role: 'img', 'aria-label': 'Preview of the block page' },
            h('div', { class: 'bp-bar' }, h('i'), h('i'), h('i'), pvHost),
            h('div', { class: 'bp-page' },
              h('div', { class: 'bp-card' }, pvTitle, pvMsg, pvContact,
                h('p', null, 'If you need help, give the site owner this reference: ', h('code', null, 'a1b2c3d4e5f6')),
                h('footer', null, 'Protected by HostWall')))))));
    fill();
    lockForm(card);
  };
  async function load() {
    try {
      const [data, names] = await Promise.all([api('/api/settings/block-page'), siteNames(true).catch(() => [])]);
      if (!ctx.alive) return;
      if (scope && !names.includes(scope)) scope = '';
      render(data.pages || {}, data.defaults || {}, names);
    } catch (err) {
      if (ctx.alive) card.replaceChildren(h('h2', { class: 'h-sm' }, 'Block page'), errorBox(err, load));
    }
  }
  load();
  return card;
}

/**
 * errorPagesCard replaces HostWall's own pages (blocked, too many
 * requests, website unavailable, ...) with your HTML, for all sites or
 * one site, with a preview in a sandboxed frame (no scripts).
 */
function errorPagesCard(ctx) {
  const card = h('section', { class: 'card card-pad', id: 'error-pages' }, h('h2', { class: 'h-sm' }, 'Error pages'), skeleton('lines', 4));
  let scope = '';
  let kind = 'blocked';
  const render = (data, names) => {
    const pages = data.pages || {};
    const files = data.files || {};
    const kinds = data.kinds || [];
    const err = formError();
    const siteSel = h('select', { class: 'select' },
      h('option', { value: '' }, 'All sites'),
      names.map((n) => h('option', { value: n, selected: n === scope }, n)));
    const kindSel = h('select', { class: 'select' }, kinds.map((k) => h('option', { value: k.kind, selected: k.kind === kind }, `${k.label} (${k.status})`)));
    const html = h('textarea', { rows: '12', class: 'mono ep-html', spellcheck: 'false', id: 'ep-html', 'aria-describedby': 'ep-html-hint', placeholder: '<!DOCTYPE html>\n<html>\n<head><title>Back soon</title></head>\n<body>\n  <h1>We’ll be right back</h1>\n  <p>Reference: {{request_id}}</p>\n</body>\n</html>' });
    const fromFile = h('input', { type: 'file', accept: '.html,.htm,text/html', hidden: true });
    fromFile.addEventListener('change', async () => {
      const f = fromFile.files?.[0];
      if (!f) return;
      if (f.size > 256 * 1024) { toast('Keep the page under 256 KB', 'error'); return; }
      html.value = await f.text();
      fromFile.value = '';
      preview();
    });
    const barHost = h('span');
    const frame = h('iframe', { class: 'ep-frame', sandbox: '', title: 'Preview of the page', referrerpolicy: 'no-referrer' });
    const kindNote = h('p', { class: 'muted small' });
    const status = h('p', { class: 'small' });
    const save = h('button', { class: 'btn btn-primary', type: 'submit' }, 'Save');
    const reset = h('button', { class: 'btn btn-ghost', type: 'button' }, 'Use the built-in page');
    const info = () => kinds.find((k) => k.kind === kind) || {};
    const preview = () => {
      const k = info();
      frame.srcdoc = html.value.trim()
        ? html.value.replaceAll('{{request_id}}', 'a1b2c3d4e5f6').replaceAll('{{status}}', String(k.status || ''))
        : '<!DOCTYPE html><p style="font:14px system-ui;color:#5d6470;padding:16px">The built-in page is used. Paste your HTML to see it here.</p>';
    };
    const fill = () => {
      const k = info();
      html.value = pages[scope]?.[kind] || '';
      barHost.textContent = `https://${scope || names[0] || 'example.com'}/…`;
      kindNote.textContent = k.text || '';
      const file = scope ? files[scope]?.[kind] : '';
      const all = !scope ? '' : pages['']?.[kind] ? 'the all-sites page from here' : '';
      const used = pages[scope]?.[kind] ? 'this page'
        : file ? `${file} from the config file` : all || 'the built-in page';
      status.replaceChildren(h('span', { class: 'muted' }, scope ? `${scope} shows ` : 'Sites without their own page show '), h('strong', null, used), h('span', { class: 'muted' }, '.'));
      reset.hidden = !pages[scope]?.[kind];
      showFormError(err, null);
      preview();
    };
    html.addEventListener('input', preview);
    siteSel.addEventListener('change', () => { scope = siteSel.value; fill(); });
    kindSel.addEventListener('change', () => { kind = kindSel.value; fill(); });
    const put = (btn, body, msg) => busy(btn, async () => {
      showFormError(err, null);
      try {
        await api('/api/settings/error-pages', { method: 'PUT', body: { site: scope, kind, ...body } });
        toast(msg, 'success');
        load();
      } catch (ex) { showFormError(err, ex); }
    });
    reset.addEventListener('click', async () => {
      const ok = await confirmDialog({ title: 'Use the built-in page?', text: 'Your HTML for this page is removed.', confirm: 'Use built-in page' });
      if (ok) put(reset, { html: '' }, 'Back to the built-in page');
    });
    const form = h('form', {
      class: 'form',
      onSubmit: (e) => {
        e.preventDefault();
        if (!html.value.trim()) return showFormError(err, 'Paste your HTML first, or use the built-in page.');
        put(save, { html: html.value }, 'Error page saved');
      },
    },
    h('div', { class: 'form-row' }, field('Applies to', siteSel), field('Page', kindSel)),
    kindNote,
    h('div', { class: 'field' },
      h('div', { class: 'cert-label' }, h('label', { class: 'label', for: 'ep-html' }, 'Your HTML'),
        h('span', null, fromFile, h('button', { type: 'button', class: 'btn btn-sm', onClick: () => fromFile.click() }, icon('upload', { size: 14 }), 'Choose file'))),
      html,
      h('div', { class: 'hint', id: 'ep-html-hint' }, 'A whole page, up to 256 KB. {{request_id}} is replaced by the reference visitors can give you, {{status}} by the status code. Put styles and images inline: the page is shown when the request doesn’t reach your app. API clients asking for JSON still get JSON.')),
    status,
    err,
    h('div', { class: 'form-actions' }, reset, save));
    const custom = Object.values(pages).reduce((n, p) => n + Object.keys(p).length, 0) + Object.values(files).reduce((n, p) => n + Object.keys(p).length, 0);
    card.replaceChildren(
      h('div', { class: 'card-title-row' }, h('h2', { class: 'h-sm' }, 'Error pages'),
        custom ? h('span', { class: 'badge badge-ok' }, h('span', { class: 'badge-dot' }), `${custom} customised`) : h('span', { class: 'badge badge-off' }, 'Built-in')),
      h('p', { class: 'muted small' }, 'Replace HostWall’s own pages with yours, to match your site. The most specific page wins: one for the site, then one from the config file, then one for all sites. Your HTML replaces the block page text above.'),
      h('div', { class: 'bp-grid' },
        form,
        h('div', null,
          h('div', { class: 'eyebrow bp-label' }, 'Preview'),
          h('div', { class: 'bp-preview' }, h('div', { class: 'bp-bar' }, h('i'), h('i'), h('i'), barHost), frame))));
    fill();
    lockForm(card);
  };
  async function load() {
    try {
      const [data, names] = await Promise.all([api('/api/settings/error-pages'), siteNames(true).catch(() => [])]);
      if (!ctx.alive) return;
      if (scope && !names.includes(scope)) scope = '';
      render(data, names);
    } catch (err) {
      if (ctx.alive) card.replaceChildren(h('h2', { class: 'h-sm' }, 'Error pages'), errorBox(err, load));
    }
  }
  load();
  return card;
}

function passwordCard() {
  const err = formError();
  const cur = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  const pw = passwordInputs();
  const btn = h('button', { class: 'btn btn-primary', type: 'submit' }, 'Change password');
  const form = h('form', {
    class: 'card card-pad form',
    onSubmit: (e) => {
      e.preventDefault();
      showFormError(err, null);
      const bad = pw.check();
      if (bad) return showFormError(err, bad);
      busy(btn, async () => {
        try {
          await api('/api/account/password', { method: 'POST', body: { current: cur.value, new: pw.next.value } });
          form.reset();
          toast('Password changed. Other sessions were signed out.', 'success');
        } catch (ex) { showFormError(err, ex); }
      });
    },
  },
  h('h2', { class: 'h-sm' }, 'Change password'),
  err,
  field('Current password', cur),
  pw.fields,
  h('div', { class: 'form-actions' }, btn));
  return form;
}

const userName = (ctx) => ctx.state.user?.username || ctx.state.user?.email || 'admin';

// ---------- two-factor sign-in ----------

function securityCard(ctx) {
  const card = h('section', { class: 'card card-pad security', id: 'security', 'aria-labelledby': 'sec-title' });
  const draw = () => {
    const on = !!ctx.state.user?.totp_enabled;
    card.replaceChildren(
      h('div', { class: 'card-title-row' },
        h('h2', { class: 'h-sm', id: 'sec-title' }, 'Two-factor sign-in'),
        on ? h('span', { class: 'badge badge-ok' }, h('span', { class: 'badge-dot' }), 'On') : h('span', { class: 'badge badge-monitor' }, h('span', { class: 'badge-dot' }), 'Off')),
      h('div', { class: 'sec-row' },
        h('span', { class: `sec-ic ${on ? 'sec-on' : 'sec-off'}` }, icon(on ? 'checkCircle' : 'lock', { size: 18 })),
        h('p', { class: 'muted small' }, on
          ? 'Signing in needs your password and a 6-digit code from your authenticator app.'
          : 'Add a 6-digit code from an authenticator app to every sign-in. Strongly recommended for a dashboard that controls your firewall.')),
      on
        ? h('button', { class: 'btn btn-block', type: 'button', onClick: () => disable2fa(ctx, draw) }, 'Turn off')
        : h('button', { class: 'btn btn-primary btn-block', type: 'button', onClick: () => enable2fa(ctx, draw) }, icon('shield', { size: 14 }), 'Turn on two-factor sign-in'));
  };
  draw();
  return card;
}

/** enable2fa runs the turn-on flow: QR, grouped secret, code. */
export async function enable2fa(ctx, done) {
  let setup;
  try {
    setup = await api('/api/account/2fa/setup', { method: 'POST', body: {} });
  } catch (err) { reportError(err); return; }
  const secret = String(setup.secret || '');
  const groups = secret.match(/.{1,4}/g) || [];
  openDialog('Turn on two-factor sign-in', (close) => {
    const err = formError();
    const btn = h('button', { class: 'btn btn-primary', type: 'submit' }, icon('check', { size: 16 }), 'Verify and turn on');
    const code = otpBoxes(() => form.requestSubmit(), '6-digit code from the app');
    const qr = typeof setup.qr === 'string' && setup.qr.startsWith('data:image/png;base64,')
      ? h('img', { class: 'qr', src: setup.qr, width: '168', height: '168', alt: 'QR code for your authenticator app' })
      : h('div', { class: 'qr qr-missing' }, 'QR code unavailable');
    const form = h('form', {
      class: 'form',
      onSubmit: (e) => {
        e.preventDefault();
        showFormError(err, null);
        if (code.value().length !== 6) { showFormError(err, new Error('Enter the 6-digit code from your authenticator app.')); return; }
        busy(btn, async () => {
          try {
            await api('/api/account/2fa/enable', { method: 'POST', body: { code: code.value() } });
            if (ctx.state.user) ctx.state.user.totp_enabled = true;
            toast('Two-factor sign-in is on', 'success');
            close();
            done?.();
            document.dispatchEvent(new CustomEvent('hw:user-changed'));
          } catch (ex) { showFormError(err, ex); code.clear(); code.shake(); code.focus(); }
        });
      },
    },
    h('div', { class: 'tfa' },
      h('div', { class: 'qr-frame' }, qr),
      h('div', { class: 'tfa-side' },
        h('ol', { class: 'tfa-steps' },
          h('li', null, 'Open your authenticator app (1Password, Bitwarden, Google Authenticator, Authy…).'),
          h('li', null, 'Scan the QR code, or type the setup key.'),
          h('li', null, 'Enter the 6-digit code it shows.')),
        h('div', { class: 'secret-box' },
          h('div', { class: 'secret-head' }, h('span', { class: 'eyebrow' }, 'Setup key'), copyButton(secret, 'Copy key', { withText: true, cls: 'btn btn-xs' })),
          h('code', { class: 'secret', 'aria-label': `Setup key: ${groups.join(' ')}` }, groups.map((g) => h('span', { class: 'secret-group' }, g)))))),
    err,
    h('div', { class: 'field' }, h('div', { class: 'label' }, '6-digit code from the app'), code.el),
    h('div', { class: 'form-actions' }, h('button', { class: 'btn', type: 'button', onClick: close }, 'Cancel'), btn));
    setTimeout(() => code.focus(), 50);
    return form;
  }, { wide: true, iconName: 'shield', description: 'Every sign-in will need your password and a code from your phone.' });
}

function disable2fa(ctx, done) {
  openDialog('Turn off two-factor sign-in?', (close) => {
    const err = formError();
    const pass = h('input', { type: 'password', autocomplete: 'current-password', required: true });
    const code = otpBoxes(null, 'Current 6-digit code');
    const btn = h('button', { class: 'btn btn-danger', type: 'submit' }, 'Turn off');
    return h('form', {
      class: 'form',
      onSubmit: (e) => {
        e.preventDefault();
        showFormError(err, null);
        busy(btn, async () => {
          try {
            await api('/api/account/2fa/disable', { method: 'POST', body: { password: pass.value, code: code.value() } });
            if (ctx.state.user) ctx.state.user.totp_enabled = false;
            toast('Two-factor sign-in is off', 'info');
            close();
            done?.();
            document.dispatchEvent(new CustomEvent('hw:user-changed'));
          } catch (ex) { showFormError(err, ex); }
        });
      },
    },
    h('p', { class: 'muted small' }, 'Signing in will only need your password. Confirm with your password and a current code.'),
    err,
    field('Password', pass),
    h('div', { class: 'field' }, h('div', { class: 'label' }, 'Authentication code'), code.el),
    h('div', { class: 'form-actions' }, h('button', { class: 'btn', type: 'button', onClick: close }, 'Cancel'), btn));
  }, { iconName: 'unlock' });
}

// ---------- users ----------

/** usersCard lists dashboard users; admins add users, change roles, reset passwords and remove users. */
function usersCard(ctx) {
  const card = h('section', { class: 'card card-pad' });
  const isAdmin = (ctx.state.user?.role || 'admin') === 'admin';
  const roleHelp = h('ul', { class: 'muted small' },
    Object.values(ROLES).map(([name, text]) => h('li', null, h('strong', null, name), `: ${text}`)));
  if (!isAdmin) {
    clear(card, h('h2', { class: 'h-sm' }, 'Users'),
      h('p', { class: 'small' }, `You are signed in as ${roleName(ctx.state.user?.role).toLowerCase()}. Only admins can add or change users.`), roleHelp);
    return card;
  }

  // Shows a new first password once, with a copy button.
  const showPassword = (title, name, pw) => openDialog(title, (close) => [
    h('p', { class: 'small' }, `Give ${name} this password. They must choose their own the first time they sign in. It isn’t shown again.`),
    h('div', { class: 'secret-row' }, h('code', { class: 'mono' }, pw), copyButton(() => pw, 'Copy password')),
    h('div', { class: 'form-actions' }, h('button', { class: 'btn btn-primary', type: 'button', onClick: close }, 'Done')),
  ], { iconName: 'key' });

  async function load() {
    let users;
    try {
      users = (await api('/api/users')).users;
    } catch (err) {
      clear(card, errorBox(err));
      return;
    }
    if (!ctx.alive) return;
    const rows = users.map((u) => {
      const sel = h('select', { class: 'select select-sm', 'aria-label': `Role of ${u.username}` },
        Object.entries(ROLES).map(([id, [name]]) => h('option', { value: id, selected: id === u.role }, name)));
      sel.addEventListener('change', async () => {
        try {
          await api(`/api/users/${u.id}`, { method: 'PUT', body: { role: sel.value } });
          toast(`${u.username} is now ${roleName(sel.value).toLowerCase()}`, 'success');
        } catch (err) { reportError(err); }
        load();
      });
      const reset = h('button', { class: 'btn btn-sm', type: 'button', disabled: u.you, title: u.you ? 'Change your own password under Account' : null }, 'New password');
      reset.addEventListener('click', async () => {
        if (!await confirmDialog({ title: `New password for ${u.username}?`, text: 'Their current password and two-factor sign-in stop working, and they are signed out everywhere.', confirm: 'Make new password' })) return;
        try {
          const r = await api(`/api/users/${u.id}/reset`, { method: 'POST', body: {} });
          showPassword('New password', r.username, r.password);
        } catch (err) { reportError(err); }
        load();
      });
      const del = h('button', { class: 'btn btn-sm btn-ghost', type: 'button', disabled: u.you, 'aria-label': `Remove ${u.username}` }, icon('trash', { size: 14 }));
      del.addEventListener('click', async () => {
        if (!await confirmDialog({ title: `Remove ${u.username}?`, text: 'They are signed out and can no longer sign in.', confirm: 'Remove' })) return;
        try {
          await api(`/api/users/${u.id}`, { method: 'DELETE' });
          toast(`Removed ${u.username}`, 'success');
        } catch (err) { reportError(err); }
        load();
      });
      return h('tr', null,
        h('td', { 'data-label': 'User' }, h('strong', null, u.username), u.you ? h('span', { class: 'muted small' }, ' (you)') : null,
          u.must_change_password ? h('div', { class: 'muted small' }, 'Hasn’t signed in yet') : null),
        h('td', { 'data-label': 'Role' }, sel),
        h('td', { 'data-label': '2FA' }, u.totp_enabled ? badge('ok', 'On') : badge('off', 'Off')),
        h('td', { 'data-label': 'Added' }, relTime(u.created_at)),
        h('td', { 'data-label': '', class: 'row-actions' }, reset, del));
    });

    const name = h('input', { type: 'text', autocomplete: 'off', required: true, placeholder: 'alex or alex@example.com', maxlength: 64 });
    const role = h('select', { class: 'select' }, Object.entries(ROLES).map(([id, [n]]) => h('option', { value: id, selected: id === 'viewer' }, n)));
    const err = formError();
    const add = h('button', { class: 'btn btn-primary', type: 'submit' }, icon('plus', { size: 14 }), 'Add user');
    const form = h('form', {
      class: 'form',
      onSubmit: (e) => {
        e.preventDefault();
        showFormError(err, null);
        busy(add, async () => {
          try {
            const r = await api('/api/users', { method: 'POST', body: { username: name.value, role: role.value } });
            showPassword('User added', r.username, r.password);
            load();
          } catch (ex) { showFormError(err, ex); }
        });
      },
    }, h('h3', { class: 'h-sm' }, 'Add a user'), err, field('User name', name), field('Role', role), h('div', { class: 'form-actions' }, add));

    clear(card,
      h('h2', { class: 'h-sm' }, 'Users'),
      h('div', { class: 'table-scroll' }, h('table', { class: 'table' },
        h('thead', null, h('tr', null, ['User', 'Role', '2FA', 'Added', ''].map((t) => h('th', null, t)))),
        h('tbody', null, rows))),
      roleHelp,
      form);
  }
  clear(card, skeleton('table', 3));
  load();
  return card;
}

// ---------- alerts ----------

const ALERT_EVENTS = {
  attacks: ['Attack spikes', 'Many blocked requests on one site within 5 minutes.'],
  site_down: ['App down or back up', 'An app address stops answering, or answers again.'],
  certificate: ['Certificates', 'A certificate can’t be obtained, or expires within 14 days.'],
  sign_in: ['Dashboard sign-ins', 'Someone signs in to this dashboard.'],
  flood: ['Floods', 'Flood protection starts checking every visitor of a site.'],
};

const CHANNEL_TYPES = {
  slack: ['Slack', [['url', 'Incoming webhook URL', 'https://hooks.slack.com/services/…', true]]],
  discord: ['Discord', [['url', 'Webhook URL', 'https://discord.com/api/webhooks/…', true]]],
  telegram: ['Telegram', [['bot_token', 'Bot token', 'From @BotFather', true], ['chat_id', 'Chat ID', '-1001234567890']]],
  ntfy: ['ntfy', [['url', 'Topic URL', 'https://ntfy.sh/your-secret-topic']]],
  email: ['Email', [['smtp_host', 'SMTP server', 'smtp.example.com:587'], ['smtp_username', 'User name', 'Optional'],
    ['smtp_password', 'Password', '', true], ['from', 'From', 'hostwall@example.com'], ['to', 'To', 'you@example.com, team@example.com']]],
  webhook: ['Webhook', [['url', 'URL', 'https://example.com/hooks/hostwall', true]]],
};

function alertsCard(ctx) {
  const title = 'Alerts';
  const card = h('section', { class: 'card card-pad form', id: 'alerts' }, h('h2', { class: 'h-sm' }, title), skeleton('lines', 5));
  if ((ctx.state.user?.role || 'admin') !== 'admin') {
    clear(card, h('h2', { class: 'h-sm' }, title), h('p', { class: 'small' }, 'Only admins can see and change alerts, because they hold webhook addresses and passwords.'));
    return card;
  }
  const render = (st) => {
    const err = formError();
    const channels = st.alerts.channels.map((c) => ({ ...c }));
    const events = new Set(st.alerts.events?.length ? st.alerts.events : Object.keys(ALERT_EVENTS));
    const list = h('div', { class: 'stack' });
    const statusOf = (i) => (st.status || [])[i]?.type === channels[i]?.type ? st.status[i] : null;

    const drawChannels = () => {
      if (!channels.length) {
        list.replaceChildren(h('p', { class: 'muted small' }, 'No channels yet: add one below.'));
        return;
      }
      list.replaceChildren(...channels.map((c, i) => {
        const [label, fields] = CHANNEL_TYPES[c.type] || [c.type, []];
        const inputs = fields.map(([key, name, placeholder, secret]) => {
          const value = key === 'to' ? (c.to || []).join(', ') : (c[key] || '');
          const input = h('input', { type: secret ? 'password' : 'text', autocomplete: 'off', placeholder, value, spellcheck: 'false' });
          input.addEventListener('input', () => {
            c[key] = key === 'to' ? input.value.split(',').map((s) => s.trim()).filter(Boolean) : input.value.trim();
          });
          return field(name, input, secret && value ? 'Saved; leave as is to keep it.' : null);
        });
        const del = h('button', { class: 'btn btn-sm btn-ghost', type: 'button', 'aria-label': `Remove ${label} channel` }, icon('trash', { size: 14 }));
        del.addEventListener('click', () => { channels.splice(i, 1); drawChannels(); });
        const s = i < st.alerts.channels.length ? statusOf(i) : null;
        const last = s?.error ? h('div', { class: 'small', style: 'color: var(--red)' }, `Last send failed: ${s.error}`)
          : s?.sent_at ? h('div', { class: 'muted small' }, `Last sent ${relTime(s.sent_at)}`) : null;
        return h('div', { class: 'check' },
          h('div', { class: 'check-head' }, h('span', { class: 'check-title' }, label), del),
          h('div', { class: 'card-pad stack' }, ...inputs, last));
      }));
    };
    drawChannels();

    const addType = h('select', { class: 'select', 'aria-label': 'Channel type' },
      Object.entries(CHANNEL_TYPES).map(([id, [name]]) => h('option', { value: id }, name)));
    const add = h('button', { class: 'btn', type: 'button' }, icon('plus', { size: 14 }), 'Add channel');
    add.addEventListener('click', () => { channels.push({ type: addType.value }); drawChannels(); });

    const eventRows = Object.entries(ALERT_EVENTS).map(([id, [name, text]]) => {
      const box = h('input', { type: 'checkbox', role: 'switch', class: 'switch', checked: events.has(id) });
      box.addEventListener('change', () => { if (box.checked) events.add(id); else events.delete(id); });
      return h('label', { class: 'switch-row' }, box, h('span', null, h('strong', { class: 'small' }, name), h('span', { class: 'muted small' }, text)));
    });
    const threshold = h('input', { type: 'number', min: '1', max: '100000', value: String(st.alerts.attack_threshold || st.threshold), inputmode: 'numeric' });

    const body = () => ({
      channels,
      events: events.size === Object.keys(ALERT_EVENTS).length ? [] : [...events],
      attack_threshold: Number(threshold.value) || 0,
    });
    const save = h('button', { class: 'btn btn-primary', type: 'button' }, 'Save');
    const test = h('button', { class: 'btn', type: 'button' }, icon('send', { size: 14 }), 'Send test alert');
    const reset = st.source === 'dashboard' ? h('button', { class: 'btn btn-ghost', type: 'button' }, 'Use config file') : null;
    save.addEventListener('click', () => busy(save, async () => {
      showFormError(err, null);
      try {
        await api('/api/settings/alerts', { method: 'PUT', body: body() });
        toast(channels.length ? 'Alerts saved' : 'Alerts off', 'success');
        load();
      } catch (ex) { showFormError(err, ex); }
    }));
    test.addEventListener('click', () => busy(test, async () => {
      showFormError(err, null);
      try {
        await api('/api/settings/alerts/test', { method: 'POST', body: body() });
        toast('Test alert sent: check your channels', 'success');
      } catch (ex) { showFormError(err, ex); }
    }));
    reset?.addEventListener('click', () => busy(reset, async () => {
      try {
        await api('/api/settings/alerts', { method: 'DELETE' });
        toast('Alerts now follow the config file', 'success');
        load();
      } catch (ex) { showFormError(err, ex); }
    }));

    card.replaceChildren(
      h('div', { class: 'card-title-row' }, h('h2', { class: 'h-sm' }, title), st.alerts.channels.length ? badge('ok', 'On', true) : badge('off', 'Off', true)),
      h('p', { class: 'muted small' }, 'Get a message when something needs you. The same alert is sent at most once every 30 minutes.'),
      err,
      h('h3', { class: 'h-sm' }, 'Send to'),
      list,
      h('div', { class: 'form-row' }, addType, add),
      h('h3', { class: 'h-sm' }, 'Send when'),
      h('div', { class: 'stack' }, ...eventRows),
      field('Attack spike after', threshold, 'Blocked requests on one site within 5 minutes.'),
      h('p', { class: 'muted small' }, st.source === 'dashboard' ? 'Set here; this overrides the config file.' : 'From the config file (alerts).'),
      h('div', { class: 'form-actions' }, reset, test, save));
  };
  async function load() {
    try {
      const st = await api('/api/settings/alerts');
      if (ctx.alive) render(st);
    } catch (err) {
      if (ctx.alive) card.replaceChildren(h('h2', { class: 'h-sm' }, title), errorBox(err, load));
    }
  }
  load();
  return card;
}
