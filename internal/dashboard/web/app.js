// hostwall dashboard: entry point, router, app shell, setup and sign-in.
import {
  h, clear, api, setUnauthorizedHandler, toast, reportError, field, busy, formError, showFormError, copyButton,
  openDialog, siteNames, cachedSites, kbd, trapFocus, otpBoxes, setForbiddenHandler, passwordInputs, setReadOnly, editOnly, viewOnlyNote,
} from './lib.js';
import { icon, logoMark } from './icons.js';
import { renderOverview } from './overview.js';
import { renderSites, renderSiteEditor, checkPanel } from './sites.js';
import { renderAttacks, renderAttack } from './attacks.js';
import { renderRequests } from './requests.js';
import { renderExceptions, renderSettings } from './admin.js';
import { renderAccess } from './access.js';
import { renderActivity } from './activity.js';
import { renderAnalytics } from './analytics.js';

const root = document.getElementById('app');
const DOCS = 'https://www.hostwall.io/docs/';
const RELEASES = 'https://github.com/hostwall/hostwall/releases';
const state = { user: null, version: '', screen: null };

// Every page render gets a context; when the route changes, the old context
// is disposed so pending requests and timers don't touch the new page.
let current = null;
function newContext() {
  if (current) current.dispose();
  const cleanups = [];
  const ctx = {
    alive: true,
    onDispose: (fn) => cleanups.push(fn),
    dispose() { ctx.alive = false; cleanups.forEach((fn) => { try { fn(); } catch { /* ignore */ } }); },
    state,
  };
  current = ctx;
  return ctx;
}

// ---------- theme ----------

const darkMQ = window.matchMedia('(prefers-color-scheme: dark)');
function themePref() {
  try { return localStorage.getItem('hw-theme') || 'system'; } catch { return 'system'; }
}
function applyTheme() {
  const pref = themePref();
  const dark = pref === 'dark' || (pref === 'system' && darkMQ.matches);
  document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', dark ? '#0b0d10' : '#f7f8fa');
  document.querySelectorAll('[data-theme-opt]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.themeOpt === pref)));
  document.dispatchEvent(new CustomEvent('hw:theme'));
}
function setTheme(pref) {
  try { localStorage.setItem('hw-theme', pref); } catch { /* storage blocked */ }
  applyTheme();
}
darkMQ.addEventListener('change', applyTheme);
applyTheme();

// ---------- routing ----------

const NAV = [
  ['overview', 'Overview', 'overview', 'o'],
  ['analytics', 'Analytics', 'chart', 'n'],
  ['sites', 'Sites', 'sites', 's'],
  ['attacks', 'Attacks', 'attacks', 'a'],
  ['requests', 'Requests', 'activity', 'r'],
  ['access', 'Access rules', 'ban', 'b'],
  ['exceptions', 'Exceptions', 'exceptions', 'e'],
  ['activity', 'Activity', 'clock', 'l'],
  ['settings', 'Settings', 'settings', 'c'],
];

export function parseHash() {
  const raw = location.hash.replace(/^#\/?/, '');
  const [path, query = ''] = raw.split('?');
  const parts = path.split('/').filter(Boolean).map(decodeURIComponent);
  return { page: parts[0] || 'overview', arg: parts[1], params: new URLSearchParams(query) };
}

function route() {
  if (state.screen !== 'app') return;
  const { page, arg, params } = parseHash();
  const main = document.getElementById('main');
  if (!main) return;
  const ctx = newContext();
  document.querySelectorAll('.nav-link').forEach((a) => {
    const on = a.dataset.page === page;
    a.classList.toggle('active', on);
    if (on) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  });
  closeDrawer();
  document.querySelectorAll('dialog[open]').forEach((d) => d.close());
  clear(main);
  const pages = {
    overview: () => renderOverview(main, ctx, params),
    analytics: () => renderAnalytics(main, ctx, params),
    sites: () => (arg ? renderSiteEditor(main, ctx, arg, params) : renderSites(main, ctx, params)),
    attacks: () => (arg ? renderAttack(main, ctx, arg) : renderAttacks(main, ctx, params)),
    requests: () => renderRequests(main, ctx, params),
    access: () => renderAccess(main, ctx, params),
    exceptions: () => renderExceptions(main, ctx, params),
    activity: () => renderActivity(main, ctx, params),
    settings: () => renderSettings(main, ctx, { signOut, params }),
  };
  const fn = pages[page];
  if (!fn) { location.replace('#/overview'); return; }
  const titles = Object.fromEntries(NAV.map(([id, label]) => [id, label]));
  document.title = `${titles[page] || 'HostWall'} · HostWall`;
  window.scrollTo(0, 0);
  main.focus({ preventScroll: true });
  Promise.resolve(fn()).catch(reportError);
}

window.addEventListener('hashchange', route);

// ---------- boot ----------

async function boot() {
  let st;
  try {
    st = await api('/api/state');
  } catch (err) {
    clear(root, authFrame(h('div', { class: 'auth-card' },
      h('div', { class: 'auth-icon auth-icon-err' }, icon('xCircle', { size: 22 })),
      h('h1', null, "Can't load HostWall"),
      h('p', { class: 'muted' }, err.message),
      h('button', { class: 'btn btn-primary btn-block', type: 'button', onClick: boot }, 'Try again'))));
    return;
  }
  state.version = st.version || '';
  state.user = st.user;
  if (!st.user) showLogin();
  else if (st.user.must_change_password) showChangePassword();
  else showApp();
}

setUnauthorizedHandler(() => {
  if (state.screen === 'login') return;
  state.user = null;
  showLogin();
  toast('Your session has ended. Please sign in again.', 'info');
});

// Any private API answering "choose a new password first" sends us there.
setForbiddenHandler(() => {
  if (state.screen === 'password' || state.screen === 'login') return;
  if (state.user) state.user.must_change_password = true;
  showChangePassword();
});

async function signOut() {
  try { await api('/api/logout', { method: 'POST' }); } catch { /* signing out anyway */ }
  state.user = null;
  showLogin();
}

// ---------- app shell ----------

const verLabel = () => { const v = String(state.version || 'dev'); return /^v?[0-9]/.test(v) ? `v${v.replace(/^v/, '')}` : v; };

function brand(withText = true) {
  return h('span', { class: 'brand' }, h('span', { class: 'brand-mark', 'aria-hidden': 'true' }, logoMark(28)),
    withText ? h('span', { class: 'brand-name' }, 'HostWall') : null);
}

function setCollapsed(on) {
  if (on) document.documentElement.setAttribute('data-sidebar', 'collapsed');
  else document.documentElement.removeAttribute('data-sidebar');
  try { localStorage.setItem('hw-sidebar', on ? 'collapsed' : 'open'); } catch { /* ignore */ }
  const btn = document.querySelector('.collapse-btn');
  if (btn) {
    btn.setAttribute('aria-label', on ? 'Expand sidebar' : 'Collapse sidebar');
    btn.setAttribute('aria-expanded', String(!on));
  }
}

function openDrawer() {
  document.body.classList.add('drawer-open');
  document.querySelector('.menu-btn')?.setAttribute('aria-expanded', 'true');
  document.querySelector('.sidebar .nav-link')?.focus();
}
function closeDrawer() {
  if (!document.body.classList.contains('drawer-open')) return;
  document.body.classList.remove('drawer-open');
  document.querySelector('.menu-btn')?.setAttribute('aria-expanded', 'false');
}

function showApp() {
  state.screen = 'app';
  setReadOnly(state.user?.role === 'viewer');
  if (current) current.dispose();
  const collapsed = document.documentElement.getAttribute('data-sidebar') === 'collapsed';
  const sidebar = h('aside', { class: 'sidebar', 'aria-label': 'Sidebar', onKeyDown: (e) => { if (document.body.classList.contains('drawer-open')) { trapFocus(sidebar, e); if (e.key === 'Escape') closeDrawer(); } } },
    h('div', { class: 'sidebar-head' },
      h('a', { class: 'brand-link', href: '#/overview', 'aria-label': 'HostWall overview' }, brand()),
      h('button', { class: 'icon-btn drawer-close', type: 'button', 'aria-label': 'Close menu', onClick: closeDrawer }, icon('close'))),
    h('nav', { class: 'nav', 'aria-label': 'Main' },
      h('div', { class: 'nav-label' }, 'Protect'),
      NAV.slice(0, 5).map(navLink),
      h('div', { class: 'nav-label' }, 'Configure'),
      NAV.slice(5).map(navLink)),
    h('div', { class: 'sidebar-foot' },
      h('a', { class: 'nav-link', href: DOCS, title: 'Documentation (opens in a new tab)' },
        h('span', { class: 'nav-ic' }, icon('book', { size: 18 })), h('span', { class: 'nav-text' }, 'Docs'), h('span', { class: 'nav-ext', 'aria-hidden': 'true' }, icon('external', { size: 13 }))),
      h('button', {
        class: 'nav-link collapse-btn', type: 'button', 'aria-label': collapsed ? 'Expand sidebar' : 'Collapse sidebar', 'aria-expanded': String(!collapsed),
        onClick: () => setCollapsed(document.documentElement.getAttribute('data-sidebar') !== 'collapsed'),
      }, h('span', { class: 'nav-ic' }, icon('sidebar', { size: 18 })), h('span', { class: 'nav-text' }, 'Collapse')),
      versionBox()));

  const pill = h('a', { class: 'status-pill status-loading', href: '#/sites', 'aria-live': 'polite' }, h('span', { class: 'status-dot', 'aria-hidden': 'true' }), h('span', { class: 'status-text' }, 'Checking…'), h('span', { class: 'status-short', 'aria-hidden': 'true' }, '…'));
  const topbar = h('header', { class: 'topbar' },
    h('button', { class: 'icon-btn menu-btn', type: 'button', 'aria-label': 'Open menu', 'aria-expanded': 'false', onClick: openDrawer }, icon('menu', { size: 18 })),
    h('a', { class: 'topbar-brand', href: '#/overview', 'aria-label': 'HostWall overview' }, brand()),
    pill,
    h('div', { class: 'topbar-spacer' }),
    state.user?.role === 'viewer' ? h('span', { class: 'view-only-pill', title: 'Your account can look but not change anything. An admin can make you an editor.' }, 'View only') : null,
    attackButton(),
    h('button', { class: 'icon-btn kbd-btn', type: 'button', 'aria-label': 'Keyboard shortcuts', title: 'Keyboard shortcuts (?)', onClick: showShortcuts }, icon('keyboard', { size: 18 })),
    themeSwitch(),
    userMenu());

  clear(root,
    h('a', { class: 'skip', href: '#/' + parseHash().page, onClick: (e) => { e.preventDefault(); document.getElementById('main').focus(); } }, 'Skip to content'),
    h('div', { class: 'shell' },
      sidebar,
      h('div', { class: 'scrim', 'aria-hidden': 'true', onClick: closeDrawer }),
      h('div', { class: 'shell-main' },
        topbar,
        h('main', { id: 'main', class: 'main', tabindex: '-1' }))));
  applyTheme();
  if (!location.hash || location.hash === '#' || location.hash === '#/') history.replaceState(null, '', '#/overview');
  route();
  refreshStatus(pill);
  checkVersion();
}

/**
 * versionBox is the running version at the bottom of the sidebar, with a
 * link to the latest release; checkVersion fills in whether it's newer.
 */
function versionBox() {
  const link = h('a', { class: 'version-link', href: `${RELEASES}/latest`, target: '_blank', rel: 'noopener noreferrer', title: 'The latest HostWall release (opens in a new tab)' },
    h('span', { class: 'version-link-text' }, 'Latest'), icon('external', { size: 11 }));
  return h('div', { class: 'version', id: 'version-box', title: `HostWall ${state.version || 'dev'}` },
    h('span', { class: 'version-dot', 'aria-hidden': 'true' }),
    h('span', { class: 'nav-text version-text' }, verLabel()),
    h('span', { class: 'nav-text' }, link));
}

async function checkVersion() {
  let v;
  try { v = await api('/api/version'); } catch { return; }
  const box = document.getElementById('version-box');
  const link = box?.querySelector('.version-link');
  if (!link) return;
  if (v.latest_url) link.href = v.latest_url;
  if (v.newer) {
    box.classList.add('version-new');
    box.title = `HostWall ${state.version} is running; ${v.latest} is available. Upgrade with: sudo hostwall upgrade`;
    link.querySelector('.version-link-text').textContent = `New ${v.latest}`;
    link.title = `See what's new in ${v.latest} (opens in a new tab)`;
  } else if (v.latest) {
    box.title = v.latest === verLabel() ? `HostWall ${state.version}: the latest release` : `HostWall ${state.version}; the latest release is ${v.latest}`;
    link.title = `HostWall ${v.latest}, the latest release (opens in a new tab)`;
  }
}

function navLink([id, label, ic, key]) {
  return h('a', { class: 'nav-link', href: `#/${id}`, 'data-page': id, title: label },
    h('span', { class: 'nav-ic' }, icon(ic, { size: 18 })),
    h('span', { class: 'nav-text' }, label),
    h('span', { class: 'nav-kbd', 'aria-hidden': 'true' }, `G ${key.toUpperCase()}`));
}

function themeSwitch() {
  const opts = [['system', 'System', 'system'], ['light', 'Light', 'sun'], ['dark', 'Dark', 'moon']];
  return h('div', { class: 'theme-switch', role: 'group', 'aria-label': 'Theme' },
    opts.map(([v, label, ic]) => h('button', {
      type: 'button', class: 'theme-opt', 'data-theme-opt': v, 'aria-pressed': String(themePref() === v), title: `${label} theme`, 'aria-label': `${label} theme`,
      onClick: () => setTheme(v),
    }, icon(ic, { size: 15 }))));
}

function userMenu() {
  const email = state.user?.username || state.user?.email || '';
  const initials = (email.split('@')[0] || '?').split(/[._-]/).filter(Boolean).slice(0, 2).map((x) => x[0]).join('').toUpperCase() || '?';
  let open = false;
  const btn = h('button', { class: 'user-btn', type: 'button', 'aria-haspopup': 'menu', 'aria-expanded': 'false', 'aria-label': `Account menu for ${email}` },
    h('span', { class: 'avatar', 'aria-hidden': 'true' }, initials), icon('chevronDown', { size: 14, cls: 'user-chev' }));
  const item = (ic, label, fn, cls = '') => h('button', { class: `menu-item ${cls}`, type: 'button', role: 'menuitem', onClick: () => { close(); fn(); } }, icon(ic, { size: 16 }), label);
  const menu = h('div', { class: 'menu', role: 'menu', hidden: true },
    h('div', { class: 'menu-head' }, h('div', { class: 'menu-title' }, 'Signed in as'), h('div', { class: 'menu-email', title: email }, email)),
    h('div', { class: 'menu-sep', role: 'separator' }),
    item('lock', 'Password and two-factor', () => { location.hash = '#/settings?tab=account'; }),
    item('settings', 'Settings', () => { location.hash = '#/settings'; }),
    item('keyboard', 'Keyboard shortcuts', showShortcuts),
    h('a', { class: 'menu-item', role: 'menuitem', href: DOCS }, icon('book', { size: 16 }), 'Documentation', icon('external', { size: 13, cls: 'menu-ext' })),
    h('div', { class: 'menu-sep', role: 'separator' }),
    item('logout', 'Sign out', signOut, 'menu-danger'));
  const onDoc = (e) => { if (!wrap.contains(e.target)) close(); };
  const onKey = (e) => {
    if (e.key === 'Escape') { close(); btn.focus(); }
    const items = [...menu.querySelectorAll('.menu-item')];
    const i = items.indexOf(document.activeElement);
    if (e.key === 'ArrowDown') { items[(i + 1) % items.length].focus(); e.preventDefault(); }
    if (e.key === 'ArrowUp') { items[(i - 1 + items.length) % items.length].focus(); e.preventDefault(); }
  };
  function close() {
    if (!open) return;
    open = false; menu.hidden = true; btn.setAttribute('aria-expanded', 'false');
    document.removeEventListener('pointerdown', onDoc); menu.removeEventListener('keydown', onKey);
  }
  btn.addEventListener('click', () => {
    if (open) { close(); return; }
    open = true; menu.hidden = false; btn.setAttribute('aria-expanded', 'true');
    document.addEventListener('pointerdown', onDoc); menu.addEventListener('keydown', onKey);
    menu.querySelector('.menu-item')?.focus();
  });
  const wrap = h('div', { class: 'user-wrap' }, btn, menu);
  return wrap;
}

// The protection status pill in the top bar.
let statusTimer = null;
async function refreshStatus(pill) {
  clearTimeout(statusTimer);
  if (state.screen !== 'app' || !pill.isConnected) return;
  try {
    const [, sys] = await Promise.all([siteNames(true), api('/api/system')]);
    const sites = cachedSites();
    const monitor = sites.filter((x) => x.mode === 'monitor').length;
    const off = sites.filter((x) => x.mode === 'off').length;
    const certErr = (sys.certs || []).filter((c) => c.state === 'error').length;
    showAttack(sys.under_attack);
    // short is shown instead of text on narrow screens.
    let tone = 'ok'; let text; let short; let title = '';
    if (!sites.length) { tone = 'idle'; text = 'No sites protected'; short = 'No sites'; title = 'Add a site to start protecting it'; }
    else if (sys.reload_error || certErr) { tone = 'err'; text = 'Needs attention'; short = 'Check'; title = sys.reload_error ? 'The last configuration change failed' : 'An HTTPS certificate failed'; }
    else if (monitor || off) {
      tone = 'warn';
      const blocking = sites.length - monitor - off;
      text = blocking ? `${blocking} of ${sites.length} blocking` : `Monitor mode · ${sites.length} ${sites.length === 1 ? 'site' : 'sites'}`;
      short = blocking ? `${blocking}/${sites.length}` : 'Monitor';
      title = `${monitor ? `${monitor} in monitor mode` : ''}${monitor && off ? ', ' : ''}${off ? `${off} off` : ''}`;
    } else { text = `Protected · ${sites.length} ${sites.length === 1 ? 'site' : 'sites'}`; short = 'Protected'; }
    pill.className = `status-pill status-${tone}`;
    pill.title = title;
    pill.setAttribute('aria-label', `Protection status: ${text}${title ? `. ${title}` : ''}`);
    pill.querySelector('.status-text').textContent = text;
    pill.querySelector('.status-short').textContent = short;
  } catch (err) {
    if (err?.silent) return;
    pill.className = 'status-pill status-idle';
    pill.querySelector('.status-text').textContent = 'Status unavailable';
    pill.querySelector('.status-short').textContent = 'Unknown';
  }
  statusTimer = setTimeout(() => refreshStatus(pill), attack.on || attack.floods.length ? 20000 : 60000);
}
document.addEventListener('hw:sites-changed', () => {
  const pill = document.querySelector('.status-pill');
  if (pill) setTimeout(() => refreshStatus(pill), 300);
});

// ---------- under attack ----------

// attack is the last "under attack" state from /api/system.
let attack = { on: false, forever: false, until: null, floods: [] };

const ATTACK_FOR = [[60, '1 hour'], [360, '6 hours'], [1440, '24 hours'], [0, 'Until I turn it off']];

function minutesLeft(until) {
  const m = Math.max(1, Math.round((new Date(until).getTime() - Date.now()) / 60000));
  return m < 60 ? `${m} min` : m < 48 * 60 ? `${Math.round(m / 60)} h` : `${Math.round(m / 1440)} days`;
}

function attackButton() {
  return h('button', { class: 'attack-btn', type: 'button', onClick: attackDialog },
    icon('shield', { size: 15 }), h('span', { class: 'attack-text' }, "I'm under attack"));
}

function refreshNow() {
  const pill = document.querySelector('.status-pill');
  if (pill) refreshStatus(pill);
}

/** showAttack updates the top bar button from the server's state. */
function showAttack(st) {
  attack = { on: false, forever: false, until: null, floods: [], ...(st || {}) };
  const btn = document.querySelector('.attack-btn');
  if (!btn) return;
  const text = btn.querySelector('.attack-text');
  if (attack.on) {
    btn.className = 'attack-btn attack-on';
    text.textContent = attack.forever ? 'Under attack mode' : `Under attack mode · ${minutesLeft(attack.until)}`;
    btn.title = 'Every visitor of every site is checked. Click to turn it off.';
  } else if (attack.floods.length) {
    btn.className = 'attack-btn attack-flood';
    text.textContent = attack.floods.length === 1 ? `Flood on ${attack.floods[0].site}` : `Floods on ${attack.floods.length} sites`;
    btn.title = 'Flood protection is checking every new visitor. Click for details.';
  } else {
    btn.className = 'attack-btn';
    text.textContent = "I'm under attack";
    btn.title = 'Check every visitor of every site, to stop a flood of bots';
  }
}

function attackDialog() {
  const st = attack;
  openDialog(st.on ? 'Under attack mode is on' : st.floods.length ? 'Flood protection is on' : 'Turn on under attack mode?', (close) => {
    const err = formError();
    const done = (msg) => { toast(msg, 'success'); close(); refreshNow(); };
    const floods = st.floods.length ? h('div', { class: 'attack-floods' },
      h('div', { class: 'label' }, 'Sites checking every visitor because of a flood'),
      st.floods.map((f) => {
        const stop = h('button', { class: 'btn btn-sm edit-only', type: 'button' }, 'Stop checking');
        stop.addEventListener('click', () => busy(stop, async () => {
          try {
            await api(`/api/floods/${encodeURIComponent(f.site)}`, { method: 'DELETE' });
            done(`${f.site} no longer checks every visitor`);
          } catch (ex) { showFormError(err, ex); }
        }));
        return h('div', { class: 'attack-flood-row' },
          h('span', { class: 'mono truncate' }, f.site), h('span', { class: 'muted small' }, `for ${minutesLeft(f.until)} more`), stop);
      }),
      h('p', { class: 'muted small' }, 'Flood protection ends by itself 10 minutes after the flood stops. Stop it early if the traffic is real.')) : null;
    if (st.on) {
      const off = h('button', { class: 'btn btn-primary edit-only', type: 'button' }, 'Turn off');
      off.addEventListener('click', () => busy(off, async () => {
        try {
          await api('/api/under-attack', { method: 'DELETE' });
          done('Under attack mode is off');
        } catch (ex) { showFormError(err, ex); }
      }));
      return [
        h('p', { class: 'muted' }, 'Every new visitor of every site gets a short browser check before they reach it. Visitors who already passed aren\u2019t affected. Scripts and API clients can\u2019t pass, except on paths to skip and from always-allowed addresses.'),
        h('p', null, st.forever ? 'It stays on until you turn it off.' : `It turns off by itself in ${minutesLeft(st.until)}.`),
        floods, viewOnlyNote(), err,
        h('div', { class: 'form-actions' }, h('button', { class: 'btn', type: 'button', onClick: close }, 'Keep it on'), off)];
    }
    const dur = h('select', { class: 'select' }, ATTACK_FOR.map(([v, label]) => h('option', { value: String(v) }, label)));
    const on = h('button', { class: 'btn btn-danger edit-only', type: 'button' }, icon('shield', { size: 16 }), 'Turn on');
    on.addEventListener('click', () => busy(on, async () => {
      try {
        await api('/api/under-attack', { method: 'PUT', body: { minutes: Number(dur.value) } });
        done('Under attack mode is on: every new visitor is checked');
      } catch (ex) { showFormError(err, ex); }
    }));
    return [
      floods,
      h('p', { class: 'muted' }, 'Use it when your sites are flooded with requests. Every new visitor of every site gets a short browser check first: people pass in about a second without doing anything, while most bots and scripts are stopped.'),
      h('ul', { class: 'muted small attack-notes' },
        h('li', null, 'Visitors who already passed a check aren\u2019t asked again.'),
        h('li', null, 'API clients, apps and search engines can\u2019t pass. Paths to skip and always-allowed addresses are never checked.'),
        h('li', null, 'Change the kind of check under ', h('a', { class: 'link', href: '#/settings?tab=security', onClick: close }, 'Settings'), '.')),
      editOnly(field('Turn it off after', dur)),
      viewOnlyNote(),
      err,
      h('div', { class: 'form-actions' }, h('button', { class: 'btn', type: 'button', onClick: close }, 'Cancel'), on)];
  }, { iconName: 'shield', description: st.on || st.floods.length ? '' : 'Check every visitor before they reach your sites.' });
}

// ---------- keyboard shortcuts ----------

const SHORTCUTS = [
  ['Navigation', [[['G', 'O'], 'Go to Overview'], [['G', 'N'], 'Go to Analytics'], [['G', 'S'], 'Go to Sites'], [['G', 'A'], 'Go to Attacks'], [['G', 'R'], 'Go to Requests'], [['G', 'B'], 'Go to Access rules'], [['G', 'E'], 'Go to Exceptions'], [['G', 'L'], 'Go to Activity'], [['G', 'C'], 'Go to Settings']]],
  ['Actions', [[['/'], 'Search attacks, requests or activity'], [['['], 'Collapse or expand the sidebar'], [['?'], 'Show this help'], [['Esc'], 'Close dialogs and menus']]],
];

function showShortcuts() {
  if (document.querySelector('dialog.shortcuts')) return;
  const { dlg } = openDialog('Keyboard shortcuts', () => h('div', { class: 'shortcut-groups' },
    SHORTCUTS.map(([group, items]) => h('section', null,
      h('h3', { class: 'eyebrow' }, group),
      h('dl', { class: 'shortcut-list' }, items.map(([keys, label]) => h('div', { class: 'shortcut' },
        h('dt', null, label), h('dd', null, keys.length > 1 ? [kbd(keys[0]), h('span', { class: 'then' }, 'then'), kbd(keys[1])] : kbd(keys[0])))))))),
  { iconName: 'keyboard' });
  dlg.classList.add('shortcuts');
}

let gPending = 0;
document.addEventListener('keydown', (e) => {
  if (state.screen !== 'app' || e.ctrlKey || e.metaKey || e.altKey) return;
  const t = e.target;
  if (t instanceof HTMLElement && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) {
    if (e.key === 'Escape' && t.tagName === 'INPUT' && t.type === 'search') t.blur();
    return;
  }
  if (document.querySelector('dialog[open]')) return;
  if (gPending && Date.now() - gPending < 1200) {
    gPending = 0;
    const hit = NAV.find((n) => n[3] === e.key.toLowerCase());
    if (hit) { location.hash = `#/${hit[0]}`; e.preventDefault(); }
    return;
  }
  if (e.key === 'g') { gPending = Date.now(); return; }
  if (e.key === '?') { showShortcuts(); e.preventDefault(); return; }
  if (e.key === '[') { setCollapsed(document.documentElement.getAttribute('data-sidebar') !== 'collapsed'); return; }
  if (e.key === '/') {
    e.preventDefault();
    const search = document.querySelector('input[type="search"]');
    if (search) search.focus();
    else {
      location.hash = '#/attacks';
      setTimeout(() => document.querySelector('input[type="search"]')?.focus(), 150);
    }
  }
});

// ---------- auth screens ----------

function authFrame(...content) {
  return h('div', { class: 'auth' },
    h('div', { class: 'auth-bg', 'aria-hidden': 'true' }),
    h('main', { class: 'auth-inner' },
      h('div', { class: 'auth-brand' }, brand()),
      content,
      h('div', { class: 'auth-foot' },
        icon('lock', { size: 13 }), h('span', null, 'Self-hosted · your data never leaves this server'),
        state.version ? h('span', { class: 'auth-ver' }, verLabel()) : null,
        h('a', { class: 'auth-ver', href: DOCS }, 'Docs'))));
}

// Onboarding steps shown on the first-run screens.
const STEPS = [['Sign in', 'user'], ['New password', 'lock'], ['First site', 'globe']];

function steps(active) {
  return h('ol', { class: 'stepper', 'aria-label': 'Setup progress' },
    STEPS.map(([label], i) => h('li', {
      class: i < active ? 'done' : i === active ? 'active' : '',
      'aria-current': i === active ? 'step' : null,
    },
    h('span', { class: 'step-num' }, i < active ? icon('check', { size: 14 }) : String(i + 1)),
    h('span', { class: 'step-label' }, label, h('span', { class: 'sr-only' }, i < active ? ' (done)' : '')))));
}

// ---------- login ----------

function showLogin() {
  state.screen = 'login';
  if (current) current.dispose();
  document.title = 'Sign in · HostWall';
  const err = formError();
  const username = h('input', { type: 'text', autocomplete: 'username', required: true, placeholder: 'admin', spellcheck: 'false', autocapitalize: 'none' });
  const pass = h('input', { type: 'password', autocomplete: 'current-password', required: true, placeholder: '••••••••••' });
  const btn = h('button', { class: 'btn btn-primary btn-lg btn-block', type: 'submit' }, 'Sign in', icon('arrowRight', { size: 16 }));
  const code = otpBoxes(() => form.requestSubmit());
  const codeField = h('div', { class: 'field otp-field', hidden: true },
    h('div', { class: 'label' }, 'Authentication code'), code.el,
    h('div', { class: 'hint' }, 'Two-factor sign-in is on. Enter the 6-digit code from your authenticator app; you can paste it.'));
  const showCode = () => {
    if (codeField.hidden) { codeField.hidden = false; codeField.classList.add('reveal'); }
    code.focus();
  };
  const form = h('form', {
    class: 'auth-card',
    onSubmit: (e) => {
      e.preventDefault();
      showFormError(err, null);
      if (!codeField.hidden && code.value().length !== 6) { showFormError(err, new Error('Enter the 6-digit code from your authenticator app.')); code.focus(); return; }
      busy(btn, async () => {
        try {
          await api('/api/login', { method: 'POST', body: { username: username.value.trim(), password: pass.value, code: codeField.hidden ? '' : code.value() } });
          await afterSignIn();
        } catch (ex) {
          if (ex.data?.need_code) {
            const first = codeField.hidden;
            showCode();
            if (first) return; // just asking for the code: no error yet
            showFormError(err, ex);
            code.clear(); code.shake(); code.focus();
            return;
          }
          showFormError(err, ex);
          if (ex.status === 401) { pass.select(); pass.focus(); }
        }
      });
    },
  },
  h('div', { class: 'auth-head' },
    h('h1', null, 'Welcome back'),
    h('p', { class: 'muted' }, 'Sign in to your HostWall dashboard.')),
  err,
  field('Username', username),
  field('Password', pass),
  codeField,
  btn,
  h('details', { class: 'forgot' },
    h('summary', null, 'Forgot your password?'),
    h('div', { class: 'forgot-body' },
      h('p', null, 'Run this on the server. It sets a new random admin password, prints it, and turns two-factor sign-in off:'),
      h('div', { class: 'cmd' }, h('code', { class: 'mono' }, 'sudo hostwall admin reset'), copyButton('sudo hostwall admin reset', 'Copy command', { cls: 'icon-btn icon-btn-sm' })),
      h('p', { class: 'muted small' }, 'On the first start, the initial password is printed in the log and saved in initial-admin.txt in the data directory.'))));
  clear(root, authFrame(form));
  username.focus();
}

/** afterSignIn routes to the forced password step, onboarding or the app. */
async function afterSignIn() {
  const st = await api('/api/state');
  state.user = st.user;
  state.version = st.version || state.version;
  if (!st.user) { showLogin(); return; }
  if (st.user.must_change_password) { showChangePassword(); return; }
  showApp();
}

// ---------- forced password change ----------

function showChangePassword() {
  state.screen = 'password';
  if (current) current.dispose();
  document.title = 'Choose a new password · HostWall';
  const err = formError();
  const cur = h('input', { type: 'password', autocomplete: 'current-password', required: true, placeholder: 'The initial password from the log' });
  const pw = passwordInputs();
  const btn = h('button', { class: 'btn btn-primary btn-lg btn-block', type: 'submit' }, 'Save and continue', icon('arrowRight', { size: 16 }));
  const form = h('form', {
    class: 'auth-card auth-wide',
    onSubmit: (e) => {
      e.preventDefault();
      showFormError(err, null);
      const bad = pw.check();
      if (bad) return showFormError(err, bad);
      busy(btn, async () => {
        try {
          await api('/api/account/password', { method: 'POST', body: { current: cur.value, new: pw.next.value } });
          toast('Password saved. initial-admin.txt was deleted.', 'success');
          const st = await api('/api/state');
          state.user = st.user;
          await maybeFirstSite();
        } catch (ex) { showFormError(err, ex); }
      });
    },
  },
  steps(1),
  h('div', { class: 'auth-head' },
    h('h1', null, 'Choose a new password'),
    h('p', { class: 'muted' }, 'You signed in with the initial password from the server log. Replace it with your own before you continue.')),
  h('div', { class: 'note' }, icon('info', { size: 16 }), h('span', null, 'The initial password is in the HostWall log and in ', h('code', { class: 'mono' }, 'initial-admin.txt'), ' in the data directory. That file is deleted once you save.')),
  err,
  field('Current password', cur, 'The initial password from the log.'),
  pw.fields,
  btn,
  h('button', { class: 'btn btn-ghost btn-block', type: 'button', onClick: signOut }, 'Sign out'));
  clear(root, authFrame(form));
  cur.focus();
}

/** After the first password change, offer to add a site when there are none. */
async function maybeFirstSite() {
  let count = 1;
  try { count = (await api('/api/sites')).sites?.length || 0; } catch { /* go to the app */ }
  if (count === 0) setupFirstSite();
  else { history.replaceState(null, '', '#/overview'); showApp(); }
}

function setupFirstSite() {
  state.screen = 'setup';
  document.title = 'Add your first site · HostWall';
  const err = formError();
  const domain = h('input', { type: 'text', required: true, placeholder: 'shop.example.com', autocomplete: 'off', spellcheck: 'false' });
  const upstream = h('input', { type: 'text', required: true, placeholder: 'localhost:3000', autocomplete: 'off', spellcheck: 'false', class: 'mono' });
  let detected = '';
  const check = checkPanel(() => domain.value.trim(), () => upstream.value.trim(), (id, name) => {
    detected = id;
    return 'Its rules will be turned on.';
  });
  upstream.addEventListener('input', () => { detected = ''; });
  const modeName = 'setup-mode';
  const radio = (value, title, text, ic, checked) => h('label', { class: 'choice-card' },
    h('input', { type: 'radio', name: modeName, value, checked }),
    h('span', { class: 'choice-ic' }, icon(ic, { size: 18 })),
    h('span', { class: 'choice-text' }, h('strong', null, title), h('span', { class: 'muted small' }, text)));
  const tls = h('input', { type: 'checkbox', checked: true, role: 'switch', class: 'switch' });
  const btn = h('button', { class: 'btn btn-primary btn-lg', type: 'submit' }, icon('shield', { size: 16 }), 'Protect site');
  const finish = () => { history.replaceState(null, '', '#/overview'); showApp(); };
  const form = h('form', {
    class: 'auth-card auth-wide',
    onSubmit: (e) => {
      e.preventDefault();
      showFormError(err, null);
      const mode = form.querySelector(`input[name="${modeName}"]:checked`)?.value || 'monitor';
      busy(btn, async () => {
        try {
          await api('/api/sites', {
            method: 'POST',
            body: {
              domain: domain.value.trim(), aliases: [], upstream: [upstream.value.trim()], mode,
              paranoia: 1, app: detected, fail: 'open', tls: tls.checked ? 'auto' : 'off', headers: 'basic',
            },
          });
          toast(`${domain.value.trim()} is now protected`, 'success');
          finish();
        } catch (ex) { showFormError(err, ex); }
      });
    },
  },
  steps(2),
  h('div', { class: 'auth-head' },
    h('h1', null, 'Protect your first site'),
    h('p', { class: 'muted' }, 'HostWall sits in front of your app. Visitors reach HostWall, and only clean requests are passed on.')),
  flowDiagram(),
  err,
  h('div', { class: 'form-row' },
    field('Domain', domain, 'The address visitors use.'),
    field('App address', upstream, 'Where your app listens.')),
  check.el,
  h('fieldset', { class: 'fieldset' },
    h('legend', null, 'Protection mode'),
    h('div', { class: 'choice-grid' },
      radio('monitor', 'Monitor first', 'Log attacks without blocking. Recommended to start.', 'eye', true),
      radio('block', 'Block now', 'Stop attacks immediately.', 'ban', false))),
  h('label', { class: 'switch-row' }, tls, h('span', null, h('strong', null, 'Automatic HTTPS'),
    h('span', { class: 'muted small' }, "Free Let's Encrypt certificate. The domain must point at this server."))),
  h('div', { class: 'form-actions' },
    h('button', { class: 'btn btn-ghost', type: 'button', onClick: finish }, 'Skip for now'),
    btn));
  clear(root, authFrame(form));
  domain.focus();
}

function flowDiagram() {
  const node = (ic, label, cls = '') => h('div', { class: `flow-node ${cls}` }, icon(ic, { size: 16 }), h('span', null, label));
  return h('div', { class: 'flow', 'aria-hidden': 'true' },
    node('globe', 'Visitors'), h('span', { class: 'flow-line' }),
    node('logo', 'HostWall', 'flow-hw'), h('span', { class: 'flow-line' }),
    node('server', 'Your app'));
}

boot();
