// Exceptions and Settings pages.
import {
  h, clear, api, num, num1, bytes, duration, fullDate, relTime, toDate, skeleton, empty, errorBox, toast, reportError,
  field, busy, formError, showFormError, confirmDialog, copyButton, openDialog, otpBoxes, passwordInputs,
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
                h('button', { class: 'icon-btn icon-btn-sm danger', type: 'button', 'aria-label': `Delete exception for rule ${x.rule_id}`, title: 'Delete', onClick: () => remove(x) }, icon('trash', { size: 14 })))))))))));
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

export async function renderSettings(main, ctx, { signOut }) {
  const info = h('div', { class: 'stack' }, skeleton('lines', 6), skeleton('lines', 4));
  const banner = h('div');
  clear(main,
    h('div', { class: 'page-head' }, h('div', null, h('h1', null, 'Settings'), h('p', { class: 'page-sub' }, 'System status, listeners, certificates and your account.'))),
    banner,
    h('div', { class: 'settings-grid' },
      info,
      h('div', { class: 'stack' },
        h('section', { class: 'card card-pad' },
          h('h2', { class: 'h-sm' }, 'Account'),
          h('div', { class: 'account' },
            h('span', { class: 'avatar avatar-lg', 'aria-hidden': 'true' }, userName(ctx)[0].toUpperCase()),
            h('div', { class: 'account-text' },
              h('div', { class: 'truncate' }, userName(ctx)),
              h('div', { class: 'muted small' }, 'Administrator'))),
          h('button', { class: 'btn btn-block', type: 'button', onClick: signOut }, icon('logout', { size: 14 }), 'Sign out')),
        requestLogCard(ctx),
        securityCard(ctx),
        passwordCard())));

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
    if (ctx.alive) info.replaceChildren(errorBox(err, () => renderSettings(main, ctx, { signOut })));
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
      h('div', { class: 'card-head' }, h('div', null, h('h2', null, 'Certificates'), h('p', { class: 'card-sub' }, "Automatic HTTPS via Let's Encrypt"))),
      certs.length
        ? h('div', { class: 'table-scroll' }, h('table', { class: 'table' },
          h('thead', null, h('tr', null, h('th', { scope: 'col' }, 'Domain'), h('th', { scope: 'col' }, 'Issuer'), h('th', { scope: 'col' }, 'Updated'))),
          h('tbody', null, certs.map((c) => h('tr', null,
            h('td', null, certLine(c)),
            h('td', { class: 'small' }, c.issuer || '—'),
            h('td', { class: 'small' }, toDate(c.updated) ? h('span', { title: fullDate(c.updated) }, relTime(c.updated)) : '—'))))))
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
