// Sites page: site cards, add/edit dialog, quick mode switch, delete, and the
// DNS/app reachability check (also used by the setup wizard).
import {
  h, clear, api, num, dateOnly, badge, skeleton, empty, errorBox, toast, reportError, field, busy,
  formError, showFormError, openDialog, confirmDialog, invalidateSites,
} from './lib.js';
import { icon } from './icons.js';
import { sparkline } from './charts.js';

export async function renderSites(main, ctx, params) {
  const list = h('div', { class: 'site-grid' }, skeleton('lines', 5), skeleton('lines', 5));
  const sub = h('p', { class: 'page-sub' }, 'Domains HostWall protects, and the apps behind them.');
  let configPath = '';
  clear(main,
    h('div', { class: 'page-head' },
      h('div', null, h('h1', null, 'Sites'), sub),
      h('button', { class: 'btn btn-primary', type: 'button', onClick: () => siteForm(null, reload) }, icon('plus', { size: 16 }), 'Add site')),
    list);

  async function reload() {
    invalidateSites();
    try {
      const data = await api('/api/sites');
      if (!ctx.alive) return;
      configPath = data.config_path || 'the config file';
      const sites = data.sites || [];
      if (!sites.length) {
        list.className = 'stack';
        list.replaceChildren(h('div', { class: 'card' }, empty({ icon: 'globe', title: 'No sites yet' },
          'Add the domain of a website and the address of the app behind it. HostWall starts inspecting its traffic right away.',
          h('button', { class: 'btn btn-primary', type: 'button', onClick: () => siteForm(null, reload) }, icon('plus', { size: 16 }), 'Add your first site'))));
        return;
      }
      list.className = 'site-grid';
      const blocking = sites.filter((x) => x.mode === 'block').length;
      sub.textContent = `${sites.length} ${sites.length === 1 ? 'site' : 'sites'} · ${blocking} blocking attacks${blocking < sites.length ? ` · ${sites.length - blocking} not blocking` : ''}`;
      list.replaceChildren(...sites.map((st) => siteCard(st, configPath, reload)));
    } catch (err) {
      if (ctx.alive) list.replaceChildren(errorBox(err, reload));
    }
  }
  await reload();
  if (params.get('add') === '1') {
    history.replaceState(null, '', '#/sites');
    siteForm(null, reload);
  }
}

function siteHealth(st) {
  if ((st.certs || []).some((c) => c.state === 'error')) return ['err', 'HTTPS certificate problem'];
  if (st.mode === 'off') return ['off', 'Inspection off'];
  if (st.mode === 'monitor') return ['warn', 'Monitoring only'];
  return ['ok', 'Protected'];
}

function siteCard(st, configPath, reload) {
  const stats = st.stats_24h || {};
  const ups = st.upstream || [];
  const [tone, healthText] = siteHealth(st);
  const series = st.series_24h || [];
  const modeCtl = st.configurable
    ? modeSwitch(st, reload)
    : h('span', { class: 'mode-static' }, st.mode === 'block' ? badge('block', 'Block', true) : st.mode === 'monitor' ? badge('monitor', 'Monitor', true) : badge('off', 'Off', true));
  const changed = !st.editable && (st.overrides || []).length > 0;
  const attacks = (stats.blocked || 0) + (stats.monitored || 0);
  return h('article', { class: `card site site-${tone}`, 'aria-label': st.domain },
    h('div', { class: 'site-head' },
      h('div', { class: 'site-title' },
        h('span', { class: `status-dot dot-${tone}`, title: healthText, role: 'img', 'aria-label': healthText }),
        h('div', { class: 'site-names' },
          h('h2', { class: 'site-domain truncate', title: st.domain }, st.domain),
          (st.aliases || []).length ? h('div', { class: 'site-aliases truncate', title: st.aliases.join(', ') }, `+ ${st.aliases.join(', ')}`) : h('div', { class: 'site-aliases' }, healthText))),
      modeCtl),
    h('div', { class: 'site-stats' },
      h('div', { class: 'site-stat' }, h('span', { class: 'site-stat-v mono-num' }, num(stats.requests)), h('span', { class: 'site-stat-l' }, 'requests')),
      h('div', { class: 'site-stat' }, h('span', { class: `site-stat-v mono-num ${stats.blocked ? 'text-red' : ''}` }, num(stats.blocked)), h('span', { class: 'site-stat-l' }, 'blocked')),
      h('div', { class: 'site-stat' }, h('span', { class: `site-stat-v mono-num ${stats.monitored ? 'text-amber' : ''}` }, num(stats.monitored)), h('span', { class: 'site-stat-l' }, 'would block')),
      h('div', { class: 'site-spark', title: 'Requests per hour, last 24 hours' },
        sparkline(series.slice(0, -1).map((p) => p.requests), { tone: tone === 'warn' ? 'amber' : 'accent', label: `Requests per hour over the last 24 hours for ${st.domain}` }))),
    h('dl', { class: 'site-props' },
      h('div', null, h('dt', null, icon('server', { size: 14 }), ups.length > 1 ? 'Upstreams' : 'Upstream'),
        h('dd', null, ups.map((u) => h('span', { class: 'mono truncate', title: u }, u)))),
      h('div', null, h('dt', null, icon('lock', { size: 14 }), 'HTTPS'), h('dd', null, httpsState(st))),
      h('div', null, h('dt', null, icon('settings', { size: 14 }), 'Rules'),
        h('dd', null, `Paranoia ${st.paranoia || 1} · headers ${st.headers || 'basic'} · fail ${st.fail || 'open'}`)),
      siteOptions(st)),
    h('div', { class: 'site-foot' },
      attacks ? h('a', { class: 'link small', href: `#/attacks?site=${encodeURIComponent(st.domain)}` }, `${num(attacks)} attacks in 24h`, icon('arrowRight', { size: 12 }))
        : h('span', { class: 'muted small' }, 'No attacks in 24h'),
      h('div', { class: 'site-actions' },
        st.editable ? null : changed
          ? h('span', { class: 'override-tag', title: `Defined in ${configPath}. Changed here: ${st.overrides.join(', ').replace(/_/g, ' ')}.` }, icon('edit', { size: 12 }), 'Changed here')
          : h('span', { class: 'file-tag', title: `Defined in ${configPath}. Protection settings can be changed here; the domain, upstream and HTTPS only in the file.` }, icon('fileCode', { size: 13 }), 'Config file'),
        st.configurable ? h('button', { class: 'btn btn-sm btn-ghost', type: 'button', onClick: () => siteForm(st, reload, configPath) }, icon('edit', { size: 14 }), 'Edit') : null,
        changed ? h('button', { class: 'icon-btn icon-btn-sm', type: 'button', 'aria-label': `Reset ${st.domain} to the config file`, title: 'Reset to the config file', onClick: () => resetSite(st, configPath, reload) }, icon('refresh', { size: 14 })) : null,
        st.editable ? h('button', { class: 'icon-btn icon-btn-sm danger', type: 'button', 'aria-label': `Delete ${st.domain}`, title: 'Delete', onClick: () => removeSite(st, reload) }, icon('trash', { size: 14 })) : null)));
}

function siteOptions(st) {
  const opts = [];
  const skip = st.skip_paths || [];
  if (skip.length) opts.push(h('span', { class: 'site-opt', title: skip.join('\n') }, `Skips ${skip.length} ${skip.length === 1 ? 'path' : 'paths'}`));
  if (st.inspect_static) opts.push(h('span', { class: 'site-opt' }, 'Inspects static files'));
  if (st.log_requests === false) opts.push(h('span', { class: 'site-opt' }, 'Request log off'));
  if (st.compress === false) opts.push(h('span', { class: 'site-opt' }, 'Compression off'));
  if (!opts.length) return null;
  return h('div', null, h('dt', null, icon('filter', { size: 14 }), 'Options'), h('dd', null, h('div', { class: 'site-opts' }, opts)));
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
    type: 'button', class: `seg-btn seg-${v}`, role: 'radio', 'aria-checked': String(st.mode === v),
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

function httpsState(st) {
  if (!st.https) return h('span', { class: 'muted' }, st.tls === 'off' ? 'Off' : 'Not available (HTTPS listener off)');
  const certs = st.certs || [];
  if (!certs.length) return h('span', { class: 'muted' }, 'Automatic');
  return h('ul', { class: 'certs' }, certs.map((c) => h('li', null, certLine(c))));
}

export function certLine(c) {
  const host = h('span', { class: 'mono' }, c.domain);
  switch (c.state) {
    case 'valid': return [h('span', { class: 'dot dot-ok', 'aria-hidden': 'true' }), host, h('span', { class: 'muted' }, ` · valid until ${dateOnly(c.expires)}`)];
    case 'pending': return [h('span', { class: 'dot dot-warn', 'aria-hidden': 'true' }), host, h('span', { class: 'muted' }, ' · certificate pending…')];
    case 'error': return [h('span', { class: 'dot dot-err', 'aria-hidden': 'true' }), host, h('span', { class: 'text-red' }, ` · error: ${c.error || 'unknown'}`)];
    default: return [h('span', { class: 'dot dot-off', 'aria-hidden': 'true' }), host, h('span', { class: 'muted' }, ' · no certificate')];
  }
}

function siteBody(st, overrides = {}) {
  return {
    domain: st.domain, aliases: st.aliases || [], upstream: st.upstream || [], mode: st.mode,
    paranoia: st.paranoia || 1, fail: st.fail || 'open', tls: st.tls || 'auto', headers: st.headers || 'basic',
    // Always sent, so changing one setting keeps the others (and their overrides).
    compress: st.compress !== false, skip_paths: st.skip_paths || [], inspect_static: !!st.inspect_static, log_requests: st.log_requests !== false,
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
export function checkPanel(getDomain, getUpstream) {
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
        if (r.upstream) app.set(kind(r.upstream), r.upstream.message || '');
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

function siteForm(st, reload, configPath = 'the config file') {
  const editing = !!st;
  const locked = new Set(st?.locked || []);
  const fromFile = editing && !st.editable;
  const v = st ? siteBody(st) : {
    domain: '', aliases: [], upstream: [], mode: 'monitor', paranoia: 1, fail: 'open', tls: 'auto', headers: 'basic',
    compress: true, skip_paths: [], inspect_static: false, log_requests: true,
  };
  openDialog(editing ? `Edit ${st.domain}` : 'Add a site', (close) => {
    const err = formError();
    const domain = h('input', { type: 'text', required: true, value: v.domain, placeholder: 'shop.example.com', disabled: editing, spellcheck: 'false', autocomplete: 'off' });
    const aliases = h('input', { type: 'text', value: v.aliases.join(', '), placeholder: 'www.example.com', spellcheck: 'false', autocomplete: 'off', disabled: locked.has('aliases') });
    const upstream = h('textarea', { rows: '2', required: true, placeholder: 'localhost:3000', spellcheck: 'false', class: 'mono', disabled: locked.has('upstream') });
    upstream.value = v.upstream.join('\n');
    const modeName = `mode-${Math.random().toString(36).slice(2, 8)}`;
    const modeCard = (value, title, text, ic) => h('label', { class: 'choice-card' },
      h('input', { type: 'radio', name: modeName, value, checked: v.mode === value }),
      h('span', { class: 'choice-ic' }, icon(ic, { size: 18 })),
      h('span', { class: 'choice-text' }, h('strong', null, title), h('span', { class: 'muted small' }, text)));
    const paranoia = h('input', { type: 'range', min: '1', max: '4', step: '1', value: String(v.paranoia), id: `par-${modeName}` });
    const parHint = h('div', { class: 'hint' }, PARANOIA[v.paranoia]);
    const parValue = h('output', { class: 'range-value mono-num' }, String(v.paranoia));
    paranoia.addEventListener('input', () => { parHint.textContent = PARANOIA[paranoia.value]; parValue.textContent = paranoia.value; });
    const tls = select('tls', [['auto', "Automatic (Let's Encrypt)"], ['off', 'Off']], v.tls);
    tls.disabled = locked.has('tls');
    const skipPaths = h('textarea', { rows: '3', placeholder: '/healthz\n/api/webhooks/stripe', spellcheck: 'false', class: 'mono' });
    skipPaths.value = v.skip_paths.join('\n');
    const logReq = switchRow(v.log_requests, 'Log every request', 'Show this site\'s traffic on the Requests page. Attacks are logged either way.');
    const inspectStatic = switchRow(v.inspect_static, 'Inspect static files', 'Images, scripts and styles are skipped by default to save CPU. Turn on if your app serves dynamic content under file extensions.');
    const compress = switchRow(v.compress, 'Compress responses', 'Gzip text responses (HTML, JSON, CSS, JS) for visitors that support it.');
    const headers = select('headers', [['basic', 'Basic (safe for every site)'], ['strict', 'Strict (adds a content security policy)'], ['off', 'Off']], v.headers);
    const fail = select('fail', [['open', 'Open: let traffic through'], ['closed', 'Closed: reject traffic']], v.fail);
    const check = checkPanel(() => (editing ? v.domain : domain.value.trim()), () => splitList(upstream.value)[0] || '');
    const btn = h('button', { class: 'btn btn-primary', type: 'submit' }, icon(editing ? 'check' : 'shield', { size: 16 }), editing ? 'Save changes' : 'Protect site');
    const section = (n, title, ...kids) => h('div', { class: 'form-step' },
      h('div', { class: 'form-step-head' }, h('span', { class: 'form-step-num' }, String(n)), h('span', null, title)), ...kids);
    return h('form', {
      class: 'form',
      onSubmit: (e) => {
        e.preventDefault();
        showFormError(err, null);
        const form = e.currentTarget;
        const body = {
          domain: editing ? v.domain : domain.value.trim(),
          aliases: splitList(aliases.value),
          upstream: splitList(upstream.value),
          mode: form.querySelector(`input[name="${modeName}"]:checked`)?.value || v.mode,
          paranoia: Number(paranoia.value), fail: fail.value, tls: tls.value, headers: headers.value,
          compress: compress.input.checked, inspect_static: inspectStatic.input.checked, log_requests: logReq.input.checked,
          skip_paths: skipPaths.value.split('\n').map((x) => x.trim()).filter(Boolean),
        };
        if (body.skip_paths.some((x) => !x.startsWith('/'))) return showFormError(err, new Error('Each path to skip starts with /, e.g. /healthz.'));
        if (!body.domain) return showFormError(err, new Error('Enter the domain of the site.'));
        if (!body.upstream.length) return showFormError(err, new Error('Enter the address of your app, e.g. localhost:3000.'));
        busy(btn, async () => {
          try {
            if (editing) await api(`/api/sites/${encodeURIComponent(v.domain)}`, { method: 'PUT', body });
            else await api('/api/sites', { method: 'POST', body });
            toast(editing ? 'Site saved' : `${body.domain} is now protected`, 'success');
            close();
            reload();
          } catch (ex) { showFormError(err, ex); }
        });
      },
    },
    err,
    fromFile ? h('div', { class: 'locked-note' }, icon('fileCode', { size: 16 }), h('span', null,
      'This site is defined in ', h('span', { class: 'mono' }, configPath),
      '. The domain, app address and HTTPS are set there. Changes you make here are layered on top, and you can reset them any time.')) : null,
    section(1, 'Where visitors go',
      field('Domain', domain, editing ? "The domain can't be changed. Add a new site instead." : 'The address visitors use.'),
      field('Other names (optional)', aliases, locked.has('aliases') ? 'Set in the config file.' : 'Comma separated, e.g. www.example.com')),
    section(2, 'Where your app runs',
      field('App address', upstream, locked.has('upstream') ? 'Set in the config file.' : 'Where your app listens. Several addresses (one per line) are load-balanced.')),
    section(3, 'Check the connection', check.el),
    section(4, 'Choose protection',
      h('fieldset', { class: 'fieldset' }, h('legend', { class: 'sr-only' }, 'Mode'),
        h('div', { class: 'choice-grid choice-grid-3' },
          modeCard('monitor', 'Monitor', 'Log attacks, never block.', 'eye'),
          modeCard('block', 'Block', 'Stop attacks.', 'ban'),
          modeCard('off', 'Off', 'Proxy only, no inspection.', 'close'))),
      h('details', { class: 'advanced' },
        h('summary', null, icon('chevronRight', { size: 14, cls: 'adv-chev' }), 'Advanced settings'),
        h('div', { class: 'advanced-body' },
          h('div', { class: 'form-row' }, field('HTTPS', tls), field('Security headers', headers)),
          h('div', { class: 'field' },
            h('label', { for: paranoia.id }, 'Paranoia level ', parValue),
            paranoia, parHint),
          field('If inspection fails', fail, 'Open keeps your site up if the firewall has a problem; closed is safer but can cause outages.'),
          field('Paths to skip (optional)', skipPaths, 'One per line. Requests to these paths, and anything below them, are passed to your app without inspection. Use for health checks and trusted webhooks.'),
          h('div', { class: 'option-list' }, logReq.el, inspectStatic.el, compress.el)))),
    h('div', { class: 'form-actions' },
      h('button', { class: 'btn', type: 'button', onClick: close }, 'Cancel'),
      btn));
  }, { wide: true, iconName: editing ? 'edit' : 'globe', description: editing ? 'Changes apply immediately, without a restart.' : 'Put HostWall in front of a website. It takes about a minute.' });
}

