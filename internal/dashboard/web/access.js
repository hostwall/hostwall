// Access page: IP block and allow rules, and the "Block this IP" dialog
// used from attacks and requests.
import {
  h, clear, api, qs, fullDate, relTime, toDate, skeleton, empty, errorBox, toast, reportError, field, busy, formError,
  showFormError, confirmDialog, openDialog, segmented, siteNames, badge, copyButton,
} from './lib.js';
import { icon } from './icons.js';
import { loadGeo, countryName, countryChip, countryCodes, geoState } from './geo.js';

const EXPIRY = [
  [0, 'Never'], [3600, '1 hour'], [86400, '24 hours'], [7 * 86400, '7 days'], [30 * 86400, '30 days'], [90 * 86400, '90 days'],
];

const FILTERS = [['', 'All'], ['block', 'Blocked'], ['challenge', 'Checked'], ['allow', 'Always allowed'], ['country', 'Countries']];

/** ruleLabel names what a rule covers: an address, a range or a country. */
export const ruleLabel = (r) => (r.country ? countryName(r.country) : shortCIDR(r.cidr));

export async function renderAccess(main, ctx, params) {
  let filter = FILTERS.some(([v]) => v === params.get('action')) ? params.get('action') : '';
  const body = h('div', { class: 'stack' }, skeleton('table', 5));
  const tabs = h('div');
  const addBtn = h('button', { class: 'btn btn-primary', type: 'button', onClick: () => ruleDialog({ onDone: load }) },
    icon('plus', { size: 16 }), 'Add rule');
  clear(main,
    h('div', { class: 'page-head' },
      h('div', null, h('h1', null, 'Access rules'),
        h('p', { class: 'page-sub' }, 'Block or check IP addresses, ranges and countries, or always let trusted addresses through.')),
      addBtn),
    tabs,
    body);

  let rules = [];
  let yourIP = '';
  function draw() {
    const counts = { block: rules.filter((r) => r.action === 'block').length, challenge: rules.filter((r) => r.action === 'challenge').length, allow: rules.filter((r) => r.action === 'allow').length, country: rules.filter((r) => r.country).length };
    tabs.replaceChildren(rules.length ? h('div', { class: 'filterbar' },
      segmented(FILTERS.map(([v, label]) => [v, v ? `${label} (${counts[v]})` : `${label} (${rules.length})`]), filter, (v) => {
        filter = v;
        history.replaceState(null, '', `#/access${qs({ action: v })}`);
        draw();
      }, 'Show rules')) : '');
    if (!rules.length) {
      body.replaceChildren(h('div', { class: 'card' }, empty({ icon: 'ban', title: 'No access rules yet' },
        'Block an address or a whole country that keeps attacking you, or always allow your office or monitoring service. You can also block an IP straight from an attack or a request.',
        h('button', { class: 'btn btn-primary', type: 'button', onClick: () => ruleDialog({ onDone: load }) }, icon('plus', { size: 16 }), 'Add rule'),
        h('a', { class: 'btn', href: '#/attacks' }, 'Go to Attacks', icon('arrowRight', { size: 14 })))));
      return;
    }
    const shown = rules.filter((r) => !filter || (filter === 'country' ? r.country : r.action === filter));
    body.replaceChildren(
      h('section', { class: 'card' },
        h('div', { class: 'table-scroll' }, h('table', { class: 'table access-table' },
          h('thead', null, h('tr', null,
            h('th', { scope: 'col' }, 'Address or range'), h('th', { scope: 'col' }, 'Rule'), h('th', { scope: 'col' }, 'Site'),
            h('th', { scope: 'col' }, 'Expires'), h('th', { scope: 'col' }, 'Note'), h('th', { scope: 'col' }, 'Added'),
            h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, 'Actions')))),
          h('tbody', null, shown.length ? shown.map(row) : h('tr', null, h('td', { colspan: '7', class: 'muted center' }, 'No rules of this kind.')))))),
      h('p', { class: 'muted small note-line' }, icon('info', { size: 14 }), h('span', null,
        'Address rules come before country rules, and "always allow" wins over "block", which wins over "check", so an allowed address gets in even from a blocked country. Checked visitors get a short browser check once, then reach the site as usual. Allowed addresses skip attack inspection. Sites in monitor mode only record blocked addresses; sites that are off ignore these rules.',
        yourIP ? [' Your address: ', h('span', { class: 'mono' }, yourIP), '.'] : null)));
  }

  function row(r) {
    const expires = toDate(r.expires_at);
    return h('tr', { class: r.expired ? 'row-expired' : null },
      h('td', { 'data-label': 'Address' }, r.country
        ? countryChip(r.country, { withName: true })
        : h('span', { class: 'prop-ip' }, h('span', { class: 'mono' }, shortCIDR(r.cidr)),
          copyButton(shortCIDR(r.cidr), 'Copy address', { cls: 'icon-btn icon-btn-sm' }))),
      h('td', { 'data-label': 'Rule' }, r.action === 'allow'
        ? badge('ok', 'Always allow', true)
        : r.action === 'challenge' ? badge('check', 'Check visitors', true) : badge('block', 'Block', true)),
      h('td', { 'data-label': 'Site' }, r.site ? r.site : h('span', { class: 'scope-all' }, 'all sites')),
      h('td', { 'data-label': 'Expires', class: 'small' }, expires
        ? (r.expired ? h('span', { class: 'muted' }, 'expired') : h('time', { datetime: r.expires_at, title: fullDate(expires) }, untilText(expires)))
        : h('span', { class: 'muted' }, 'never')),
      h('td', { 'data-label': 'Note', class: 'wrap' }, r.note || h('span', { class: 'muted' }, '—')),
      h('td', { 'data-label': 'Added', class: 'small' },
        h('time', { datetime: r.created_at, title: fullDate(r.created_at) }, relTime(r.created_at)),
        r.created_by ? h('div', { class: 'muted' }, r.created_by) : null),
      h('td', { class: 'right nowrap' },
        h('a', { class: 'icon-btn icon-btn-sm', href: `#/requests${qs(r.country ? { country: r.country } : { ip: firstIP(r.cidr) })}`, title: r.country ? 'Requests from this country' : 'Requests from this address', 'aria-label': `Requests from ${ruleLabel(r)}` }, icon('activity', { size: 14 })),
        h('button', { class: 'icon-btn icon-btn-sm danger', type: 'button', title: 'Delete', 'aria-label': `Delete rule for ${ruleLabel(r)}`, onClick: () => remove(r) }, icon('trash', { size: 14 }))));
  }

  async function remove(r) {
    const ok = await confirmDialog({
      title: 'Delete this rule?',
      text: r.action === 'allow'
        ? `${ruleLabel(r)} will be inspected for attacks again${r.site ? ` on ${r.site}` : ''}.`
        : r.action === 'challenge'
          ? `Visitors from ${ruleLabel(r)} won't be checked any more${r.site ? ` on ${r.site}` : ''}.`
          : `Visitors from ${ruleLabel(r)} will be able to reach ${r.site || 'your sites'} again.`,
      confirm: 'Delete rule',
    });
    if (!ok) return;
    try {
      await api(`/api/access/${Number(r.id)}`, { method: 'DELETE' });
      toast('Rule deleted', 'success');
      load();
    } catch (err) { reportError(err); }
  }

  async function load() {
    try {
      const [data] = await Promise.all([api('/api/access'), loadGeo().catch(() => null)]);
      if (!ctx.alive) return;
      rules = data.rules || [];
      yourIP = data.your_ip || '';
      draw();
    } catch (err) {
      if (ctx.alive) body.replaceChildren(errorBox(err, load));
    }
  }
  await load();
}

/** shortCIDR drops the /32 or /128 of a single address. */
export function shortCIDR(c) {
  const s = String(c || '');
  return s.replace(s.includes(':') ? /\/128$/ : /\/32$/, '');
}

function firstIP(c) { return String(c || '').split('/')[0]; }

function untilText(d) {
  const ms = d.getTime() - Date.now();
  if (ms <= 0) return 'expired';
  const m = Math.round(ms / 60000);
  if (m < 60) return `in ${m} min`;
  const hrs = Math.round(m / 60);
  if (hrs < 48) return `in ${hrs} h`;
  return `in ${Math.round(hrs / 24)} days`;
}

/**
 * ruleDialog adds an access rule. Pass ip (or country) and site to prefill
 * it, e.g. from an attack ("Block this IP") or an insight.
 */
export async function ruleDialog({ ip = '', country = '', site = '', action = 'block', onDone } = {}) {
  let names = [];
  try { names = await siteNames(); } catch { /* the select still offers all sites */ }
  try { await loadGeo(); } catch { /* country names fall back to codes */ }
  const fixed = ip || country;
  openDialog(ip ? `Block ${ip}?` : country ? `Block ${countryName(country)}?` : 'Add access rule', (close) => {
    const err = formError();
    let act = country ? 'country' : action === 'challenge' ? 'block' : action;
    let verb = action === 'challenge' ? 'challenge' : 'block';
    const geoOff = geoState()?.mode === 'off';
    const ctry = h('select', { class: 'select' }, h('option', { value: '' }, 'Choose a country'),
      countryCodes().map((c) => h('option', { value: c, selected: c === country }, `${countryName(c)} (${c})`)));
    const ctryField = field('Country', ctry, geoOff ? 'Country rules need geolocation: set server.geoip to auto.' : 'Every visitor whose address is in this country gets the block page. Allowed addresses still get in.');
    const addrField = h('div');
    const addr = h('input', { type: 'text', value: ip, required: true, spellcheck: 'false', autocomplete: 'off', placeholder: '203.0.113.7 or 203.0.113.0/24', class: 'mono' });
    const siteSel = h('select', { class: 'select' },
      h('option', { value: '' }, 'All sites'),
      names.map((n) => h('option', { value: n, selected: n === site }, n)));
    const exp = h('select', { class: 'select' }, EXPIRY.map(([v, label]) => h('option', { value: String(v) }, label)));
    const note = h('input', { type: 'text', maxlength: '200', placeholder: ip ? 'e.g. Scanning for .env files' : 'e.g. Office network' });
    const btn = h('button', { class: 'btn btn-danger', type: 'submit' }, icon('ban', { size: 16 }), 'Block');
    const sync = () => {
      const check = act !== 'allow' && verb === 'challenge';
      btn.className = act === 'allow' || check ? 'btn btn-primary' : 'btn btn-danger';
      btn.replaceChildren(icon(act === 'allow' ? 'check' : check ? 'shield' : 'ban', { size: 16 }),
        act === 'allow' ? 'Always allow' : check ? 'Check visitors' : act === 'country' ? 'Block country' : 'Block');
      verbField.hidden = act === 'allow';
      const ch = ctryField.querySelector('.hint');
      if (ch && !geoOff) ch.textContent = check ? 'Every visitor whose address is in this country gets a browser check first. Allowed addresses still get in.' : 'Every visitor whose address is in this country gets the block page. Allowed addresses still get in.';
      hint.textContent = act === 'allow'
        ? 'Requests from this address skip attack inspection. Only use it for addresses you trust.'
        : check
          ? "Visitors get a short browser check before they reach the site, once an hour by default. People pass without doing anything; most bots and scripts don't. Choose the kind of check in Settings."
        : act === 'country'
          ? 'Use this for countries you don\'t serve. Search engines crawling from there are blocked too.'
          : 'Requests from this address get the block page. Your dashboard is not affected.';
      addr.required = act !== 'country';
      if (!fixed) {
        addrField.hidden = act === 'country';
        ctryField.hidden = act !== 'country';
      }
    };
    const hint = h('p', { class: 'muted small' });
    const seg = segmented([['block', 'IP address', 'network'], ['country', 'Country', 'globe'], ['allow', 'Always allow', 'check']], act, (v) => { act = v; sync(); }, 'Rule');
    const verbField = h('div', { class: 'field' }, h('div', { class: 'label' }, 'What happens'),
      segmented([['block', 'Block', 'ban'], ['challenge', 'Check visitors', 'shield']], verb, (v) => { verb = v; sync(); }, 'What happens'));
    addrField.append(field('IP address or range', addr, 'A single address, or a range in CIDR form such as 203.0.113.0/24.'));
    if (country) ctryField.hidden = true;
    sync();
    const form = h('form', {
      class: 'form',
      onSubmit: (e) => {
        e.preventDefault();
        showFormError(err, null);
        busy(btn, async () => {
          try {
            const body = act === 'country'
              ? { country: ctry.value, site: siteSel.value, action: verb, note: note.value.trim(), expires_in: Number(exp.value) }
              : { ip: addr.value.trim(), site: siteSel.value, action: act === 'allow' ? 'allow' : verb, note: note.value.trim(), expires_in: Number(exp.value) };
            if (act === 'country' && !body.country) throw new Error('Choose a country.');
            const r = await api('/api/access', { method: 'POST', body });
            const what = r.rule ? ruleLabel(r.rule) : body.ip;
            toast(act === 'allow' ? `${what} is always allowed` : body.action === 'challenge' ? `Visitors from ${what} will be checked` : `${what} is blocked`, 'success');
            if (r.includes_you && act !== 'allow' && body.action !== 'challenge') toast(act === 'country' ? 'You are in this country. Your dashboard still works, but you may be blocked from your sites.' : 'This range includes your own address. Your dashboard still works, but you may be blocked from your sites.', 'info');
            close();
            onDone?.(r.rule);
          } catch (ex) { showFormError(err, ex); }
        });
      },
    },
    fixed ? null : h('div', { class: 'field' }, h('div', { class: 'label' }, 'Rule for'), seg),
    verbField,
    ip ? null : addrField,
    ip ? null : ctryField,
    h('div', { class: 'form-row' }, field('Applies to', siteSel), field('Expires', exp)),
    field('Note (optional)', note),
    hint,
    err,
    h('div', { class: 'form-actions' }, h('button', { class: 'btn', type: 'button', onClick: close }, 'Cancel'), btn));
    if (ip) { addr.type = 'hidden'; form.append(addr); }
    if (country) addrField.hidden = true;
    setTimeout(() => (fixed ? note : addr).focus(), 50);
    return form;
  }, {
    iconName: 'ban',
    description: ip ? 'Block requests from this address, or check that its visitors are people.' : country ? 'Block visitors from this country, or check that they are people.' : 'Block or check an address, a range or a country, or always let an address through.',
  });
}

