// Access page: block, check and allow rules for addresses, countries,
// networks, hostnames, user agents and paths, and the "Block this IP"
// dialog used from attacks and requests.
import {
  h, clear, api, qs, fullDate, relTime, toDate, skeleton, empty, errorBox, toast, reportError, field, busy, formError,
  showFormError, confirmDialog, openDialog, segmented, siteNames, badge, copyButton,
} from './lib.js';
import { icon } from './icons.js';
import { loadGeo, countryName, countryChip, countryCodes, geoState } from './geo.js';

const EXPIRY = [
  [0, 'Never'], [3600, '1 hour'], [86400, '24 hours'], [7 * 86400, '7 days'], [30 * 86400, '30 days'], [90 * 86400, '90 days'],
];

const FILTERS = [['', 'All'], ['block', 'Blocked'], ['challenge', 'Checked'], ['allow', 'Always allowed']];

/** KINDS describes what a rule can match. */
export const KINDS = {
  ip: {
    label: 'IP address or range', short: 'Address', icon: 'network', allow: true,
    placeholder: '203.0.113.7 or 203.0.113.0/24', hint: 'A single address, or a range in CIDR form such as 203.0.113.0/24.',
  },
  country: { label: 'Country', short: 'Country', icon: 'globe' },
  asn: {
    label: 'Network (ASN)', short: 'Network', icon: 'server',
    placeholder: 'AS64500', hint: 'A network’s number, such as AS64500, covers every address the network uses: handy for a hosting provider that keeps sending attacks. A whois lookup of an address shows its network.',
  },
  host: {
    label: 'Hostname', short: 'Hostname', icon: 'link', allow: true,
    placeholder: 'crawler.example.com', hint: 'Matches visitors whose address has this reverse DNS name, or a name under it, and whose name points back to the address, so it can’t be faked. Looked up once a day per address.',
  },
  ua: {
    label: 'User agent', short: 'User agent', icon: 'bot',
    placeholder: 'sqlmap', hint: 'Matches requests whose User-Agent contains this text, in any case. Anyone can send any user agent, so this stops tools that say who they are.',
  },
  path: {
    label: 'URL path', short: 'Path', icon: 'link',
    placeholder: '/wp-admin', hint: 'Matches the path and everything below it, in any case: /wp-admin covers /wp-admin/setup.php but not /wp-admin-old.',
  },
};

/** kindOf returns a rule's kind, for rules stored before kinds existed. */
const kindOf = (r) => r.kind || (r.country ? 'country' : 'ip');

/** ruleLabel names what a rule covers: an address, a range, a country, a network, a name, a user agent or a path. */
export function ruleLabel(r) {
  switch (kindOf(r)) {
    case 'country': return countryName(r.country);
    case 'asn': return `AS${r.value}`;
    case 'host': return r.value;
    case 'ua': return `user agent “${r.value}”`;
    case 'path': return r.value;
    default: return shortCIDR(r.cidr);
  }
}

/** ruleTarget shows what a rule covers, for tables and panels. */
export function ruleTarget(r, { copy = false } = {}) {
  const k = kindOf(r);
  if (k === 'country') return countryChip(r.country, { withName: true });
  const text = k === 'ip' ? shortCIDR(r.cidr) : k === 'asn' ? `AS${r.value}` : r.value;
  return h('span', { class: 'rule-target' },
    k === 'ip' ? null : h('span', { class: 'rule-kind' }, KINDS[k]?.short || k),
    h('span', { class: 'mono' }, text),
    copy ? copyButton(text, 'Copy', { cls: 'icon-btn icon-btn-sm' }) : null);
}

export async function renderAccess(main, ctx, params) {
  let filter = FILTERS.some(([v]) => v === params.get('action')) ? params.get('action') : '';
  const body = h('div', { class: 'stack' }, skeleton('table', 5));
  const tabs = h('div');
  const addBtn = h('button', { class: 'btn btn-primary', type: 'button', onClick: () => ruleDialog({ onDone: load }) },
    icon('plus', { size: 16 }), 'Add rule');
  clear(main,
    h('div', { class: 'page-head' },
      h('div', null, h('h1', null, 'Access rules'),
        h('p', { class: 'page-sub' }, 'Block or check addresses, countries, networks, hostnames, user agents or paths, or always let trusted visitors through.')),
      addBtn),
    tabs,
    body);

  let rules = [];
  let yourIP = '';
  let asn = null;
  function draw() {
    const counts = { block: 0, challenge: 0, allow: 0 };
    rules.forEach((r) => { counts[r.action] = (counts[r.action] || 0) + 1; });
    tabs.replaceChildren(rules.length ? h('div', { class: 'filterbar' },
      segmented(FILTERS.map(([v, label]) => [v, v ? `${label} (${counts[v]})` : `${label} (${rules.length})`]), filter, (v) => {
        filter = v;
        history.replaceState(null, '', `#/access${qs({ action: v })}`);
        draw();
      }, 'Show rules')) : '');
    if (!rules.length) {
      body.replaceChildren(h('div', { class: 'card' }, empty({ icon: 'ban', title: 'No access rules yet' },
        'Block an address, a country or a network that keeps attacking you, check visitors on a path bots hammer, or always allow your office or monitoring service. You can also block an IP straight from an attack or a request.',
        h('button', { class: 'btn btn-primary', type: 'button', onClick: () => ruleDialog({ onDone: load }) }, icon('plus', { size: 16 }), 'Add rule'),
        h('a', { class: 'btn', href: '#/attacks' }, 'Go to Attacks', icon('arrowRight', { size: 14 })))));
      return;
    }
    const shown = rules.filter((r) => !filter || r.action === filter);
    const asnWaiting = asn && asn.mode !== 'off' && !asn.loaded && rules.some((r) => r.kind === 'asn');
    body.replaceChildren(...[
      asnWaiting ? h('div', { class: 'banner banner-info' }, icon('info', { size: 18 }), h('div', { class: 'banner-body' },
        h('strong', null, 'Getting the network database'),
        h('span', { class: 'small' }, asn.error ? `It couldn’t be downloaded yet: ${asn.error}. Network rules start working once it is.` : 'Network rules start working once it’s downloaded, usually within a minute.'))) : null,
      h('section', { class: 'card' },
        h('div', { class: 'table-scroll' }, h('table', { class: 'table access-table' },
          h('thead', null, h('tr', null,
            h('th', { scope: 'col' }, 'Matches'), h('th', { scope: 'col' }, 'Rule'), h('th', { scope: 'col' }, 'Site'),
            h('th', { scope: 'col' }, 'Expires'), h('th', { scope: 'col' }, 'Note'), h('th', { scope: 'col' }, 'Added'),
            h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, 'Actions')))),
          h('tbody', null, shown.length ? shown.map(row) : h('tr', null, h('td', { colspan: '7', class: 'muted center' }, 'No rules of this kind.')))))),
      h('p', { class: 'muted small note-line' }, icon('info', { size: 14 }), h('span', null,
        '"Always allow" wins over "block", which wins over "check", so an allowed address gets in even from a blocked country or network. Checked visitors get a short browser check once, then reach the site as usual. Allowed visitors skip attack inspection. Sites in monitor mode only record what would be blocked; sites that are off ignore these rules.',
        yourIP ? [' Your address: ', h('span', { class: 'mono' }, yourIP), '.'] : null)),
      asn?.attribution && rules.some((r) => r.kind === 'asn') ? h('p', { class: 'muted small' }, asn.attribution) : null,
    ].filter(Boolean));
  }

  function row(r) {
    const expires = toDate(r.expires_at);
    const k = kindOf(r);
    const requests = k === 'country' ? { country: r.country } : k === 'ip' ? { ip: firstIP(r.cidr) } : null;
    return h('tr', { class: r.expired ? 'row-expired' : null },
      h('td', { 'data-label': 'Matches' }, ruleTarget(r, { copy: k === 'ip' })),
      h('td', { 'data-label': 'Rule' }, r.action === 'allow'
        ? badge('ok', 'Always allow', true)
        : r.action === 'challenge' ? badge('check', 'Check visitors', true)
          : r.created_by === 'HostWall' ? h('span', { title: 'Added by an automatic ban' }, badge('block', 'Banned', true)) : badge('block', 'Block', true)),
      h('td', { 'data-label': 'Site' }, r.site ? r.site : h('span', { class: 'scope-all' }, 'all sites')),
      h('td', { 'data-label': 'Expires', class: 'small' }, expires
        ? (r.expired ? h('span', { class: 'muted' }, 'expired') : h('time', { datetime: r.expires_at, title: fullDate(expires) }, untilText(expires)))
        : h('span', { class: 'muted' }, 'never')),
      h('td', { 'data-label': 'Note', class: 'wrap' }, r.note || h('span', { class: 'muted' }, '—')),
      h('td', { 'data-label': 'Added', class: 'small' },
        h('time', { datetime: r.created_at, title: fullDate(r.created_at) }, relTime(r.created_at)),
        r.created_by ? h('div', { class: 'muted' }, r.created_by) : null),
      h('td', { class: 'right nowrap' },
        requests ? h('a', { class: 'icon-btn icon-btn-sm', href: `#/requests${qs(requests)}`, title: k === 'country' ? 'Requests from this country' : 'Requests from this address', 'aria-label': `Requests from ${ruleLabel(r)}` }, icon('activity', { size: 14 })) : null,
        h('button', { class: 'icon-btn icon-btn-sm danger', type: 'button', title: 'Delete', 'aria-label': `Delete rule for ${ruleLabel(r)}`, onClick: () => remove(r) }, icon('trash', { size: 14 }))));
  }

  async function remove(r) {
    const who = kindOf(r) === 'path' ? `Requests for ${r.value}` : `Visitors from ${ruleLabel(r)}`;
    const ok = await confirmDialog({
      title: 'Delete this rule?',
      text: r.action === 'allow'
        ? `${ruleLabel(r)} will be inspected for attacks again${r.site ? ` on ${r.site}` : ''}.`
        : r.action === 'challenge'
          ? `${who} won't be checked any more${r.site ? ` on ${r.site}` : ''}.`
          : `${who} will be able to reach ${r.site || 'your sites'} again.`,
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
      asn = data.asn || null;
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
 * ruleDialog adds an access rule. Pass ip, country or kind and value, and
 * site, to prefill it, e.g. from an attack ("Block this IP") or an insight.
 */
export async function ruleDialog({ ip = '', country = '', kind = '', value = '', site = '', action = 'block', onDone } = {}) {
  let names = [];
  try { names = await siteNames(); } catch { /* the select still offers all sites */ }
  try { await loadGeo(); } catch { /* country names fall back to codes */ }
  let k = ip ? 'ip' : country ? 'country' : KINDS[kind] ? kind : 'ip';
  const fixed = Boolean(ip || country);
  const title = ip ? `Block ${ip}?` : country ? `Block ${countryName(country)}?` : 'Add access rule';
  openDialog(title, (close) => {
    const err = formError();
    let verb = ['block', 'challenge', 'allow'].includes(action) ? action : 'block';
    const geoOff = geoState()?.mode === 'off';
    const kindSel = h('select', { class: 'select', 'aria-label': 'Match' },
      Object.entries(KINDS).map(([v, d]) => h('option', { value: v, selected: v === k }, d.label)));
    const ctry = h('select', { class: 'select' }, h('option', { value: '' }, 'Choose a country'),
      countryCodes().map((c) => h('option', { value: c, selected: c === country }, `${countryName(c)} (${c})`)));
    const ctryField = field('Country', ctry, geoOff ? 'Country rules need geolocation: set server.geoip to auto.' : 'Every visitor whose address is in this country. Allowed addresses still get in.');
    const input = h('input', { type: 'text', value: ip || value, required: true, spellcheck: 'false', autocomplete: 'off', class: 'mono' });
    const inputField = field('IP address or range', input, KINDS.ip.hint);
    const siteSel = h('select', { class: 'select' },
      h('option', { value: '' }, 'All sites'),
      names.map((n) => h('option', { value: n, selected: n === site }, n)));
    const exp = h('select', { class: 'select' }, EXPIRY.map(([v, label]) => h('option', { value: String(v) }, label)));
    const note = h('input', { type: 'text', maxlength: '200', placeholder: ip ? 'e.g. Scanning for .env files' : 'e.g. Office network' });
    const btn = h('button', { class: 'btn btn-danger', type: 'submit' }, icon('ban', { size: 16 }), 'Block');
    const hint = h('p', { class: 'muted small' });
    const verbSeg = segmented([['block', 'Block', 'ban'], ['challenge', 'Check visitors', 'shield'], ['allow', 'Always allow', 'check']], verb, (v) => { verb = v; sync(); }, 'What happens');
    const allowBtn = verbSeg.querySelector('[data-v="allow"]');
    const sync = () => {
      const d = KINDS[k];
      if (verb === 'allow' && !d.allow) {
        verb = 'block';
        verbSeg.querySelectorAll('.seg-btn').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.v === 'block')));
      }
      allowBtn.hidden = !d.allow;
      const isCountry = k === 'country';
      ctryField.hidden = !isCountry || Boolean(ip);
      inputField.hidden = isCountry || Boolean(ip);
      input.required = !isCountry;
      if (!isCountry) {
        inputField.querySelector('label').textContent = d.label;
        input.placeholder = d.placeholder;
        const fh = inputField.querySelector('.hint');
        if (fh) fh.textContent = d.hint;
      }
      btn.className = verb === 'block' ? 'btn btn-danger' : 'btn btn-primary';
      btn.replaceChildren(icon(verb === 'allow' ? 'check' : verb === 'challenge' ? 'shield' : 'ban', { size: 16 }),
        verb === 'allow' ? 'Always allow' : verb === 'challenge' ? 'Check visitors' : isCountry ? 'Block country' : 'Block');
      hint.textContent = verb === 'allow'
        ? (k === 'host' ? 'Visitors with this checked hostname skip every other rule and attack inspection. Only use it for networks you trust.' : 'Requests from this address skip attack inspection. Only use it for addresses you trust.')
        : verb === 'challenge'
          ? "Visitors get a short browser check before they reach the site, once an hour by default. People pass without doing anything; most bots and scripts don't. Choose the kind of check in Settings."
          : isCountry
            ? 'Use this for countries you don\'t serve. Search engines crawling from there are blocked too.'
            : k === 'path'
              ? 'Every request for this path gets the block page, unless it comes from an always-allowed address. Your dashboard is not affected.'
              : 'Matching requests get the block page. Your dashboard is not affected.';
    };
    kindSel.addEventListener('change', () => { k = kindSel.value; input.value = ''; sync(); });
    sync();
    const form = h('form', {
      class: 'form',
      onSubmit: (e) => {
        e.preventDefault();
        showFormError(err, null);
        busy(btn, async () => {
          try {
            const base = { site: siteSel.value, action: verb, note: note.value.trim(), expires_in: Number(exp.value) };
            const body = k === 'country' ? { ...base, country: ctry.value }
              : k === 'ip' ? { ...base, ip: input.value.trim() }
                : { ...base, kind: k, value: input.value.trim() };
            if (k === 'country' && !body.country) throw new Error('Choose a country.');
            const r = await api('/api/access', { method: 'POST', body });
            const what = r.rule ? ruleLabel(r.rule) : body.ip;
            toast(verb === 'allow' ? `${what} is always allowed` : verb === 'challenge' ? `Visitors matching ${what} will be checked` : `${what} is blocked`, 'success');
            if (r.includes_you && verb === 'block') {
              toast(k === 'country' ? 'You are in this country. Your dashboard still works, but you may be blocked from your sites.'
                : k === 'ua' ? 'Your browser’s user agent matches. Your dashboard still works, but you may be blocked from your sites.'
                  : k === 'asn' ? 'Your address is in this network. Your dashboard still works, but you may be blocked from your sites.'
                    : 'This range includes your own address. Your dashboard still works, but you may be blocked from your sites.', 'info');
            }
            close();
            onDone?.(r.rule);
          } catch (ex) { showFormError(err, ex); }
        });
      },
    },
    fixed ? null : field('Match', kindSel),
    h('div', { class: 'field' }, h('div', { class: 'label' }, 'What happens'), verbSeg),
    inputField,
    ctryField,
    h('div', { class: 'form-row' }, field('Applies to', siteSel), field('Expires', exp)),
    field('Note (optional)', note),
    hint,
    err,
    h('div', { class: 'form-actions' }, h('button', { class: 'btn', type: 'button', onClick: close }, 'Cancel'), btn));
    setTimeout(() => (fixed ? note : kindSel).focus(), 50);
    return form;
  }, {
    iconName: 'ban',
    description: ip ? 'Block requests from this address, or check that its visitors are people.'
      : country ? 'Block visitors from this country, or check that they are people.'
        : 'Block or check visitors by address, country, network, hostname, user agent or path, or always let trusted ones through.',
  });
}
