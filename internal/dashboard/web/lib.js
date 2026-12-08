// Shared helpers: DOM building, API access, formatting, toasts and dialogs.
// SECURITY: every piece of dynamic text goes through textContent/createTextNode
// or setAttribute. Nothing here uses innerHTML.
import { icon } from './icons.js';

const SVG_NS = 'http://www.w3.org/2000/svg';
const PROPS = new Set(['value', 'checked', 'disabled', 'selected', 'open', 'indeterminate']);
// External links are only ever built from site domains the admin configured;
// even so, allow nothing but plain http(s) URLs without quotes, spaces or
// angle brackets.
const SAFE_URL = /^https?:\/\/[A-Za-z0-9.-]+(:\d{1,5})?(\/[A-Za-z0-9\-._~%!$&()*+,;=:@/?]*)?$/;

function setAttrs(el, attrs) {
  if (!attrs) return;
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) {
      if (typeof v !== 'function') throw new Error('event handlers must be functions');
      el.addEventListener(k.slice(2).toLowerCase(), v);
    } else if (k === 'class') {
      el.setAttribute('class', Array.isArray(v) ? v.filter(Boolean).join(' ') : v);
    } else if (k === 'style' && typeof v === 'object') {
      for (const [prop, val] of Object.entries(v)) {
        if (prop.startsWith('--')) el.style.setProperty(prop, String(val));
        else el.style[prop] = val;
      }
    } else if (k === 'href' || k === 'src' || k === 'xlink:href') {
      const str = String(v);
      // Only in-app hash links, safe http(s) links and our own QR data URLs.
      const ok = k === 'href' ? str.startsWith('#/') || SAFE_URL.test(str) : str.startsWith('data:image/png;base64,');
      if (ok) el.setAttribute(k, str);
      if (ok && k === 'href' && !str.startsWith('#/')) {
        el.setAttribute('rel', 'noopener noreferrer');
        el.setAttribute('target', '_blank');
      }
    } else if (PROPS.has(k)) {
      el[k] = v;
    } else {
      el.setAttribute(k, v === true ? '' : String(v));
    }
  }
}

function addChildren(el, children) {
  for (const c of children) {
    if (c == null || c === false || c === true) continue;
    if (Array.isArray(c)) addChildren(el, c);
    else if (c instanceof Node) el.appendChild(c);
    else el.appendChild(document.createTextNode(String(c)));
  }
}

/** h builds an HTML element. Strings become text nodes, never markup. */
export function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  setAttrs(el, attrs);
  addChildren(el, children);
  return el;
}

/** s builds an SVG element. */
export function s(tag, attrs, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  setAttrs(el, attrs);
  addChildren(el, children);
  return el;
}

export function clear(el, ...children) {
  el.replaceChildren();
  addChildren(el, children);
  return el;
}

// ---------- API ----------

export class ApiError extends Error {
  constructor(message, status, data = null) {
    super(message);
    this.status = status;
    this.data = data; // the JSON error body, e.g. { need_code: true }
  }
}

let onUnauthorized = () => {};
export function setUnauthorizedHandler(fn) { onUnauthorized = fn; }
let onForbidden = () => {};
export function setForbiddenHandler(fn) { onForbidden = fn; }

// Endpoints where 401 means "wrong credentials", not "session expired".
const AUTH_PATHS = ['/api/login', '/api/account/password', '/api/account/2fa/'];

export async function api(path, { method = 'GET', body } = {}) {
  const opts = { method, credentials: 'same-origin', headers: { Accept: 'application/json' } };
  if (method !== 'GET') {
    opts.headers['X-Hostwall'] = '1';
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body ?? {});
  }
  let res;
  try {
    res = await fetch(path, opts);
  } catch {
    throw new ApiError("Can't reach HostWall. Check your connection and try again.", 0);
  }
  let data = null;
  try { data = await res.json(); } catch { /* empty or non-JSON body */ }
  if (res.status === 401 && !AUTH_PATHS.some((p) => path.startsWith(p))) {
    onUnauthorized();
    const err = new ApiError('Your session has ended. Please sign in again.', 401);
    err.silent = true;
    throw err;
  }
  if (res.status === 403 && data && data.must_change_password) {
    onForbidden();
    const err = new ApiError('Choose a new password first.', 403, data);
    err.silent = true;
    throw err;
  }
  if (!res.ok) {
    const msg = (data && typeof data.error === 'string' && data.error) || `Something went wrong (HTTP ${res.status}).`;
    throw new ApiError(msg.charAt(0).toUpperCase() + msg.slice(1), res.status, data);
  }
  return data ?? {};
}

export function qs(params) {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v != null && v !== '') u.set(k, String(v));
  const str = u.toString();
  return str ? '?' + str : '';
}

// ---------- formatting ----------

const nf = new Intl.NumberFormat();
const nf1 = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });
const nf2 = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 });
const compact = new Intl.NumberFormat(undefined, { notation: 'compact', maximumFractionDigits: 1 });
const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
const dtFull = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'medium' });
const dtDate = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' });
const dtClock = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
const dtShort = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });

export const num = (n) => nf.format(Number(n) || 0);
export const num1 = (n) => nf1.format(Number(n) || 0);
export const num2 = (n) => nf2.format(Number(n) || 0);
export const short = (n) => compact.format(Number(n) || 0);

export function toDate(v) {
  if (!v) return null;
  const d = new Date(v);
  if (Number.isNaN(d.getTime()) || d.getFullYear() < 2000) return null; // Go zero time
  return d;
}

export function fullDate(v) {
  const d = toDate(v);
  return d ? dtFull.format(d) : '—';
}

export function dateOnly(v) {
  const d = toDate(v);
  return d ? dtDate.format(d) : '—';
}

/** stamp: clock time for today, "Mon 5, 14:02" otherwise. */
export function stamp(v) {
  const d = toDate(v);
  if (!d) return '—';
  return new Date().toDateString() === d.toDateString() ? dtClock.format(d) : dtShort.format(d);
}

export function relTime(v) {
  const d = toDate(v);
  if (!d) return '—';
  const sec = Math.round((d.getTime() - Date.now()) / 1000);
  const abs = Math.abs(sec);
  if (abs < 45) return sec <= 0 ? 'just now' : 'in a moment';
  const units = [['day', 86400], ['hour', 3600], ['minute', 60]];
  for (const [unit, size] of units) {
    if (abs >= size || unit === 'minute') return rtf.format(Math.round(sec / size), unit);
  }
  return '';
}

/** ago: compact relative time, e.g. "4m", "3h", "2d". */
export function ago(v) {
  const d = toDate(v);
  if (!d) return '—';
  const sec = Math.max(0, Math.round((Date.now() - d.getTime()) / 1000));
  if (sec < 45) return 'now';
  if (sec < 3600) return `${Math.round(sec / 60)}m`;
  if (sec < 86400) return `${Math.round(sec / 3600)}h`;
  return `${Math.round(sec / 86400)}d`;
}

export function duration(ms) {
  let sec = Math.max(0, Math.floor(ms / 1000));
  const d = Math.floor(sec / 86400); sec -= d * 86400;
  const hrs = Math.floor(sec / 3600); sec -= hrs * 3600;
  const m = Math.floor(sec / 60);
  if (d) return `${d}d ${hrs}h`;
  if (hrs) return `${hrs}h ${m}m`;
  return `${m}m`;
}

export function bytes(n) {
  n = Number(n) || 0;
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${nf1.format(n)} ${units[i]}`;
}

export const plural = (n, one, many = one + 's') => `${num(n)} ${n === 1 ? one : many}`;

// ---------- UI bits ----------

export function badge(kind, text, withDot = false) {
  return h('span', { class: `badge badge-${kind}` }, withDot ? h('span', { class: 'badge-dot', 'aria-hidden': 'true' }) : null, text);
}

export function actionBadge(action) {
  return action === 'blocked' ? badge('block', 'Blocked', true) : badge('monitor', 'Would block', true);
}

export function modeBadge(mode) {
  if (mode === 'block') return badge('block', 'Block', true);
  if (mode === 'monitor') return badge('monitor', 'Monitor', true);
  return badge('off', 'Off', true);
}

/** skeleton returns shimmering placeholder blocks while data loads. */
export function skeleton(kind = 'lines', n = 4) {
  const bar = (w, hgt = 12) => h('div', { class: 'sk', style: { width: w, height: `${hgt}px` } });
  let body;
  if (kind === 'cards') {
    body = h('div', { class: 'kpis' }, Array.from({ length: n }, () => h('div', { class: 'card kpi' }, bar('40%'), bar('60%', 26), bar('100%', 28))));
  } else if (kind === 'chart') {
    body = h('div', { class: 'card card-pad' }, bar('22%', 14), h('div', { class: 'sk sk-block', style: { height: '220px', marginTop: '20px' } }));
  } else if (kind === 'table') {
    body = h('div', { class: 'card' }, Array.from({ length: n }, (_, i) => h('div', { class: 'sk-row' },
      bar('56px'), bar('76px', 20), bar(`${30 + ((i * 37) % 40)}%`), bar('80px'))));
  } else {
    body = h('div', { class: 'card card-pad sk-stack' }, Array.from({ length: n }, (_, i) => bar(`${90 - ((i * 23) % 45)}%`)));
  }
  return h('div', { class: 'sk-wrap', role: 'status', 'aria-label': 'Loading' }, body);
}

export function spinner(label = 'Loading…') {
  return h('div', { class: 'loading', role: 'status' }, h('span', { class: 'spin', 'aria-hidden': 'true' }), label);
}

/** empty renders a friendly empty state with an icon. */
export function empty(title, text, ...actions) {
  let ic = 'inbox';
  if (typeof title === 'object' && title) ({ icon: ic = 'inbox', title } = title);
  return h('div', { class: 'empty' },
    h('div', { class: 'empty-icon', 'aria-hidden': 'true' }, icon(ic, { size: 22 })),
    h('div', { class: 'empty-title' }, title),
    text && h('p', null, text),
    actions.length ? h('div', { class: 'empty-actions' }, actions) : null);
}

export function errorBox(err, retry) {
  return h('div', { class: 'banner banner-error', role: 'alert' },
    icon('xCircle', { size: 18 }),
    h('div', { class: 'banner-body' }, h('strong', null, "Couldn't load this"), h('span', null, err?.message || String(err))),
    retry && h('button', { class: 'btn btn-sm', type: 'button', onClick: retry }, icon('refresh', { size: 14 }), 'Try again'));
}

const TOAST_ICONS = { success: 'checkCircle', error: 'xCircle', info: 'info', warn: 'alert' };
export function toast(message, kind = 'info') {
  const region = document.getElementById('toasts');
  if (!region) return;
  const t = h('div', { class: `toast toast-${kind}`, role: kind === 'error' ? 'alert' : 'status' },
    h('span', { class: 'toast-icon' }, icon(TOAST_ICONS[kind] || 'info', { size: 18 })),
    h('span', { class: 'toast-msg' }, message),
    h('button', { class: 'toast-close', type: 'button', 'aria-label': 'Dismiss', onClick: () => dismiss() }, icon('close', { size: 14 })));
  const dismiss = () => { t.classList.add('toast-out'); setTimeout(() => t.remove(), 180); };
  region.appendChild(t);
  setTimeout(dismiss, kind === 'error' ? 8000 : 4000);
}

/** Show an API error unless it's a silent 401 (the login screen is showing). */
export function reportError(err) {
  if (err?.silent) return;
  toast(err?.message || String(err), 'error');
}

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

/** trapFocus keeps Tab inside el. */
export function trapFocus(el, e) {
  if (e.key !== 'Tab') return;
  const items = [...el.querySelectorAll(FOCUSABLE)].filter((x) => x.offsetParent !== null || x === document.activeElement);
  if (!items.length) return;
  const first = items[0];
  const last = items[items.length - 1];
  if (e.shiftKey && document.activeElement === first) { last.focus(); e.preventDefault(); }
  else if (!e.shiftKey && document.activeElement === last) { first.focus(); e.preventDefault(); }
}

let dlgSeq = 0;
/** Open a modal <dialog>. build receives close(). Esc closes; focus is trapped and restored. */
export function openDialog(title, build, { wide = false, description = '', iconName = '' } = {}) {
  const id = `dlg-${++dlgSeq}`;
  const opener = document.activeElement;
  const dlg = h('dialog', { class: wide ? 'dialog dialog-wide' : 'dialog', 'aria-labelledby': `${id}-title` });
  const close = () => { dlg.close(); };
  dlg.addEventListener('close', () => { dlg.remove(); if (opener && opener.isConnected) opener.focus(); });
  dlg.addEventListener('keydown', (e) => trapFocus(dlg, e));
  dlg.addEventListener('click', (e) => { if (e.target === dlg) close(); }); // backdrop
  dlg.append(
    h('div', { class: 'dialog-head' },
      iconName ? h('span', { class: 'dialog-icon' }, icon(iconName, { size: 18 })) : null,
      h('div', { class: 'dialog-titles' },
        h('h2', { id: `${id}-title` }, title),
        description ? h('p', { class: 'muted small' }, description) : null),
      h('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Close', onClick: close }, icon('close', { size: 16 }))),
    h('div', { class: 'dialog-body' }, build(close)));
  document.body.appendChild(dlg);
  dlg.showModal();
  return { dlg, close };
}

export function confirmDialog({ title, text, confirm = 'Delete', danger = true }) {
  return new Promise((resolve) => {
    let result = false;
    const { dlg } = openDialog(title, (close) => [
      h('p', { class: 'muted' }, text),
      h('div', { class: 'form-actions' },
        h('button', { class: 'btn', type: 'button', onClick: close }, 'Cancel'),
        h('button', {
          class: danger ? 'btn btn-danger' : 'btn btn-primary', type: 'button', autofocus: true,
          onClick: () => { result = true; close(); },
        }, confirm)),
    ], { iconName: danger ? 'trash' : 'info' });
    dlg.addEventListener('close', () => resolve(result));
  });
}

export async function copyText(text, what = 'Copied to clipboard') {
  try {
    await navigator.clipboard.writeText(text);
    toast(what, 'success');
    return;
  } catch { /* fall back below */ }
  const ta = h('textarea', { readonly: true, style: { position: 'fixed', top: '-1000px', opacity: '0' } });
  ta.value = text;
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch { ok = false; }
  ta.remove();
  toast(ok ? what : 'Copy failed: select the text and copy it manually', ok ? 'success' : 'error');
}

/** copyButton: a small icon button that copies text and flashes a check. */
export function copyButton(getText, label = 'Copy', { withText = false, cls = 'btn btn-sm' } = {}) {
  const ic = h('span', { class: 'copy-ic' }, icon('copy', { size: 14 }));
  const btn = h('button', {
    class: cls, type: 'button', 'aria-label': withText ? null : label, title: label,
    onClick: async () => {
      await copyText(typeof getText === 'function' ? getText() : getText);
      ic.replaceChildren(icon('check', { size: 14 }));
      setTimeout(() => ic.replaceChildren(icon('copy', { size: 14 })), 1400);
    },
  }, ic, withText ? label : null);
  return btn;
}

/** field wraps an input with a label and optional hint. */
let fieldSeq = 0;
export function field(label, input, hint) {
  const id = input.id || `f${++fieldSeq}`;
  input.id = id;
  const hintEl = hint ? h('div', { class: 'hint', id: id + '-hint' }, hint) : null;
  if (hintEl) input.setAttribute('aria-describedby', hintEl.id);
  return h('div', { class: 'field' }, h('label', { for: id }, label), input, hintEl);
}

/** busy disables a button while an async action runs (keeping its content). */
export async function busy(btn, fn) {
  btn.disabled = true;
  btn.classList.add('is-busy');
  btn.setAttribute('aria-busy', 'true');
  try {
    return await fn();
  } finally {
    btn.disabled = false;
    btn.classList.remove('is-busy');
    btn.removeAttribute('aria-busy');
  }
}

export function formError() {
  return h('div', { class: 'form-error', role: 'alert', hidden: true });
}

export function showFormError(el, err) {
  if (!err) { el.hidden = true; el.replaceChildren(); return; }
  el.replaceChildren(icon('alert', { size: 16 }), h('span', null, err.message || String(err)));
  el.hidden = false;
}

/** segmented renders a pill group of mutually exclusive buttons. */
export function segmented(options, value, onChange, label) {
  const btns = options.map(([v, text, ic]) => h('button', {
    type: 'button', class: 'seg-btn', 'aria-pressed': String(v === value), 'data-v': v,
    onClick: () => {
      btns.forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.v === v)));
      onChange(v);
    },
  }, ic ? icon(ic, { size: 14 }) : null, text));
  return h('div', { class: 'seg', role: 'group', 'aria-label': label }, btns);
}

// Small cache of the site list for filter dropdowns and the status pill.
let siteCache = null;
let siteCacheAt = 0;
let siteFull = [];
export async function siteNames(force = false) {
  if (!force && siteCache && Date.now() - siteCacheAt < 30000) return siteCache;
  const data = await api('/api/sites');
  siteFull = data.sites || [];
  siteCache = siteFull.map((x) => x.domain);
  siteCacheAt = Date.now();
  return siteCache;
}
export function cachedSites() { return siteFull; }
export function invalidateSites() { siteCache = null; document.dispatchEvent(new CustomEvent('hw:sites-changed')); }

export function siteSelect(names, value, onChange, label = 'Site') {
  const sel = h('select', { class: 'select', 'aria-label': label, onChange: (e) => onChange(e.target.value) },
    h('option', { value: '' }, 'All sites'),
    names.map((n) => h('option', { value: n, selected: n === value }, n)));
  return sel;
}

/** kbd renders a keyboard key hint. */
export const kbd = (...keys) => h('span', { class: 'kbds' }, keys.map((k) => h('kbd', null, k)));

/** prefersReducedMotion is true when the OS asks for less animation. */
export const reducedMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;

/**
 * otpBoxes: six one-digit inputs that auto-advance, support backspace,
 * arrow keys and pasting a whole code. onComplete fires when all six are set.
 */
export function otpBoxes(onComplete, label = 'Authentication code') {
  const boxes = Array.from({ length: 6 }, (_, i) => h('input', {
    type: 'text', inputmode: 'numeric', maxlength: '1', class: 'otp-box', 'aria-label': `${label}, digit ${i + 1} of 6`,
    autocomplete: i === 0 ? 'one-time-code' : 'off', pattern: '[0-9]', spellcheck: 'false',
  }));
  const value = () => boxes.map((b) => b.value).join('');
  const fill = (digits, from = 0) => {
    let i = from;
    for (const d of digits) { if (i > 5) break; boxes[i++].value = d; }
    boxes[Math.min(i, 5)].focus();
    sync();
    if (value().length === 6) onComplete?.(value());
  };
  const sync = () => boxes.forEach((b) => b.classList.toggle('filled', !!b.value));
  boxes.forEach((b, i) => {
    b.addEventListener('input', () => {
      const digits = b.value.replace(/\D/g, '');
      b.value = '';
      if (digits) fill(digits, i); else sync();
    });
    b.addEventListener('keydown', (e) => {
      if (e.key === 'Backspace' && !b.value && i > 0) { boxes[i - 1].value = ''; boxes[i - 1].focus(); sync(); e.preventDefault(); }
      if (e.key === 'ArrowLeft' && i > 0) { boxes[i - 1].focus(); e.preventDefault(); }
      if (e.key === 'ArrowRight' && i < 5) { boxes[i + 1].focus(); e.preventDefault(); }
    });
    b.addEventListener('paste', (e) => {
      const digits = (e.clipboardData?.getData('text') || '').replace(/\D/g, '').slice(0, 6);
      if (!digits) return;
      e.preventDefault();
      fill(digits, digits.length === 6 ? 0 : i);
    });
    b.addEventListener('focus', () => b.select());
  });
  const el = h('div', { class: 'otp', role: 'group', 'aria-label': label },
    boxes.slice(0, 3), h('span', { class: 'otp-sep', 'aria-hidden': 'true' }), boxes.slice(3));
  return {
    el, value,
    clear() { boxes.forEach((b) => { b.value = ''; }); sync(); },
    focus() { (boxes.find((b) => !b.value) || boxes[5]).focus(); },
    shake() { el.classList.remove('shake'); void el.offsetWidth; el.classList.add('shake'); },
  };
}

// ---------- passwords ----------

function strength(v) {
  if (!v) return [0, ''];
  if (v.length < 10) return [1, 'Too short'];
  let score = 2;
  if (v.length >= 14) score++;
  if (/[^a-zA-Z]/.test(v) && /[a-zA-Z]/.test(v)) score++;
  return [Math.min(4, score), ['', 'Too short', 'Okay', 'Good', 'Strong'][Math.min(4, score)]];
}

/** passwordInputs builds new + confirm fields with a strength meter. */
export function passwordInputs() {
  const next = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: '10' });
  const next2 = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: '10' });
  const meter = h('div', { class: 'pw-meter', 'aria-hidden': 'true' }, h('span'), h('span'), h('span'), h('span'));
  const label = h('span', { class: 'pw-label' });
  const hint = h('div', { class: 'hint pw-hint', id: `pwh-${Math.random().toString(36).slice(2, 7)}`, 'aria-live': 'polite' }, 'At least 10 characters. A few random words work well.', label);
  next.setAttribute('aria-describedby', hint.id);
  next.addEventListener('input', () => {
    const [score, text] = strength(next.value);
    meter.dataset.score = String(score);
    label.textContent = text ? ` ${text}.` : '';
    label.className = `pw-label pw-${score}`;
  });
  const id = `pwn-${Math.random().toString(36).slice(2, 7)}`;
  next.id = id;
  return {
    next, next2,
    fields: [
      h('div', { class: 'field' }, h('label', { for: id }, 'New password'), next, meter, hint),
      field('Confirm new password', next2),
    ],
    check() {
      if (next.value.length < 10) return new Error('The new password must be at least 10 characters.');
      if (next.value !== next2.value) return new Error("The new passwords don't match.");
      return null;
    },
  };
}

// ---------- view-only accounts ----------

let readOnly = false;

/** setReadOnly marks the page for a viewer: controls with class edit-only are hidden. */
export function setReadOnly(on) {
  readOnly = on;
  document.body.classList.toggle('read-only', on);
}

/** canEdit reports whether the signed-in account may change things. */
export const canEdit = () => !readOnly;

/**
 * lockForm shows a settings form as view-only for viewers: its fields are
 * disabled and its Save and Reset buttons hidden. Returns the element.
 */
export function lockForm(el) {
  if (!readOnly) return el;
  el.querySelectorAll('input, select, textarea, button').forEach((c) => {
    if (c.closest('[data-view]') || c.getAttribute('role') === 'tab') return;
    if (c.tagName === 'BUTTON' && !c.closest('.form-actions')) c.classList.add('edit-only');
    else c.disabled = true;
  });
  el.querySelectorAll('.form-actions').forEach((a) => a.classList.add('edit-only'));
  return el;
}

/** editOnly hides an element from viewers. Returns the element. */
export function editOnly(el) {
  el?.classList.add('edit-only');
  return el;
}

/** viewOnlyNote tells a viewer why a dialog has no buttons; null for editors. */
export function viewOnlyNote() {
  return readOnly ? h('p', { class: 'muted small' }, 'Your account can only view. Ask an admin to make you an editor to change this.') : null;
}
