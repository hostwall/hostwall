// A small, consistent icon set: 24px grid, 1.75px round strokes, no fills.
// Built only with s() so nothing is parsed as markup.
import { s } from './lib.js';

const P = (d) => ['path', { d }];
const C = (cx, cy, r) => ['circle', { cx, cy, r }];
const L = (x1, y1, x2, y2) => ['line', { x1, y1, x2, y2 }];
const R = (x, y, w, h, rx = 2) => ['rect', { x, y, width: w, height: h, rx }];

const ICONS = {
  logo: [P('M3 3h3.9v3.45h3.15V3h3.9v3.45h3.15V3H21v16.5a1.5 1.5 0 0 1-1.5 1.5h-4.1v-6a3.4 3.4 0 0 0-6.8 0v6H4.5A1.5 1.5 0 0 1 3 19.5Z')],
  overview: [R(3.5, 3.5, 7, 8, 1.5), R(13.5, 3.5, 7, 5, 1.5), R(13.5, 11.5, 7, 9, 1.5), R(3.5, 14.5, 7, 6, 1.5)],
  sites: [C(12, 12, 8.5), P('M3.5 12h17'), P('M12 3.5c2.3 2.4 3.4 5.2 3.4 8.5s-1.1 6.1-3.4 8.5c-2.3-2.4-3.4-5.2-3.4-8.5s1.1-6.1 3.4-8.5Z')],
  attacks: [P('M12 2.8 4.5 5.6v6.1c0 4.6 3.1 8.4 7.5 9.6 4.4-1.2 7.5-5 7.5-9.6V5.6L12 2.8Z'), P('M12 8v4.5'), P('M12 15.8h.01')],
  exceptions: [P('M12 2.8 4.5 5.6v6.1c0 4.6 3.1 8.4 7.5 9.6 4.4-1.2 7.5-5 7.5-9.6V5.6L12 2.8Z'), P('m8.8 12 2.2 2.2 4.3-4.4')],
  settings: [L(4, 7, 20, 7), L(4, 17, 20, 17), C(9, 7, 2.3), C(15, 17, 2.3)],
  sun: [C(12, 12, 3.8), P('M12 2.5v2M12 19.5v2M4.6 4.6 6 6M18 18l1.4 1.4M2.5 12h2M19.5 12h2M4.6 19.4 6 18M18 6l1.4-1.4')],
  moon: [P('M20 14.2A8.2 8.2 0 0 1 9.8 4a8.2 8.2 0 1 0 10.2 10.2Z')],
  system: [R(3, 4, 18, 12.5, 2), P('M8.5 20h7M12 16.5V20')],
  user: [C(12, 8.5, 3.8), P('M4.8 20c.9-3.4 3.7-5.5 7.2-5.5s6.3 2.1 7.2 5.5')],
  logout: [P('M9.5 20.5H6A2.5 2.5 0 0 1 3.5 18V6A2.5 2.5 0 0 1 6 3.5h3.5'), P('m15.5 16.5 4.5-4.5-4.5-4.5'), L(20, 12, 9, 12)],
  chevronLeft: [P('m14.5 6-6 6 6 6')],
  chevronRight: [P('m9.5 6 6 6-6 6')],
  chevronDown: [P('m6 9.5 6 6 6-6')],
  arrowLeft: [P('M19 12H5'), P('m11 6-6 6 6 6')],
  arrowRight: [P('M5 12h14'), P('m13 6 6 6-6 6')],
  arrowUp: [P('M12 19V5'), P('m6 11 6-6 6 6')],
  arrowDown: [P('M12 5v14'), P('m6 13 6 6 6-6')],
  menu: [L(4, 7, 20, 7), L(4, 12, 20, 12), L(4, 17, 20, 17)],
  sidebar: [R(3.5, 4, 17, 16, 2.5), L(9.5, 4, 9.5, 20)],
  close: [L(6, 6, 18, 18), L(18, 6, 6, 18)],
  search: [C(11, 11, 6.5), L(16, 16, 20.5, 20.5)],
  plus: [L(12, 5, 12, 19), L(5, 12, 19, 12)],
  check: [P('m5 12.5 4.5 4.5L19 7.5')],
  checkCircle: [C(12, 12, 9), P('m8.3 12.2 2.6 2.6 4.9-5')],
  alert: [P('M10.3 4.2 2.9 17.3A2 2 0 0 0 4.6 20.3h14.8a2 2 0 0 0 1.7-3L13.7 4.2a2 2 0 0 0-3.4 0Z'), P('M12 9.5v4'), P('M12 16.8h.01')],
  xCircle: [C(12, 12, 9), P('m9.2 9.2 5.6 5.6M14.8 9.2l-5.6 5.6')],
  info: [C(12, 12, 9), P('M12 11v5.2'), P('M12 7.8h.01')],
  copy: [R(8.5, 8.5, 12, 12, 2.2), P('M15.5 8.5V6A2.5 2.5 0 0 0 13 3.5H6A2.5 2.5 0 0 0 3.5 6v7A2.5 2.5 0 0 0 6 15.5h2.5')],
  external: [P('M14 4h6v6'), L(20, 4, 11, 13), P('M18 14v4.5A1.5 1.5 0 0 1 16.5 20h-11A1.5 1.5 0 0 1 4 18.5v-11A1.5 1.5 0 0 1 5.5 6H10')],
  refresh: [P('M20 11.5A8 8 0 0 0 6 6.3L4 8.2'), P('M4 4v4.2h4.2'), P('M4 12.5A8 8 0 0 0 18 17.7l2-1.9'), P('M20 20v-4.2h-4.2')],
  trash: [P('M4 6.5h16'), P('M9.5 6.5V4.8c0-.7.6-1.3 1.3-1.3h2.4c.7 0 1.3.6 1.3 1.3v1.7'), P('M6.2 6.5 7 19a1.8 1.8 0 0 0 1.8 1.6h6.4A1.8 1.8 0 0 0 17 19l.8-12.5')],
  edit: [P('M15.6 4.6a2.1 2.1 0 0 1 3 3L8 18.2l-4 1 1-4L15.6 4.6Z')],
  filter: [P('M4 5h16l-6.2 7.4v5.4l-3.6 1.8v-7.2L4 5Z')],
  clock: [C(12, 12, 9), P('M12 7.5V12l3 2')],
  keyboard: [R(2.5, 6, 19, 12, 2), P('M6.5 10h.01M10 10h.01M14 10h.01M17.5 10h.01M7.5 14h9')],
  lock: [R(4.5, 10.5, 15, 10, 2.2), P('M8 10.5V7.5a4 4 0 0 1 8 0v3')],
  unlock: [R(4.5, 10.5, 15, 10, 2.2), P('M8 10.5V7.5a4 4 0 0 1 7.7-1.5')],
  server: [R(3.5, 4, 17, 7, 2), R(3.5, 13, 17, 7, 2), P('M7.5 7.5h.01M7.5 16.5h.01')],
  database: [['ellipse', { cx: 12, cy: 5.8, rx: 7.5, ry: 2.8 }], P('M4.5 5.8v12.4c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8V5.8'), P('M4.5 12c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8')],
  activity: [P('M3 12h4l3-7.5 4 15 3-7.5h4')],
  eye: [P('M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z'), C(12, 12, 3)],
  ban: [C(12, 12, 9), L(5.6, 5.6, 18.4, 18.4)],
  globe: [C(12, 12, 8.5), P('M3.5 12h17'), P('M12 3.5c2.3 2.4 3.4 5.2 3.4 8.5s-1.1 6.1-3.4 8.5c-2.3-2.4-3.4-5.2-3.4-8.5s1.1-6.1 3.4-8.5Z')],
  terminal: [R(3, 4.5, 18, 15, 2.5), P('m7 9.5 3 2.5-3 2.5'), P('M12.5 15h4.5')],
  code: [P('m8.5 7.5-5 4.5 5 4.5'), P('m15.5 7.5 5 4.5-5 4.5'), P('m13.5 5-3 14')],
  braces: [P('M8 4H7a2 2 0 0 0-2 2v3.5a2.5 2.5 0 0 1-2 2.5 2.5 2.5 0 0 1 2 2.5V18a2 2 0 0 0 2 2h1'), P('M16 4h1a2 2 0 0 1 2 2v3.5a2.5 2.5 0 0 0 2 2.5 2.5 2.5 0 0 0-2 2.5V18a2 2 0 0 1-2 2h-1')],
  fileCode: [P('M14 3.5H7A2.5 2.5 0 0 0 4.5 6v12A2.5 2.5 0 0 0 7 20.5h10a2.5 2.5 0 0 0 2.5-2.5V9L14 3.5Z'), P('M14 3.5V9h5.5'), P('m10 12.5-2 2 2 2M14 12.5l2 2-2 2')],
  fileWarn: [P('M14 3.5H7A2.5 2.5 0 0 0 4.5 6v12A2.5 2.5 0 0 0 7 20.5h10a2.5 2.5 0 0 0 2.5-2.5V9L14 3.5Z'), P('M14 3.5V9h5.5'), P('M12 12v3'), P('M12 17.6h.01')],
  folder: [P('M3.5 7A2 2 0 0 1 5.5 5h4l2 2.5h7a2 2 0 0 1 2 2V17a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2V7Z'), P('m10 13.5 2-2 2 2'), P('M12 11.5V16')],
  link: [P('M10 13.5a4 4 0 0 0 6 .4l2.6-2.6a4 4 0 0 0-5.7-5.7L11.5 7'), P('M14 10.5a4 4 0 0 0-6-.4l-2.6 2.6a4 4 0 0 0 5.7 5.7l1.4-1.4')],
  key: [C(8, 15.5, 4), P('m11 12.5 8.5-8.5M16.5 7l2.5 2.5M14.5 9l2 2')],
  trendUp: [P('m3.5 16.5 6-6 4 4 7-7.5'), P('M15 7h5.5v5.5')],
  trendDown: [P('m3.5 7.5 6 6 4-4 7 7.5'), P('M15 17h5.5v-5.5')],
  bot: [R(4.5, 8, 15, 11, 3), P('M12 8V4.5'), C(12, 3.8, 0.7), P('M9 13h.01M15 13h.01'), P('M9.5 16.5h5'), P('M2.5 12.5v2.5M21.5 12.5v2.5')],
  map: [P('M9 4.5 3.5 6.5v13l5.5-2 6 2 5.5-2v-13l-5.5 2-6-2Z'), P('M9 4.5v13M15 6.5v13')],
  chart: [P('M4 20V10'), P('M10 20V4'), P('M16 20v-7'), P('M21 20H3')],
  radar: [C(12, 12, 9), C(12, 12, 4.5), P('M12 12 18.5 5.5'), P('M12 12h.01')],
  network: [R(9, 3, 6, 5, 1.2), R(3, 16, 6, 5, 1.2), R(15, 16, 6, 5, 1.2), P('M12 8v4M6 16v-2h12v2')],
  upload: [P('M12 15.5V4'), P('m7 8.5 5-5 5 5'), P('M4.5 15.5v3A2 2 0 0 0 6.5 20.5h11a2 2 0 0 0 2-2v-3')],
  cpu: [R(6, 6, 12, 12, 2), R(9.5, 9.5, 5, 5, 1), P('M9.5 2.8V6M14.5 2.8V6M9.5 18v3.2M14.5 18v3.2M2.8 9.5H6M2.8 14.5H6M18 9.5h3.2M18 14.5h3.2')],
  zap: [P('M13 2.8 4.5 13.5H12l-1 7.7 8.5-10.7H12l1-7.7Z')],
  play: [P('M7 4.8v14.4a1 1 0 0 0 1.5.9l11.3-7.2a1 1 0 0 0 0-1.7L8.5 3.9A1 1 0 0 0 7 4.8Z')],
  more: [P('M12 6.5h.01M12 12h.01M12 17.5h.01')],
  hash: [L(4.5, 9, 19.5, 9), L(4.5, 15, 19.5, 15), L(10, 4, 8, 20), L(16, 4, 14, 20)],
  pulse: [C(12, 12, 2.5), P('M7.8 7.8a6 6 0 0 0 0 8.4M16.2 7.8a6 6 0 0 1 0 8.4M5 5a10 10 0 0 0 0 14M19 5a10 10 0 0 1 0 14')],
  shield: [P('M12 2.8 4.5 5.6v6.1c0 4.6 3.1 8.4 7.5 9.6 4.4-1.2 7.5-5 7.5-9.6V5.6L12 2.8Z')],
  book: [P('M4.5 5.5A2 2 0 0 1 6.5 3.5H19.5v14H6.5a2 2 0 0 0-2 2V5.5Z'), P('M4.5 19.5a2 2 0 0 0 2 2h13v-4'), P('M9 8h6')],
  inbox: [P('M3.5 13.5h5l1.5 2.5h4l1.5-2.5h5'), P('M6.2 5.5h11.6l2.7 8V18a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2v-4.5l2.7-8Z')],
  send: [P('M20.5 3.5 10 14'), P('M20.5 3.5 14 20.5l-4-6.5-6.5-4 17-6.5Z')],
};

/** icon returns an inline SVG icon. Decorative unless a label is given. */
// The HostWall mark (a castle wall with an open gate), filled, in brand colours.
export function logoMark(size = 28) {
  return s('svg', { class: 'logo-mark', width: size, height: size, viewBox: '0 0 32 32', 'aria-hidden': 'true', focusable: 'false' },
    s('path', { fill: '#5b54f0', d: 'M4 4h5.2v4.6h4.2V4h5.2v4.6h4.2V4H28v22a2 2 0 0 1-2 2h-5.5v-8a4.5 4.5 0 0 0-9 0v8H6a2 2 0 0 1-2-2Z' }));
}

export function icon(name, { size = 16, label, cls = '' } = {}) {
  const parts = ICONS[name] || ICONS.info;
  return s('svg', {
    class: `icon ${cls}`.trim(), width: size, height: size, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor',
    'stroke-width': '1.75', 'stroke-linecap': 'round', 'stroke-linejoin': 'round',
    'aria-hidden': label ? null : 'true', role: label ? 'img' : null, 'aria-label': label || null, focusable: 'false',
  }, parts.map(([tag, attrs]) => s(tag, attrs)));
}

const CATEGORY_ICONS = [
  [/block list/i, 'ban'],
  [/sql/i, 'database'],
  [/xss|script/i, 'code'],
  [/command/i, 'terminal'],
  [/php/i, 'fileCode'],
  [/java/i, 'cpu'],
  [/code injection/i, 'braces'],
  [/traversal/i, 'folder'],
  [/file inclusion/i, 'link'],
  [/session/i, 'key'],
  [/scanner/i, 'radar'],
  [/protocol attack/i, 'network'],
  [/multipart/i, 'upload'],
  [/method/i, 'ban'],
  [/malformed/i, 'fileWarn'],
  [/protocol/i, 'network'],
];

/** categoryIcon picks an icon for an attack category name. */
export function categoryIcon(name, size = 16) {
  const hit = CATEGORY_ICONS.find(([re]) => re.test(name || ''));
  return icon(hit ? hit[1] : 'alert', { size, cls: 'cat-icon' });
}
