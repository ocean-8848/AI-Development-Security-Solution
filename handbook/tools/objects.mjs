// The objects and scene parts that figures.mjs puts together.
// Machines and places are solid: drawn from above at 30 degrees. Papers, messages and tools are flat panels that face the reader.
// Every object stands on y = 0, is centred on x = 0 and is about 100 high, so a scene only says what stands where.
// Colours are CSS variables: a picture follows the light or dark theme of the page, or of the system when it is opened alone.
const THEME = {
  light: { bg1: '#fdfcf9', bg2: '#f4f3ee', grid: '#1c2a4410', top: '#ffffff', left: '#e4e9f0', right: '#c9d1dc', edge: '#3f4a5a', pt: '#f3f5f8', pl: '#dde3ea', pr: '#c8d0da', pe: '#93a0b1', panel: '#ffffff', ink: '#1b2028', soft: '#566070', gold: '#d79a00', risk: '#c5362a', fix: '#0a7a53', sig: '#2b5fb4', scr: '#1d2530', lit: '#9cc0ff', rule: '#d9d7cf', shade: '#1b202826', band: '#eef2f8', goldT: '#faf3dc', sigT: '#eaf0fa', viol: '#6b4fbb', violT: '#f0ecfa', ora: '#b65f00', oraT: '#fbf0e0', fixT: '#e0f3ea', riskT: '#fbe6e3' },
  dark: { bg1: '#171b21', bg2: '#101318', grid: '#ffffff0c', top: '#465061', left: '#313946', right: '#232a34', edge: '#8390a3', pt: '#252c36', pl: '#1b2129', pr: '#151a20', pe: '#4a5668', panel: '#20262f', ink: '#f1f0ea', soft: '#a9b1bc', gold: '#f0b90b', risk: '#ff8270', fix: '#4fd6a2', sig: '#9cc0ff', scr: '#0c0f13', lit: '#9cc0ff', rule: '#343c47', shade: '#00000073', band: '#1c222b', goldT: '#2b2618', sigT: '#1a2434', viol: '#b9a4ff', violT: '#242036', ora: '#f0a35c', oraT: '#2e2419', fixT: '#16302a', riskT: '#38211f' },
};
const c = k => `var(--g-${k})`, vars = (t, used) => Object.entries(THEME[t]).filter(([k]) => !used || used.has(k)).map(([k, v]) => `--g-${k}:${v}`).join(';');
export const INK = c('ink'), SOFT = c('soft'), RED = c('risk'), GREEN = c('fix'), BLUE = c('sig'), GOLD = c('gold'), RULE = c('rule'), BAND = c('band'), BG = c('bg1'), PANEL = c('panel'), AC = 'var(--g-ac)';
/** The theme of a picture. Without used: all colours, for the page and its diagrams. */
export const themeCss = used => `.fig{${vars('light', used)};--g-ac:var(--g-sig)}@media (prefers-color-scheme:dark){.fig{${vars('dark', used)}}}:root[data-theme="light"] .fig{${vars('light', used)}}:root[data-theme="dark"] .fig{${vars('dark', used)}}`;
const FONT = `font-family="'PingFang SC','Hiragino Sans GB','Microsoft YaHei','Noto Sans CJK SC',sans-serif"`;

// ---------- small helpers ----------
const n2 = v => Math.round(v * 100) / 100;
export const at = (x, y, body, s = 1, rot = 0) => `<g transform="translate(${n2(x)} ${n2(y)})${rot ? ` rotate(${rot})` : ''}${s === 1 ? '' : ` scale(${s})`}">${body}</g>`;
export const text = (x, y, t, size = 20, { fill = INK, w = 400, a = 'middle' } = {}) => `<text x="${n2(x)}" y="${n2(y)}" font-size="${size}" font-weight="${w}" fill="${fill}" text-anchor="${a}">${t}</text>`;
export const box = (x, y, w, h, r, fill, more = '') => `<rect x="${n2(x)}" y="${n2(y)}" width="${n2(w)}" height="${n2(h)}" rx="${r}" fill="${fill}" ${more}/>`;
export const dot = (x, y, r, fill, more = '') => `<circle cx="${n2(x)}" cy="${n2(y)}" r="${r}" fill="${fill}" ${more}/>`;
export const path = (d, fill = 'none', more = '') => `<path d="${d}" fill="${fill}" ${more}/>`;
export const line = (d, col = INK, w = 2.6, more = '') => path(d, 'none', `stroke="${col}" stroke-width="${w}" stroke-linecap="round" stroke-linejoin="round" ${more}`);
/** Everything inside uses this colour as its accent. */
export const accent = (col, body) => `<g style="--g-ac:${col}">${body}</g>`;
const out = `stroke="${INK}" stroke-width="2.6" stroke-linejoin="round"`, tint = (d, o = .18) => path(d, AC, `fill-opacity="${o}"`);
/** A flat shape: panel colour, a tint of the accent, an outline. */
const flat = (d, o = .1) => path(d, PANEL) + path(d, AC, `fill-opacity="${o}" ${out}`);
const rr = (x, y, w, h, r) => `M${x + r} ${y} h${w - 2 * r} a${r} ${r} 0 0 1 ${r} ${r} v${h - 2 * r} a${r} ${r} 0 0 1 ${-r} ${r} h${2 * r - w} a${r} ${r} 0 0 1 ${-r} ${-r} v${2 * r - h} a${r} ${r} 0 0 1 ${r} ${-r} Z`;
const disc = (x, y, r) => `M${x - r} ${y} a${r} ${r} 0 1 0 ${2 * r} 0 a${r} ${r} 0 1 0 ${-2 * r} 0 Z`;

// ---------- solids ----------
const K = .866, P = (x, y, z = 0) => [n2((x - y) * K), n2((x + y) / 2 - z)];
const poly = (pts, fill, edge = c('edge'), w = 1.3) => `<path d="M${pts.map(p => p.join(' ')).join(' L')} Z" fill="${fill}" stroke="${edge}" stroke-width="${w}" stroke-linejoin="round"/>`;
const prism = (x, y, z, w, d, h, { top = c('top'), left = c('left'), right = c('right'), edge = c('edge'), sw = 1.3 } = {}) => poly([P(x, y, z + h), P(x + w, y, z + h), P(x + w, y + d, z + h), P(x, y + d, z + h)], top, edge, sw)
  + poly([P(x, y + d, z + h), P(x + w, y + d, z + h), P(x + w, y + d, z), P(x, y + d, z)], left, edge, sw) + poly([P(x + w, y + d, z + h), P(x + w, y, z + h), P(x + w, y, z), P(x + w, y + d, z)], right, edge, sw);
/** Draw flat things on a face of a solid. The point is the upper left corner of the face; x runs to the right and y runs down. */
const face = (m, p, body) => `<g transform="matrix(${m} ${p.join(' ')})">${body}</g>`;
const onLeft = (x, y, z, b) => face(`${K} .5 0 1`, P(x, y, z), b), onRight = (x, y, z, b) => face(`${K} -.5 0 1`, P(x, y, z), b), onTop = (x, y, z, b) => face(`${K} .5 ${-K} .5`, P(x, y, z), b);
/** The plate under a station. */
export const TILE = 73;
export const tile = (col = BLUE) => `<ellipse cx="0" cy="22" rx="74" ry="36" fill="${c('shade')}" filter="url(#blur)"/>` + prism(-42, -42, -10, 84, 84, 10, { top: c('pt'), left: c('pl'), right: c('pr'), edge: c('pe') }) + onTop(-42, -42, 0, box(6, 6, 72, 72, 5, 'none', `stroke="${col}" stroke-width="1.6" stroke-opacity=".7"`));

// ---------- people ----------
/** look: 1 or 2. badge: a company badge on a lanyard. */
export const person = ({ look = 1, badge = true } = {}) => `<ellipse cx="0" cy="5" rx="30" ry="14" fill="${c('shade')}"/>` + path('M-30 2 C-30 -38 -18 -51 0 -51 C18 -51 30 -38 30 2 C20 14 -20 14 -30 2 Z', 'url(#body)', `stroke="${c('edge')}" stroke-width="1.4"`)
  + (badge ? line('M-12 -49 L0 -21 L12 -49', GOLD, 2.2) + box(-8.5, -22, 17, 21, 3, c('top'), `stroke="${c('edge')}" stroke-width="1.2"`) + dot(0, -14.5, 3.4, GOLD) + line('M-4.5 -6.5 H4.5', c('edge'), 1.7) : line('M-10 -49 L0 -36 L10 -49', c('edge'), 1.6))
  + dot(0, -72, 20, 'url(#head)', `stroke="${c('edge')}" stroke-width="1.4"`) + (look === 2 ? path('M-20.5 -70 C-22 -100 22 -100 20.5 -70 C14 -84 -8 -86 -20.5 -70 Z', c('edge')) : path('M-18 -80 C-12 -98 14 -97 18.5 -79 C8 -86 -6 -87 -18 -80 Z', c('edge')));
export const attacker = () => `<ellipse cx="0" cy="5" rx="32" ry="14" fill="${c('shade')}"/>` + path('M-32 2 C-33 -34 -24 -50 0 -54 C24 -50 33 -34 32 2 C20 14 -20 14 -32 2 Z', c('scr'), `stroke="${RED}" stroke-width="1.6"`) + path('M-25 -46 C-32 -90 -12 -102 0 -103 C12 -102 32 -90 25 -46 C14 -36 -14 -36 -25 -46 Z', c('scr'), `stroke="${RED}" stroke-width="1.6"`)
  + path('M-16 -54 C-20 -82 -10 -88 0 -88 C10 -88 20 -82 16 -54 C8 -47 -8 -47 -16 -54 Z', '#05070a') + path('M-12 -72 L-3 -67 L-11 -64 Z M12 -72 L3 -67 L11 -64 Z', '#ff8270') + line('M-9 -30 V-12 M9 -30 V-15', '#8390a3', 1.8);

// ---------- machines ----------
const LIT = c('lit');
/** What a laptop shows: drawn on 56 by 37. */
export const chatShot = () => box(5, 5, 26, 4, 2, LIT) + box(5, 12, 38, 3, 1.5, '#8390a3') + box(5, 18, 30, 3, 1.5, '#8390a3') + box(5, 25, 46, 8, 2, 'none', `stroke="${GOLD}" stroke-width="1.2"`) + box(8, 27.5, 2, 3, 0, GOLD);
export const codeShot = () => [[0, 16, '#4fd6a2'], [4, 26, '#9cc0ff'], [4, 18, '#f0b90b'], [8, 30, '#c9d3e3'], [4, 14, '#9cc0ff'], [0, 10, '#4fd6a2']].map(([x, w, f], i) => box(5 + x, 4 + i * 5.2, w, 2.6, 1.3, f)).join('');
/** A video call with a face that is not real. */
export const fakeCallShot = () => dot(28, 15, 8, '#c9d3e3') + path('M13 37 C13 23 43 23 43 37 Z', '#8390a3') + line('M16 6 H40 M16 12 H40 M16 18 H40 M16 24 H40', '#ff8270', 1.1) + line('M4 10 V4 H10 M46 4 H52 V10', '#ff8270', 1.8);
export const photoShot = () => box(8, 4, 40, 29, 2, '#9cc0ff') + dot(38, 11, 3.4, '#f0b90b') + path('M8 33 L21 16 L30 26 L35 21 L48 33 Z', '#0a7a53');
export const laptop = (shot = chatShot()) => at(0, 0, prism(-31, -14, 0, 62, 40, 4) + onTop(-31, -14, 4, [0, 1, 2].map(i => box(7, 9 + i * 6.5, 48, 4.4, 1, c('right'))).join('') + box(22, 30, 18, 7, 1.5, c('left'), `stroke="${c('edge')}" stroke-width=".8"`)) + prism(-31, -18, 4, 62, 4, 44) + onLeft(-31, -14, 48, box(3, 3, 56, 37, 2, c('scr')) + at(3, 3, shot)), 1.16);
export const server = () => [0, 1, 2].map(i => prism(-25, -25, i * 24, 50, 50, 22) + onLeft(-25, 25, i * 24 + 22, [5, 10, 15].map(y => box(5, y, 26, 2.2, 1, c('edge'))).join('') + dot(38, 7, 2.2, i === 1 ? GOLD : GREEN) + dot(44, 7, 2.2, BLUE)) + onRight(25, 25, i * 24 + 22, [0, 1, 2, 3, 4].map(k => box(7 + k * 8, 5, 3, 12, 1.5, c('edge'), 'opacity=".55"')).join(''))).join('');
/** mood: ok or bad. A bad AI has been talked into something. */
export const robot = ({ mood = 'ok' } = {}) => { const ok = mood === 'ok', e = ok ? LIT : '#ff8270', p = ok ? GOLD : RED, pins = { top: p, left: p, right: p, sw: .8 };
  return at(0, 0, [-18, -6, 6, 18].map(k => prism(k - 2, 25, 0, 4, 10, 3, pins) + prism(25, k - 2, 0, 10, 4, 3, pins)).join('') + prism(-26, -26, 0, 52, 52, 50, ok ? {} : { edge: RED })
    + onLeft(-26, 26, 50, box(5, 7, 42, 31, 7, c('scr')) + (ok ? box(14, 14, 5, 12, 2.5, e) + box(33, 14, 5, 12, 2.5, e) + line('M20 31 Q26 35 32 31', e, 1.9) : line('M13 15 L20 19 M39 15 L32 19', e, 2) + box(15, 19, 5, 8, 2.5, e) + box(32, 19, 5, 8, 2.5, e) + line('M19 33 q3.5 -4 7 0 t7 0', e, 1.9)))
    + onRight(26, 26, 50, text(26, 34, 'AI', 24, { w: 700 })) + onTop(-26, -26, 50, box(13, 13, 26, 26, 4, 'none', `stroke="${c('edge')}" stroke-width="1.2"`) + box(19, 19, 14, 14, 2, ok ? BLUE : RED, 'opacity=".85"')), 1.1); };
export const coins = n => Array.from({ length: n }, (_, i) => path(`M-13 ${-i * 6} v5 a13 6.5 0 0 0 26 0 v-5 Z`, GOLD, `stroke="${c('scr')}" stroke-width=".9"`) + `<ellipse cx="0" cy="${-i * 6}" rx="13" ry="6.5" fill="${GOLD}" stroke="${c('scr')}" stroke-width=".9"/>`).join('');
export const safe = () => prism(-27, -25, 0, 52, 50, 58) + onLeft(-27, 25, 58, box(5, 5, 42, 48, 3, 'none', `stroke="${c('edge')}" stroke-width="1.5"`) + dot(23, 29, 12, c('right'), `stroke="${c('edge')}" stroke-width="1.5"`) + [0, 60, 120].map(a => `<path d="M23 20 V38" stroke="${c('edge')}" stroke-width="1.5" transform="rotate(${a} 23 29)"/>`).join('') + dot(23, 29, 3.5, GOLD) + box(39, 21, 4, 16, 2, GOLD)) + at(38, 14, coins(3));
export const phone = () => at(0, 4, prism(-24, -4, 0, 48, 8, 84) + onLeft(-24, 4, 84, box(3, 4, 42, 76, 4, c('scr')) + box(17, 7, 14, 2.4, 1.2, '#8390a3') + box(7, 18, 24, 8, 3, '#8390a3') + box(15, 32, 26, 10, 3, LIT) + box(7, 48, 28, 8, 3, '#8390a3') + box(7, 66, 34, 8, 3, 'none', `stroke="${GOLD}" stroke-width="1.2"`)));
/** label: at most four characters. */
const chip = (x, y, t, size = 17) => { const w = [...t].length * size + 16; return box(x - w / 2, y - size * .8 - 3, w, size + 11, 5, PANEL, `stroke="${INK}" stroke-width="1.6"`) + text(x, y + 1.5, t, size, { w: 700 }); };
export const cabinet = (label = '') => [0, 1, 2].map(i => prism(-25, -25, i * 28, 50, 50, 28) + onLeft(-25, 25, i * 28 + 28, box(5, 5, 40, 18, 2, 'none', `stroke="${c('edge')}" stroke-width="1.2"`) + box(17, 12, 16, 3.6, 1.8, GOLD))).join('') + (label ? chip(0, -8, label) : '');
/** A parcel. bad: a bug sits on it. label: at most three characters. */
export const parcel = (label, { bad = false, seal = '' } = {}) => { const e = bad ? { edge: RED } : {}; return prism(-30, -30, 0, 60, 60, 44, e) + onTop(-30, -30, 44, box(24, 0, 12, 60, 0, GOLD, 'opacity=".75"')) + onLeft(-30, 30, 44, box(24, 0, 12, 9, 0, GOLD, 'opacity=".75"') + text(30, 33, label, [...label].length > 2 ? 16 : 19, { w: 700 })) + (bad ? at(0, -54, bug(1.1)) : '') + (seal === 'ok' ? at(40, -60, tick()) : ''); };
export const pluginBox = () => parcel('插件', { bad: true });
/** A model as a chip on its edge. */
export const modelFile = () => [0, 1, 2, 3, 4].map(i => prism(-25 + i * 11, -3, 0, 5, 6, 8, { top: GOLD, left: GOLD, right: GOLD, sw: .8 })).join('') + prism(-32, -7, 8, 64, 14, 72) + onLeft(-32, 7, 80, box(6, 7, 52, 46, 4, c('scr')) + [0, 1, 2].map(i => [0, 1, 2].map(j => line(`M17 ${16 + i * 14} L47 ${16 + j * 14}`, LIT, .8, 'opacity=".6"')).join('') + dot(17, 16 + i * 14, 3, LIT) + dot(47, 16 + i * 14, 3, GOLD)).join('')) + chip(0, -2, '模型', 16);
export const bricks = () => at(0, 4, prism(-40, -7, 0, 80, 14, 64) + onLeft(-40, 7, 64, [0, 1, 2, 3].map(r => box(0, r * 16, 80, 16, 0, r % 2 ? AC : 'none', 'fill-opacity=".16"') + line(`M0 ${r * 16} H80 M${r % 2 ? 20 : 40} ${r * 16} v16 ${r % 2 ? `M60 ${r * 16} v16` : ''}`, c('edge'), 1.4)).join('')));
/** A car park gate. open: the arm is up. */
export const gate = ({ open = false } = {}) => { const lamp = open ? GREEN : RED, arm = open ? prism(-34, -4, 44, 8, 8, 62) + onLeft(-34, 4, 106, [0, 1, 2].map(i => box(0, 6 + i * 20, 8, 10, 0, RED)).join('')) : prism(-26, -4, 34, 74, 8, 10) + onLeft(-26, 4, 44, [0, 1, 2].map(i => path(`M${8 + i * 24} 0 h12 l-6 10 h-12 Z`, RED)).join(''));
  return prism(-44, -10, 0, 20, 20, 50) + onLeft(-44, 10, 50, box(4, 5, 12, 10, 2, c('scr')) + dot(10, 10, 3.2, lamp) + line('M5 24 H15 M5 30 H15', c('edge'), 1.4)) + arm; };
export const stopButton = () => prism(-30, -30, 0, 60, 60, 12) + onTop(-30, -30, 12, box(5, 5, 50, 50, 4, 'none', `stroke="${GOLD}" stroke-width="2.4"`)) + path('M-25 -17 v-14 a25 14 0 0 1 50 0 v14 a25 14 0 0 1 -50 0 Z', '#a3271d') + `<ellipse cx="0" cy="-31" rx="25" ry="14" fill="#e5503f" stroke="#ffb3a8" stroke-width="1.2"/>` + box(-7, -35, 14, 8, 1.5, '#fff');
export const camera = () => `<ellipse cx="0" cy="0" rx="20" ry="9" fill="${c('left')}" stroke="${c('edge')}" stroke-width="1.3"/>` + line('M0 -2 V-58', c('edge'), 5) + path(rr(-36, -94, 62, 34, 8), 'url(#body)', `stroke="${c('edge')}" stroke-width="1.4"`) + path('M26 -90 L40 -94 V-60 L26 -64 Z', c('scr'), `stroke="${c('edge')}" stroke-width="1.4"`) + dot(-24, -83, 4, RED) + line('M50 -88 L60 -93 M52 -77 H63 M50 -66 L60 -61', AC, 2.4);
/** A glass room. What is inside cannot reach anything outside. */
export const dome = inside => { const s = 35, h = 64, e = (a, b, o = 1) => line(`M${P(...a).join(' ')} L${P(...b).join(' ')}`, GREEN, 2, `stroke-opacity="${o}"`); return e([-s, -s, 0], [s, -s, 0], .35) + e([-s, -s, 0], [-s, s, 0], .35) + e([-s, -s, 0], [-s, -s, h], .35) + at(0, 4, inside, .62)
  + `<path d="M${[P(-s, s), P(s, s), P(s, -s), P(s, -s, h), P(-s, -s, h), P(-s, s, h)].map(p => p.join(' ')).join(' L')} Z" fill="${GREEN}" fill-opacity=".11" stroke="${GREEN}" stroke-width="2" stroke-linejoin="round"/>` + e([s, s, 0], [s, s, h]) + e([-s, s, h], [s, s, h]) + e([s, s, h], [s, -s, h]); };

/** A glass tank with water. */
export const tank = inside => { const s = 40, h = 70, l = 44, e = (a, b, o = 1) => line(`M${P(...a).join(' ')} L${P(...b).join(' ')}`, BLUE, 2, `stroke-opacity="${o}"`), hull = z => `M${[P(-s, s), P(s, s), P(s, -s), P(s, -s, z), P(-s, -s, z), P(-s, s, z)].map(p => p.join(' ')).join(' L')} Z`;
  return e([-s, -s, 0], [-s, -s, h], .35) + path(hull(l), BLUE, 'fill-opacity=".2"') + path(`M${[P(-s, -s, l), P(s, -s, l), P(s, s, l), P(-s, s, l)].map(p => p.join(' ')).join(' L')} Z`, BLUE, `fill-opacity=".22" stroke="${BLUE}" stroke-width="1.2" stroke-opacity=".7"`) + inside + path(hull(h), BLUE, `fill-opacity=".05" stroke="${BLUE}" stroke-width="2" stroke-linejoin="round"`) + e([s, s, 0], [s, s, h]) + e([-s, s, h], [s, s, h]) + e([s, s, h], [s, -s, h]); };
/** One stair: its top is centred h above y = 0. */
export const stair = h => prism(-64, -64, 0, 128, 128, h, { top: c('pt'), left: c('pl'), right: c('pr'), edge: c('pe') }) + onTop(-64, -64, h, box(8, 8, 112, 112, 6, 'none', `stroke="${BLUE}" stroke-width="1.6" stroke-opacity=".7"`));

// ---------- papers and messages ----------
const SHEET = w => `M${-w / 2} -96 H${w / 2 - 16} L${w / 2} -80 V0 H${-w / 2} Z`;
/** A sheet of paper. head: at most four characters. tone: the colour of the head. */
export const sheet = (head = '', { tone = AC, rows = 3, tickRows = false } = {}) => { const w = [...head].length > 3 ? 94 : 78, l = -w / 2; return flat(SHEET(w)) + line(`M${w / 2 - 16} -96 V-80 H${w / 2}`) + (head ? text(0, -57, head, 19, { fill: tone, w: 700 }) : '')
  + Array.from({ length: rows }, (_, i) => { const y = -42 + i * 14; return (tickRows ? line(`M${l + 10} ${y} l4 4 l7 -8`, AC, 2.6) : '') + line(`M${l + (tickRows ? 29 : 12)} ${y} H${w / 2 - (i === rows - 1 ? 26 : 12)}`, SOFT, 2.4); }).join(''); };
export const secretPaper = () => at(-8, 0, sheet('', { rows: 0 }) + line('M-27 -78 H4 M-27 -14 H18', SOFT, 2.4) + at(-1, -44, `<rect x="-28" y="-17" width="56" height="30" rx="4" fill="${PANEL}" stroke="${RED}" stroke-width="2.6"/>` + text(0, 6, '机密', 21, { fill: RED, w: 700 }), 1, -8)) + line('M36 -28 H62 M53 -38 L63 -28 L53 -18', RED, 3.4);
export const customerList = () => flat(SHEET(94)) + line('M31 -96 V-80 H47') + text(0, -59, '客户清单', 19, { fill: AC, w: 700 }) + [0, 1, 2].map(i => dot(-32, -43 + i * 15, 4.6, AC) + line(`M-20 ${-43 + i * 15} H32`, SOFT, 2.4)).join('');
export const clipboard = (head = '清单') => flat(rr(-41, -94, 82, 94, 7)) + path(rr(-16, -102, 32, 15, 5), PANEL, out) + text(0, -62, head, 19, { fill: AC, w: 700 }) + [0, 1, 2].map(i => line(`M-29 ${-45 + i * 15} l4 4 l7 -8`, AC, 2.6) + line(`M-10 ${-45 + i * 15} H28`, SOFT, 2.4)).join('');
export const book = label => flat(rr(-37, -94, 74, 94, 6), .2) + line('M-23 -94 V0') + text(7, -50, label, 21, { w: 700 }) + line('M-12 -36 H26', AC, 2.6);
export const ledger = (label = '记录') => flat('M0 -76 C-14 -86 -38 -86 -54 -80 V-8 C-38 -14 -14 -14 0 -4 C14 -14 38 -14 54 -8 V-80 C38 -86 14 -86 0 -76 Z') + line('M0 -76 V-5') + text(-27, -52, label, 19, { fill: AC, w: 700 }) + line('M-44 -36 H-11 M-44 -24 H-18 M12 -62 H43 M12 -49 H43 M12 -36 H43 M12 -23 H30', SOFT, 2.4);
export const calendar = () => flat(rr(-41, -86, 82, 86, 7), .06) + tint('M-41 -60 V-79 a7 7 0 0 1 7 -7 H34 a7 7 0 0 1 7 7 V-60 Z', .35) + line('M-41 -60 H41 M-20 -94 V-78 M20 -94 V-78') + [0, 1, 2].map(r => [0, 1, 2, 3].map(i => r === 1 && i === 2 ? box(0, -36, 13, 12, 2.5, AC) : box(-31 + i * 17, -50 + r * 16, 9, 8, 2, SOFT, 'opacity=".5"')).join('')).join('');
const ENV = rr(-47, -68, 94, 64, 5);
export const envelope = () => flat(ENV) + line('M-46 -64 L0 -30 L46 -64');
/** Words that hook the AI. */
export const hook = () => line('M20 -100 V-34 C20 -12 -6 -13 -6 -32 M-15 -25 L-6 -38 L3 -27', RED, 4) + dot(20, -101, 5, 'none', `stroke="${RED}" stroke-width="3"`);
export const hookedMail = () => envelope() + hook();
export const tag = t => { const w = Math.max(76, [...t].reduce((n, ch) => n + (/[\x00-\xff]/.test(ch) ? .58 : 1), 0) * 20 + 44), l = -w / 2, d = `M${l} -36 L${l + 20} -58 H${w / 2} V-14 H${l + 20} Z`; return path(d, PANEL) + path(d, GOLD, `fill-opacity=".24" ${out}`) + dot(l + 20, -36, 4.5, PANEL, `stroke="${INK}" stroke-width="2.2"`) + text(14, -29, t, 20, { w: 700 }); };
export const pass = (label = '临时通行证') => flat('M-58 -70 H58 V-50 a9 9 0 0 0 0 18 V-12 H-58 V-32 a9 9 0 0 0 0 -18 Z', .16) + text(0, -40, label, 18, { w: 700 }) + line('M-38 -26 H38', AC, 2.6, 'stroke-dasharray="8 7"');
export const stamp = (t = '同意') => flat('M-12 -66 V-86 a12 12 0 0 1 24 0 V-66 L26 -48 H-26 Z', .2) + path(rr(-35, -48, 70, 11, 3), PANEL, out) + at(0, 0, `<rect x="-32" y="-28" width="64" height="28" rx="4" fill="${PANEL}" stroke="${RED}" stroke-width="2.6"/>` + text(0, -7, t, 20, { fill: RED, w: 700 }));
export const board = (lines, col = INK) => line('M-40 0 L-34 -24 M40 0 L34 -24') + flat(rr(-60, -104, 120, 82, 6)) + lines.map((t, i) => text(0, -104 + 41 - (lines.length - 1) * 11.5 + 6 + i * 23, t, 17.5, { w: 700, fill: col })).join('');
export const chat = () => flat('M-42 -86 H42 a10 10 0 0 1 10 10 V-36 a10 10 0 0 1 -10 10 H0 L-20 -6 L-18 -26 H-42 a10 10 0 0 1 -10 -10 V-76 a10 10 0 0 1 10 -10 Z') + line('M-34 -66 H34 M-34 -49 H12', SOFT, 3);
/** A web page in a browser window. inside: drawn around (0, 0), the middle of the page. */
export const webpage = (inside = '') => flat(rr(-60, -100, 120, 98, 7), .06) + line('M-60 -80 H60') + [0, 1, 2].map(i => dot(-49 + i * 10, -90, 3, [RED, GOLD, GREEN][i])).join('') + box(-16, -94, 66, 8, 4, SOFT, 'opacity=".35"') + at(0, -41, inside || line('M-44 -24 H44 M-44 -8 H44 M-44 8 H44 M-44 24 H10', SOFT, 3));
/** Drawn around (0, 0). */
export const photo = () => path(rr(-32, -24, 64, 48, 4), PANEL, out) + dot(15, -9, 6, GOLD) + path('M-30 22 L-10 -6 L6 12 L14 4 L30 22 Z', GREEN, 'fill-opacity=".75"');

// ---------- tools and signs ----------
/** Drawn around (0, 0). */
export const bug = (s = 1) => at(0, 0, line('M-11 -7 L-20 -12 M-12 0 H-22 M-11 7 L-20 13 M11 -7 L20 -12 M12 0 H22 M11 7 L20 13 M-4 -16 L-8 -23 M4 -16 L8 -23', RED, 2.6) + `<ellipse cx="0" cy="1" rx="12" ry="15.5" fill="${RED}"/>` + line('M0 -8 V15 M-10 -7 H10', BG, 1.8), s);
const badge = (col, d) => dot(0, 0, 17, col, `stroke="${BG}" stroke-width="3"`) + line(d, BG, 4);
/** Drawn around (0, 0). */
export const cross = () => badge(RED, 'M-6 -6 L6 6 M6 -6 L-6 6'), tick = () => badge(GREEN, 'M-8 0 L-2 6 L8 -6');
export const key = () => at(0, -36, path(disc(-28, 0, 20) + disc(-28, 0, 7), GOLD, `fill-opacity=".28" fill-rule="evenodd" ${out}`) + line('M-8 0 H48 V15 M32 0 V12', INK, 4.4), 1, -14);
export const lostKey = () => key() + line('M-52 -62 L-60 -72 M-36 -70 L-38 -82 M-20 -66 L-13 -76', RED, 3.4);
const YEN = 'M-8 -11 L0 0 L8 -11 M0 0 V14 M-8 2 H8 M-8 8 H8';
export const moneyGone = () => [[-24, -32, 26], [18, -60, 18]].map(([x, y, r]) => path(disc(x, y, r), PANEL) + path(disc(x, y, r), GOLD, `fill-opacity=".26" ${out}`) + at(x, y, line(YEN, INK, 2.6), r / 24)).join('') + line('M18 -16 L50 -42 M32 -44 H52 V-25', RED, 4);
export const idCard = () => line('M-12 -100 L0 -80 L12 -100', GOLD, 3) + flat(rr(-50, -80, 100, 68, 7)) + dot(-26, -56, 9, 'none', `stroke="${AC}" stroke-width="2.6"`) + line('M-41 -27 C-41 -44 -11 -44 -11 -27', AC, 2.6) + line('M4 -60 H38 M4 -46 H38 M4 -32 H24', SOFT, 2.6);
export const padlock = () => line('M-20 -50 V-66 C-20 -94 20 -94 20 -66 V-50', INK, 4.4) + path(rr(-34, -52, 68, 52, 8), PANEL) + path(rr(-34, -52, 68, 52, 8), GOLD, `fill-opacity=".24" ${out}`) + dot(0, -31, 6, INK) + line('M0 -29 V-16', INK, 5);
export const twoPeople = () => at(-25, 0, person({ badge: false }), .8) + at(25, 0, person({ look: 2, badge: false }), .8) + at(0, -6, tick(), .95);
export const cloud = (label = '') => flat('M-46 -14 C-76 -16 -74 -56 -45 -56 C-42 -90 6 -98 20 -69 C42 -82 66 -60 57 -44 C78 -36 70 -12 50 -14 Z', .14) + (label ? text(2, -33, label, 21, { w: 700 }) : '');
export const globe = () => flat(disc(0, -46, 42), .16) + line('M-42 -46 H42 M0 -88 V-4 M0 -88 C-28 -66 -28 -26 0 -4 M0 -88 C28 -66 28 -26 0 -4 M-36 -68 H36 M-36 -24 H36', INK, 1.8);
export const bell = () => dot(0, -8, 8, AC) + flat('M-38 -14 C-26 -24 -30 -46 -26 -60 C-20 -84 20 -84 26 -60 C30 -46 26 -24 38 -14 Z', .2) + dot(0, -83, 5, INK) + line('M-44 -74 Q-55 -56 -49 -40 M44 -74 Q55 -56 49 -40', AC, 3.2);
export const magnifier = () => line('M16 -30 L42 -4', INK, 7) + path(disc(-8, -54, 32), PANEL, 'fill-opacity=".6"') + path(disc(-8, -54, 32), AC, 'fill-opacity=".16"') + dot(-8, -54, 32, 'none', `stroke="${INK}" stroke-width="3.6"`) + line('M-26 -60 Q-22 -73 -9 -75', AC, 3.2);
export const meter = () => flat('M-50 -12 A50 50 0 0 1 50 -12 Z', .04) + line('M-37 -18 A38 38 0 0 1 -16 -46', GREEN, 7) + line('M-7 -49 A38 38 0 0 1 18 -45', GOLD, 7) + line('M26 -39 A38 38 0 0 1 37 -18', RED, 7) + line('M0 -16 L-14 -38', INK, 3.6) + dot(0, -16, 5.5, INK);
export const mic = () => line('M-24 -58 V-48 C-24 -22 24 -22 24 -48 V-58 M0 -28 V-4 M-18 -3 H18') + flat(rr(-14, -96, 28, 58, 14), .2) + line('M-6 -80 H6 M-6 -70 H6 M-6 -60 H6', AC, 2.4);
export const puzzle = () => flat('M-34 -66 H-10 C-16 -84 16 -84 10 -66 H34 V-42 C52 -48 52 -16 34 -22 V2 H-34 V-22 C-18 -18 -18 -46 -34 -42 Z', .28);

// ---------- scene parts ----------
/** A speech bubble. The tail points down to x = 0. */
export const says = (x, y, w, lines, col = INK) => { const h = 18 + lines.length * 25, l = -w / 2, edge = col === INK ? SOFT : col; return at(x, y, path(`M${l + 10} ${-h - 14} H${-l - 10} a10 10 0 0 1 10 10 V-24 a10 10 0 0 1 -10 10 H10 L0 0 L-10 -14 H${l + 10} a10 10 0 0 1 -10 -10 V${-h - 4} a10 10 0 0 1 10 -10 Z`, PANEL, `stroke="${edge}" stroke-width="1.6" stroke-linejoin="round"`) + lines.map((t, i) => text(0, -h + 13 + i * 25, t, 18, { fill: col, w: 600 })).join('')); };
/** A numbered caption, centred on x. w: the width of the words. */
export const step = (x, y, n, t, w) => { const l = x - (w + 30) / 2; return dot(l + 11, y - 7, 12, 'none', `stroke="${GOLD}" stroke-width="1.8"`) + text(l + 11, y - 1.5, n, 15.5, { fill: GOLD, w: 700 }) + text(l + 30, y, t, 19, { a: 'start', w: 700 }); };
/** A signal from one station to the next. */
export const flow = (x1, x2, y, t = '', col = GOLD) => line(`M${x1} ${y} H${x2 - 5}`, col, 3) + path(`M${x2 - 10} ${y - 7} L${x2 + 1} ${y} L${x2 - 10} ${y + 7} Z`, col) + (t ? text((x1 + x2) / 2, y - 15, t, 17, { w: 600 }) : '');
/** A dotted line down. */
export const drop = (x, y1, y2, col, end = 'dot') => line(`M${x} ${y1} V${y2 - 6}`, col, 1.7, 'stroke-dasharray="1 6"') + (end === 'dot' ? dot(x, y2 - 2, 4, col) : path(`M${x - 6} ${y2 - 8} h12 l-6 9 Z`, col));
/** The title of a band: words, then a thin line to the right edge. */
export const head = (y, t, col, x1 = 24, x2 = 976) => text(x1, y + 7, t, 20, { fill: col, w: 700, a: 'start' }) + line(`M${x1 + [...t].reduce((n, ch) => n + (/[\x00-\xff]/.test(ch) ? .58 : 1), 0) * 20 + 10} ${y} H${x2}`, col, 1.2, 'stroke-opacity=".45"');

const stop = (o, k) => `<stop offset="${o}" stop-color="${c(k)}"/>`;
const PAINT = {
  body: `<linearGradient id="body">${stop(0, 'left')}${stop(.45, 'top')}${stop(1, 'right')}</linearGradient>`, head: `<radialGradient id="head" cx=".38" cy=".3" r=".8">${stop(0, 'top')}${stop(1, 'right')}</radialGradient>`,
  wall: `<linearGradient id="wall" x2="0" y2="1">${stop(0, 'bg1')}${stop(1, 'bg2')}</linearGradient>`, blur: '<filter id="blur" x="-30%" y="-60%" width="160%" height="220%"><feGaussianBlur stdDeviation="8"/></filter>',
  grid: `<pattern id="grid" width="41.568" height="24" patternUnits="userSpaceOnUse"><path d="M0 12 L20.784 0 L41.568 12 L20.784 24 Z" fill="none" stroke="${c('grid')}"/></pattern>`,
};
const own = (name, t) => t.replace(/ id="(\w+)"/g, ` id="${name}-$1"`).replace(/url\(#(\w+)\)/g, `url(#${name}-$1)`);
export const svg = (name, w, h, label, body) => {
  const all = box(0, 0, w, h, 14, 'url(#wall)') + box(0, 0, w, h, 14, 'url(#grid)') + body, used = new Set([...all.matchAll(/url\(#(\w+)\)/g)].map(m => m[1]));
  // Pages put several pictures into one document, so every id gets the name of its picture.
  const inner = own(name, `<defs>${Object.entries(PAINT).filter(([k]) => used.has(k)).map(([, v]) => v).join('')}</defs>${all}`), colours = new Set(['sig', ...[...inner.matchAll(/var\(--g-(\w+)\)/g)].map(m => m[1])]);
  return `<svg xmlns="http://www.w3.org/2000/svg" class="fig" viewBox="0 0 ${w} ${h}" role="img" aria-label="${label}" ${FONT}><style>${themeCss(colours)}</style>${inner}</svg>\n`;
};

// ---------- icons for diagrams ----------
/** The same objects for Mermaid nodes. A label that starts with one of these emoji gets the object: [object, viewBox]. */
const ICONS = {
  '👤': [person(), '-48 -98 96 116'], '👔': [person({ look: 2 }), '-48 -98 96 116'], '🕵': [attacker(), '-50 -106 100 124'], '🤖': [robot(), '-64 -88 128 128'], '✋': [twoPeople(), '-60 -82 120 100'],
  '🛡': [gate(), '-56 -74 124 100'], '🚨': [bell(), '-60 -92 120 96'], '⛔': [cross(), '-20 -20 40 40'], '🌐': [globe(), '-46 -92 92 92'], '📜': [ledger(), '-58 -88 116 90'], '🧱': [bricks(), '-50 -86 100 116'],
  '🗄': [cabinet(), '-50 -114 100 144'], '🔑': [key(), '-58 -66 116 66'], '🔐': [safe(), '-52 -88 108 118'], '🪪': [idCard(), '-54 -104 108 96'], '🏭': [server(), '-50 -100 100 130'], '💬': [chat(), '-56 -90 112 90'],
  '📋': [clipboard(), '-46 -106 92 110'], '📦': [parcel('组件'), '-56 -78 112 112'], '⏹': [stopButton(), '-56 -48 112 82'], '📱': [phone(), '-30 -100 60 124'], '💻': [laptop(), '-66 -78 132 112'], '☁': [cloud(), '-76 -98 154 92'], '🎯': [magnifier(), '-46 -90 96 94'],
};
export const iconSheet = () => `<svg class="fig" width="0" height="0" style="position:absolute" aria-hidden="true"><style>${themeCss()}</style><defs>${own('obj', [PAINT.body, PAINT.head, PAINT.blur].join(''))}</defs>${Object.entries(ICONS).map(([e, [art, view]]) => `<symbol id="icon-${e.codePointAt(0).toString(16)}" viewBox="${view}">${own('obj', art)}</symbol>`).join('')}</svg>`;
