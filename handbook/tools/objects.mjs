// The objects and scene parts that figures.mjs puts together. Objects look like the real thing.
// Every object stands on y = 0 and is centred on x = 0, so a scene only says what stands where.
export const INK = '#2d2a26', SOFT = '#6d675e', RED = '#b3261e', GREEN = '#0d6b48', BLUE = '#2b5fb4';
const FONT = `font-family="'PingFang SC','Hiragino Sans GB','Microsoft YaHei','Noto Sans CJK SC',sans-serif"`;

// ---------- paint ----------
const lin = (id, stops, v = 1) => `<linearGradient id="${id}" x1="0" y1="0" x2="${v ? 0 : 1}" y2="${v ? 1 : 0}">${stops.map(([o, c, a]) => `<stop offset="${o}" stop-color="${c}"${a === undefined ? '' : ` stop-opacity="${a}"`}/>`).join('')}</linearGradient>`;
const rad = (id, stops, cx = .38, cy = .3) => `<radialGradient id="${id}" cx="${cx}" cy="${cy}" r=".8">${stops.map(([o, c, a]) => `<stop offset="${o}" stop-color="${c}"${a === undefined ? '' : ` stop-opacity="${a}"`}/>`).join('')}</radialGradient>`;
const PAINT = {
  wall: lin('wall', [[0, '#fdfbf6'], [1, '#f3ecdf']]), wood: lin('wood', [[0, '#d9ab74'], [.2, '#c8935a'], [1, '#a87141']]), woodEdge: lin('woodEdge', [[0, '#94602f'], [1, '#7a4c22']]),
  skin: rad('skin', [[0, '#ffdcc0'], [1, '#eeb48c']]), skin2: rad('skin2', [[0, '#e2b08a'], [1, '#bd8058']]), hair: lin('hair', [[0, '#5a4334'], [1, '#2f221b']]), hair2: lin('hair2', [[0, '#3c3f4a'], [1, '#1e2027']]),
  shirt: lin('shirt', [[0, '#5b93e6'], [1, '#2f62b5']]), shirt2: lin('shirt2', [[0, '#57b894'], [1, '#23805d']]), shirtBad: lin('shirtBad', [[0, '#4b4d57'], [1, '#23242b']]),
  alu: lin('alu', [[0, '#f2f4f7'], [.5, '#cdd3da'], [1, '#a4acb6']]), bezel: lin('bezel', [[0, '#3a3f48'], [1, '#16181d']]), screen: lin('screen', [[0, '#eaf3ff'], [1, '#bcd6f7']]),
  rack: lin('rack', [[0, '#555d69'], [1, '#262b33']]), rackSide: lin('rackSide', [[0, '#2d323a'], [1, '#14171b']]), unit: lin('unit', [[0, '#79828f'], [.5, '#596270'], [1, '#434b57']]),
  shell: rad('shell', [[0, '#ffffff'], [.6, '#e9eef5'], [1, '#b9c5d4']], .35, .2), face: lin('face', [[0, '#25304a'], [1, '#0d1424']]), faceBad: lin('faceBad', [[0, '#5a1c22'], [1, '#22090c']]),
  steel: lin('steel', [[0, '#c3ccd6'], [.5, '#8e9aa8'], [1, '#66717f']]), steelDoor: lin('steelDoor', [[0, '#dfe5ec'], [1, '#95a1af']]), dial: rad('dial', [[0, '#ffffff'], [1, '#8d98a6']]),
  gold: lin('gold', [[0, '#ffe08a'], [.5, '#f2b632'], [1, '#c4830f']]), paper: lin('paper', [[0, '#ffffff'], [1, '#f0ece2']]), kraft: lin('kraft', [[0, '#ddb37e'], [1, '#b98850']]),
  cardR: lin('cardR', [[0, '#fff8f6'], [1, '#fde6e2']]), cardG: lin('cardG', [[0, '#f7fdf9'], [1, '#dff3e8']]), red: lin('red', [[0, '#ee6a5f'], [1, '#b3261e']]), green: lin('green', [[0, '#4cc491'], [1, '#0d7a50']]),
  brick: lin('brick', [[0, '#d0775a'], [1, '#a64f38']]), sea: rad('sea', [[0, '#a9d8ff'], [1, '#3a7fcb']]), ticket: lin('ticket', [[0, '#e4efff'], [1, '#b4d0f7']]),
  glass: lin('glass', [[0, '#d9f0ff', .55], [.5, '#ffffff', .12], [1, '#9fd3f5', .4]], 0), pin: rad('pin', [[0, '#ff9c93'], [1, '#b3261e']]), pinG: rad('pinG', [[0, '#8fe6be'], [1, '#0d7a50']]), cable: lin('cable', [[0, '#8a929e'], [.5, '#5b6370'], [1, '#3c434e']]),
};
const FILTER = '<filter id="soft" x="-20%" y="-20%" width="140%" height="150%"><feDropShadow dx="0" dy="4" stdDeviation="5" flood-color="#5b4630" flood-opacity=".22"/></filter>';

// ---------- small helpers ----------
export const at = (x, y, body, s = 1, rot = 0) => `<g transform="translate(${x} ${y})${rot ? ` rotate(${rot})` : ''}${s === 1 ? '' : ` scale(${s})`}">${body}</g>`;
export const text = (x, y, t, size = 20, { fill = INK, w = 400, a = 'middle' } = {}) => `<text x="${x}" y="${y}" font-size="${size}" font-weight="${w}" fill="${fill}" text-anchor="${a}">${t}</text>`;
export const ground = (rx, o = .22) => `<ellipse cx="0" cy="1" rx="${rx}" ry="${Math.max(4, rx / 9)}" fill="#3b2a18" opacity="${o}"/>`;
export const box = (x, y, w, h, r, fill, more = '') => `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="${r}" fill="${fill}" ${more}/>`;
export const dot = (x, y, r, fill, more = '') => `<circle cx="${x}" cy="${y}" r="${r}" fill="${fill}" ${more}/>`;
export const path = (d, fill = 'none', more = '') => `<path d="${d}" fill="${fill}" ${more}/>`;
export const line = (d, c, w = 2, more = '') => path(d, 'none', `stroke="${c}" stroke-width="${w}" stroke-linecap="round" stroke-linejoin="round" ${more}`);

// ---------- people ----------
/** look: 1 or 2. badge: a company badge on a lanyard. */
export const person = ({ look = 1, badge = true } = {}) => {
  const skin = look === 1 ? 'url(#skin)' : 'url(#skin2)', hair = look === 1 ? 'url(#hair)' : 'url(#hair2)', shirt = look === 1 ? 'url(#shirt)' : 'url(#shirt2)';
  return ground(72)
    + path('M-70 0 C-71 -50 -54 -74 -24 -82 L24 -82 C54 -74 71 -50 70 0 Z', shirt) + line('M-44 -1 C-47 -20 -45 -34 -40 -44 M44 -1 C47 -20 45 -34 40 -44', '#1d3f78', 2, 'opacity=".35"')
    + path('M-14 -104 L14 -104 L15 -80 Q0 -66 -15 -80 Z', look === 1 ? '#e2a57c' : '#a96f49') + path('M-26 -82 L-14 -91 L0 -70 L14 -91 L26 -82 L7 -56 L0 -66 L-7 -56 Z', '#fff', 'stroke="#c9d6ea" stroke-width="1"')
    + (badge ? line('M-19 -80 L0 -42 L19 -80', '#f2b632', 3.4) + box(-14, -44, 28, 34, 4, 'url(#paper)', 'stroke="#b9b2a3"') + box(-14, -44, 28, 8, 4, BLUE) + dot(0, -27, 5, '#d9a77f') + line('M-7 -16 H7', '#9a9488', 2.4) : '')
    + `<ellipse cx="-34" cy="-128" rx="6" ry="9" fill="${look === 1 ? '#e9ab82' : '#b57a52'}"/><ellipse cx="34" cy="-128" rx="6" ry="9" fill="${look === 1 ? '#e9ab82' : '#b57a52'}"/><ellipse cx="0" cy="-130" rx="34" ry="39" fill="${skin}"/>`
    + (look === 1 ? path('M-37 -124 C-46 -172 -18 -186 6 -181 C36 -180 44 -152 36 -122 C34 -138 27 -148 15 -152 C-2 -146 -20 -148 -28 -144 C-33 -139 -35 -132 -37 -124 Z', hair) + line('M-18 -171 C-4 -177 10 -176 20 -170', '#8a6b55', 3, 'opacity=".5"')
      : path('M-37 -108 C-50 -166 -26 -184 0 -183 C28 -184 50 -166 37 -108 C36 -130 32 -146 20 -154 C4 -158 -16 -156 -24 -150 C-34 -140 -35 -128 -37 -108 Z', hair) + line('M-16 -173 C-2 -179 12 -177 20 -171', '#747a8c', 3, 'opacity=".5"'))
    + [-13, 13].map(x => `<ellipse cx="${x}" cy="-127" rx="3.8" ry="4.8" fill="#2a211c"/>` + dot(x + 1.3, -129, 1.3, '#fff') + line(`M${x - 7} -138 Q${x} -142 ${x + 7} -138`, '#4a372b', 2.4)).join('')
    + line('M0 -122 q4 6 -1 8', '#c58a63', 2) + line('M-11 -107 Q0 -98 11 -107', '#a3523f', 2.6) + `<ellipse cx="-22" cy="-114" rx="6" ry="3.6" fill="#f08d74" opacity=".35"/><ellipse cx="22" cy="-114" rx="6" ry="3.6" fill="#f08d74" opacity=".35"/>`;
};
export const attacker = () => ground(70) + path('M-70 0 C-72 -56 -52 -82 -30 -92 L30 -92 C52 -82 72 -56 70 0 Z', 'url(#shirtBad)')
  + path('M-46 -90 C-58 -170 -24 -190 0 -190 C24 -190 58 -170 46 -90 C30 -74 -30 -74 -46 -90 Z', 'url(#shirtBad)', 'stroke="#15161b" stroke-width="2"') + `<ellipse cx="0" cy="-126" rx="30" ry="36" fill="#111217"/>`
  + path('M-22 -132 L-6 -126 L-20 -120 Z M22 -132 L6 -126 L20 -120 Z', '#ff6b5e') + line('M-10 -106 Q0 -112 10 -106', '#ff6b5e', 2.4) + line('M-8 -74 V-46 M8 -74 V-50', '#8b8e99', 3);

// ---------- machines ----------
export const laptop = (shot = chatShot()) => ground(94) + box(-76, -134, 152, 106, 10, 'url(#bezel)') + box(-68, -126, 136, 90, 4, 'url(#screen)') + shot + path('M-68 -126 H-8 L-46 -36 H-68 Z', '#fff', 'opacity=".16"')
  + box(-76, -31, 152, 6, 2, '#59616c') + path('M-80 -26 H80 L94 -6 Q96 0 89 0 H-89 Q-96 0 -94 -6 Z', 'url(#alu)') + path('M-94 -6 Q-96 0 -89 0 H89 Q96 0 94 -6 Z', '#8c95a0')
  + [0, 1, 2].map(r => Array.from({ length: 12 }, (_, i) => box((-66 - r * 2.4) + i * (11.1 + r * .4), -23.5 + r * 4.6, 9, 3.4, 1, '#4a515c')).join('')).join('') + box(-18, -9.4, 36, 3.4, 1.4, '#b4bcc6');
export const chatShot = () => box(-58, -118, 66, 18, 8, '#fff') + line('M-50 -111 H-2 M-50 -106 H-18', '#9db4d3', 2.4) + box(-10, -94, 68, 22, 8, '#3f7fdc') + line('M0 -86 H48 M0 -80 H32', '#d7e6ff', 2.4) + box(-58, -66, 78, 18, 8, '#fff') + line('M-50 -59 H10 M-50 -54 H-8', '#9db4d3', 2.4);
export const server = () => ground(72) + path('M50 -196 L70 -184 V-8 L50 0 Z', 'url(#rackSide)') + path('M-62 -196 H50 L70 -184 H-44 Z', '#6b7480') + box(-62, -196, 112, 196, 6, 'url(#rack)', 'stroke="#1c2026"')
  + [0, 1, 2, 3, 4].map(i => { const y = -186 + i * 36; return box(-54, y, 96, 30, 3, 'url(#unit)', 'stroke="#2a3038"') + line(`M-50 ${y + 2} H38`, '#aab3bf', 1, 'opacity=".6"')
    + dot(-44, y + 10, 3.2, '#5ff0a2') + dot(-34, y + 10, 3.2, i === 2 ? '#ffc94d' : '#5ff0a2') + box(-48, y + 18, 20, 5, 2, '#2c323b') + Array.from({ length: 8 }, (_, k) => box(-18 + k * 7, y + 6, 3.6, 18, 1.6, '#272d35')).join(''); }).join('');
/** mood: ok or bad. A bad robot has been talked into something. */
export const robot = ({ mood = 'ok' } = {}) => { const eye = mood === 'ok' ? '#6fe3ff' : '#ff7a6b'; return ground(58)
  + box(-34, -14, 26, 14, 6, '#7d8999') + box(8, -14, 26, 14, 6, '#7d8999') + line('M-44 -62 C-66 -56 -68 -36 -60 -24 M44 -62 C66 -56 68 -36 60 -24', '#a9b6c6', 13) + dot(-59, -22, 9, 'url(#shell)', 'stroke="#93a1b3"') + dot(59, -22, 9, 'url(#shell)', 'stroke="#93a1b3"')
  + box(-46, -82, 92, 72, 24, 'url(#shell)', 'stroke="#9aa8ba"') + box(-25, -62, 50, 34, 8, 'url(#face)') + text(0, -38, 'AI', 23, { fill: eye, w: 700 }) + box(-12, -92, 24, 14, 5, '#8593a5')
  + line('M0 -166 V-182', '#8593a5', 5) + dot(0, -188, 8, mood === 'ok' ? 'url(#gold)' : 'url(#red)') + box(-64, -142, 14, 30, 6, '#8593a5') + box(50, -142, 14, 30, 6, '#8593a5')
  + box(-55, -168, 110, 80, 32, 'url(#shell)', 'stroke="#9aa8ba"') + box(-44, -156, 88, 56, 24, mood === 'ok' ? 'url(#face)' : 'url(#faceBad)') + `<ellipse cx="-18" cy="-131" rx="7.5" ry="10" fill="${eye}"/><ellipse cx="18" cy="-131" rx="7.5" ry="10" fill="${eye}"/>`
  + (mood === 'ok' ? line('M-10 -114 Q0 -106 10 -114', eye, 3) : line('M-10 -111 q5 -6 10 0 t10 0', eye, 3)) + path('M-38 -148 Q-30 -155 -8 -155 Q-34 -146 -39 -132 Z', '#fff', 'opacity=".25"'); };
export const safe = () => ground(86) + box(-60, -10, 22, 10, 3, '#4d5663') + box(34, -10, 22, 10, 3, '#4d5663') + box(-76, -140, 148, 132, 12, 'url(#steel)', 'stroke="#59636f"') + box(-64, -128, 124, 108, 8, 'url(#steelDoor)', 'stroke="#7b8694" stroke-width="2"')
  + [-112, -48].map(y => box(-72, y, 10, 22, 3, '#5f6976')).join('') + dot(-18, -74, 27, 'url(#dial)', 'stroke="#6c7785" stroke-width="2"') + Array.from({ length: 12 }, (_, i) => `<line x1="-18" y1="-97" x2="-18" y2="-91" stroke="#46505c" stroke-width="2" transform="rotate(${i * 30} -18 -74)"/>`).join('') + dot(-18, -74, 10, '#5f6976') + line('M-18 -74 L-8 -86', '#e8edf3', 3)
  + [0, 60, 120].map(a => `<line x1="20" y1="-74" x2="52" y2="-74" stroke="#4d5663" stroke-width="6" stroke-linecap="round" transform="rotate(${a} 36 -74)"/>`).join('') + dot(36, -74, 6, 'url(#gold)')
  + at(70, 0, coins(4));
export const coins = n => Array.from({ length: n }, (_, i) => `<ellipse cx="${i % 2 ? 2 : 0}" cy="${-5 - i * 9}" rx="22" ry="7.5" fill="#b27511"/><ellipse cx="${i % 2 ? 2 : 0}" cy="${-9 - i * 9}" rx="22" ry="7.5" fill="url(#gold)" stroke="#b27511"/>`).join('') + text(n % 2 ? 0 : 2, -9 - (n - 1) * 9 + 4.6, '¥', 13, { fill: '#8a5a08', w: 700 });

// ---------- things that go wrong ----------
export const secretPaper = () => at(-6, 0, box(-34, -84, 64, 84, 4, 'url(#paper)', 'stroke="#c9c2b2"') + line('M-24 -70 H18 M-24 -60 H18 M-24 -22 H18 M-24 -12 H4', '#c3bdb0', 3) + at(-2, -40, `<rect x="-27" y="-14" width="54" height="26" rx="4" fill="none" stroke="${RED}" stroke-width="3"/>` + text(0, 6, '机密', 19, { fill: RED, w: 700 }), 1, -9), 1, -5)
  + line('M34 -42 H58', RED, 5) + path('M56 -52 L72 -42 L56 -32 Z', RED);
export const bug = (s = 1) => at(0, 0, line('M-14 -8 L-24 -14 M-15 0 H-27 M-14 8 L-24 15 M14 -8 L24 -14 M15 0 H27 M14 8 L24 15 M-5 -18 L-10 -27 M5 -18 L10 -27', '#4a1410', 3) + `<ellipse cx="0" cy="0" rx="15" ry="18" fill="url(#red)" stroke="#6f1610"/>` + line('M0 -16 V17', '#6f1610', 2) + dot(0, -17, 8, '#4a1410') + dot(-7, -3, 3, '#4a1410') + dot(7, -3, 3, '#4a1410') + dot(-6, 8, 2.6, '#4a1410') + dot(6, 8, 2.6, '#4a1410'), s);
export const pluginBox = () => ground(44, .15) + path('M-42 -44 L0 -56 L42 -44 V-8 L0 4 L-42 -8 Z', 'url(#kraft)') + path('M-42 -44 L0 -32 V4 L-42 -8 Z', '#c99a62') + path('M-42 -44 L0 -32 L42 -44 L0 -56 Z', '#6e4a22') + path('M-42 -44 L-60 -58 L-16 -70 L0 -56 Z M42 -44 L60 -58 L16 -70 L0 -56 Z', '#e0b985') + text(-21, -12, '插件', 14, { fill: '#5f3d18', w: 700 }) + at(22, -54, bug(.95));
export const lostKey = () => at(0, -38, dot(-30, 0, 20, 'none', 'stroke="url(#gold)" stroke-width="10"') + box(-11, -5, 62, 10, 3, 'url(#gold)', 'stroke="#b27511"') + box(30, 3, 8, 14, 2, 'url(#gold)', 'stroke="#b27511"') + box(42, 3, 8, 18, 2, 'url(#gold)', 'stroke="#b27511"'), 1, -16) + line('M-64 -66 L-72 -76 M-50 -74 L-52 -86 M60 -22 L72 -18 M58 -10 L66 -2', RED, 4);
export const hookedMail = () => line('M30 -100 V-66', '#7b8694', 3) + box(-46, -62, 92, 60, 5, 'url(#paper)', 'stroke="#b9b2a3" stroke-width="1.5"') + path('M-46 -58 L0 -24 L46 -58', 'none', 'stroke="#b9b2a3" stroke-width="3"') + line('M-45 -4 L-12 -32 M45 -4 L12 -32', '#d6d0c3', 2) + line('M30 -66 V-30 C30 -8 2 -10 4 -28 L4 -32', '#4d5663', 5) + path('M-2 -28 L4 -42 L11 -30 Z', '#4d5663') + dot(30, -68, 5, 'none', 'stroke="#4d5663" stroke-width="4"');
export const moneyGone = () => [[-28, -36, -14], [22, -58, 10]].map(([x, y, r]) => at(x, y, path('M-30 -6 C-48 -24 -54 -14 -60 -22 C-60 -4 -46 6 -30 6 Z M30 -6 C48 -24 54 -14 60 -22 C60 -4 46 6 30 6 Z', '#fff', 'stroke="#b9c2cc" stroke-width="1.5"') + box(-32, -15, 64, 30, 3, '#8fcf9f', 'stroke="#3f8a55" stroke-width="1.5"') + dot(0, 0, 10, '#e4f5e6', 'stroke="#3f8a55"') + text(0, 5, '¥', 14, { fill: '#2e6f42', w: 700 }), .8, r)).join('');

// ---------- things that help ----------
export const idCard = () => line('M-9 -94 L0 -80 L9 -94', BLUE, 4) + box(-48, -80, 96, 64, 8, 'url(#paper)', 'stroke="#aab6c6" stroke-width="1.5"') + box(-48, -80, 96, 15, 7, 'url(#shirt)') + text(0, -68.5, '公司账号', 11.5, { fill: '#fff', w: 700 }) + box(-38, -58, 28, 32, 4, '#dfe8f4') + dot(-24, -46, 7, '#e9b48f') + path('M-36 -26 C-36 -38 -12 -38 -12 -26 Z', '#3f74c9') + line('M0 -52 H36 M0 -42 H36 M0 -32 H20', '#a9b4c2', 3.4);
export const dome = (inside, w = 62, h = 86) => inside + path(`M${-w} -8 V${-h + w * .7} C${-w} ${-h - 18} ${w} ${-h - 18} ${w} ${-h + w * .7} V-8 Z`, 'url(#glass)', 'stroke="#7fb6d8" stroke-width="2"') + line(`M${-w + 10} -18 V${-h + w * .7} C${-w + 10} ${-h + 18} ${-w + 22} ${-h + 4} ${-w + 30} ${-h}`, '#fff', 4, 'opacity=".85"') + box(-w - 8, -10, 2 * w + 16, 10, 4, 'url(#wood)') ;
export const padlock = () => line('M-20 -50 V-66 C-20 -92 20 -92 20 -66 V-50', '#7b8694', 10) + line('M-22 -52 V-66 C-22 -92 14 -94 19 -74', '#dfe5ec', 3) + box(-34, -54, 68, 52, 9, 'url(#gold)', 'stroke="#a9730f" stroke-width="1.5"') + dot(0, -32, 7, '#6b4505') + path('M-4 -30 H4 L6 -14 H-6 Z', '#6b4505') + path('M-28 -48 H-14 V-8 H-28 Z', '#fff', 'opacity=".25"');
/** A car park gate. open: the arm is up. */
export const gate = ({ open = false, label = '' } = {}) => ground(38, .18) + box(-70, -66, 30, 66, 5, 'url(#steel)', 'stroke="#59636f"') + box(-65, -60, 20, 16, 3, '#1f2630') + dot(-55, -52, 5, open ? '#5ff0a2' : '#ff5d4f') + at(-55, -36, `<g>${box(0, -7, 138, 14, 5, '#fff', 'stroke="#c9c2b2"')}${[0, 1, 2, 3].map(i => path(`M${14 + i * 32} -7 h16 l-8 14 h-16 Z`, 'url(#red)')).join('')}${dot(0, 0, 9, '#4d5663')}</g>`, 1, open ? -62 : 0) + (label ? text(14, -50, label, 15, { w: 700 }) : '');
export const twoPeople = () => at(-30, 0, person({ badge: false }), .46) + at(30, 0, person({ look: 2, badge: false }), .46) + dot(0, -14, 17, 'url(#green)', 'stroke="#fff" stroke-width="3"') + line('M-8 -14 L-2 -7 L9 -21', '#fff', 4.6);
export const camera = () => line('M-24 4 H-40 V22', '#59636f', 6) + box(-26, -14, 58, 28, 8, 'url(#alu)', 'stroke="#79838f"') + box(28, -11, 12, 22, 4, '#2c323b') + dot(35, 0, 6, '#4b84d8') + dot(-15, -5, 3.4, '#ff5d4f');
export const stopButton = () => box(-30, -12, 60, 22, 6, '#f2b632', 'stroke="#a9730f"') + `<ellipse cx="0" cy="-12" rx="21" ry="8" fill="#8c1a13"/>` + path('M-21 -12 V-22 C-21 -34 21 -34 21 -22 V-12 C21 -2 -21 -2 -21 -12 Z', 'url(#red)') + `<ellipse cx="-5" cy="-25" rx="9" ry="3.4" fill="#fff" opacity=".45"/>`;

export const customerList = () => box(-30, -80, 60, 78, 4, 'url(#paper)', 'stroke="#b9b2a3" stroke-width="1.5"') + box(-30, -80, 60, 17, 4, 'url(#shirt)') + text(0, -67, '客户清单', 12.5, { fill: '#fff', w: 700 }) + [0, 1, 2].map(i => dot(-20, -51 + i * 16, 4.5, '#d9a77f') + line(`M-10 ${-51 + i * 16} H20`, '#b4ad9f', 3.4)).join('');
export const cross = () => dot(0, 0, 21, 'url(#red)', 'stroke="#fff" stroke-width="4"') + line('M-8 -8 L8 8 M8 -8 L-8 8', '#fff', 5.5);
export const tick = () => dot(0, 0, 21, 'url(#green)', 'stroke="#fff" stroke-width="4"') + line('M-10 0 L-3 8 L11 -8', '#fff', 5.5);

// ---------- more things ----------
/** A sheet of paper. head: a short title on a coloured strip. */
export const sheet = (head = '', { c = 'url(#shirt)', w = 64, rows = 3, tickRows = false } = {}) => box(-w / 2, -84, w, 82, 4, 'url(#paper)', 'stroke="#b9b2a3" stroke-width="1.5"') + (head ? box(-w / 2, -84, w, 18, 4, c) + text(0, -70.5, head, 12.5, { fill: '#fff', w: 700 }) : '')
  + Array.from({ length: rows }, (_, i) => { const y = -54 + i * 17; return (tickRows ? line(`M${-w / 2 + 8} ${y} l4 4 l7 -9`, '#0d7a50', 3) : '') + line(`M${-w / 2 + (tickRows ? 26 : 10)} ${y} H${w / 2 - (i === rows - 1 ? 18 : 10)}`, '#b4ad9f', 3.4); }).join('');
export const clipboard = (head = '清单') => box(-40, -98, 80, 98, 7, 'url(#kraft)', 'stroke="#8f5d30" stroke-width="1.5"') + at(0, 0, sheet(head, { tickRows: true }), 1) + box(-16, -104, 32, 13, 5, 'url(#steel)', 'stroke="#59636f"');
export const cabinet = (label = '') => ground(58) + box(-50, -150, 100, 148, 6, 'url(#steel)', 'stroke="#59636f" stroke-width="1.5"') + [0, 1, 2].map(i => box(-43, -143 + i * 47, 86, 42, 4, 'url(#steelDoor)', 'stroke="#7b8694"') + box(-14, -120 + i * 47, 28, 7, 3, '#4d5663') + box(-18, -137 + i * 47, 36, 12, 2, 'url(#paper)', 'stroke="#b9b2a3"')).join('') + (label ? `<g filter="url(#soft)">${box(-40, -96, 80, 28, 5, 'url(#paper)', 'stroke="#b9b2a3"')}</g>` + text(0, -76, label, 16, { w: 700 }) : '');
export const phone = (shot = '') => ground(32, .18) + box(-34, -128, 68, 126, 12, 'url(#bezel)', 'stroke="#0d0f12"') + box(-28, -118, 56, 104, 4, 'url(#screen)') + box(-9, -124, 18, 3, 1.5, '#59616c') + (shot || box(-22, -108, 34, 13, 6, '#fff') + box(-12, -88, 34, 15, 6, '#3f7fdc') + box(-22, -66, 40, 13, 6, '#fff'));
/** A web page in a browser window. inside: drawn around (0, 0), the middle of the page. */
export const webpage = (inside = '', title = '') => `<g filter="url(#soft)">${box(-66, -112, 132, 108, 8, '#fff', 'stroke="#9aa5b3" stroke-width="1.5"')}</g>` + path('M-66 -104 Q-66 -112 -58 -112 H58 Q66 -112 66 -104 V-92 H-66 Z', '#dfe5ec') + dot(-56, -102, 3.6, '#ff6b5e') + dot(-45, -102, 3.6, '#ffc94d') + dot(-34, -102, 3.6, '#4cc491') + box(-24, -107, 82, 10, 5, '#fff') + (title ? text(17, -99, title, 8.5, { fill: SOFT }) : '') + at(0, -48, inside || line('M-52 -26 H52 M-52 -12 H52 M-52 2 H52 M-52 16 H14', '#c3ccd6', 5));
export const photo = () => box(-30, -24, 60, 46, 3, '#cfe6fb', 'stroke="#8aa4bf" stroke-width="1.5"') + dot(14, -10, 6, '#ffd166') + path('M-29 21 L-10 -6 L6 12 L14 4 L29 21 Z', '#5aa871');
export const cloud = (label = '') => ground(52, .12) + path('M-46 -22 C-74 -24 -72 -62 -44 -62 C-40 -92 4 -100 18 -74 C40 -86 62 -66 54 -50 C76 -42 68 -20 48 -22 Z', 'url(#shell)', 'stroke="#93a9c4" stroke-width="2"') + (label ? text(0, -38, label, 18, { w: 700, fill: BLUE }) : '');
export const globe = () => dot(0, -44, 42, 'url(#sea)', 'stroke="#2b5f9e" stroke-width="1.5"') + path('M-30 -66 C-18 -82 4 -78 2 -66 C-2 -54 -14 -58 -16 -46 C-20 -38 -34 -44 -38 -50 Z M8 -42 C22 -52 38 -44 36 -32 C30 -14 16 -6 10 -16 C12 -26 2 -32 8 -42 Z', '#7cc48d') + path('M-28 -70 Q-12 -84 8 -82 Q-20 -72 -30 -52 Z', '#fff', 'opacity=".35"');
export const bell = () => dot(0, -8, 9, '#8c5a0c') + path('M-38 -14 C-26 -24 -30 -46 -26 -60 C-20 -84 20 -84 26 -60 C30 -46 26 -24 38 -14 Z', 'url(#gold)', 'stroke="#a9730f" stroke-width="1.5"') + dot(0, -82, 6, 'url(#gold)', 'stroke="#a9730f"') + path('M-18 -62 C-14 -72 -6 -74 0 -74 C-12 -64 -14 -44 -18 -30 Z', '#fff', 'opacity=".4"') + line('M-46 -72 Q-56 -54 -50 -38 M46 -72 Q56 -54 50 -38', RED, 4);
export const book = (label, c = 'url(#shirt2)') => ground(42, .16) + box(-38, -92, 76, 90, 5, c, 'stroke="#1c4d38" stroke-width="1.2"') + box(-38, -92, 11, 90, 4, '#00000033') + box(-18, -76, 48, 30, 3, 'url(#paper)') + text(6, -55.5, label, 17, { w: 700 }) + line('M-32 -6 H36', '#fff', 4);
export const ledger = (label = '记录') => ground(48, .16) + path('M0 -70 C-14 -82 -38 -80 -54 -74 V-8 C-38 -14 -14 -14 0 -4 C14 -14 38 -14 54 -8 V-74 C38 -80 14 -82 0 -70 Z', 'url(#paper)', 'stroke="#a87141" stroke-width="3"') + line('M0 -70 V-5', '#c9b99c', 2) + line('M-44 -44 H-10 M-44 -32 H-10 M-44 -20 H-16 M10 -60 H44 M10 -48 H44 M10 -36 H44 M10 -24 H30', '#b4ad9f', 3) + text(-27, -54, label, 14, { w: 700, fill: BLUE });
export const bricks = () => box(-56, -84, 112, 84, 3, '#d9cdbb', 'stroke="#8f4a36" stroke-width="1.5"') + [0, 1, 2, 3, 4].map(r => (r % 2 ? [[-54, 17], [-34, 34], [3, 34], [40, 14]] : [[-54, 34], [-17, 34], [20, 34]]).map(([x, w]) => box(x, -81 + r * 16.2, w, 13, 2, 'url(#brick)')).join('')).join('');
export const magnifier = () => line('M14 -26 L40 -2', '#8f5d30', 12) + dot(-8, -50, 30, 'url(#glass)', 'stroke="#59636f" stroke-width="7"') + line('M-24 -58 Q-20 -70 -8 -72', '#fff', 4, 'opacity=".9"');
export const calendar = () => box(-38, -78, 76, 76, 7, 'url(#paper)', 'stroke="#b9b2a3" stroke-width="1.5"') + path('M-38 -58 V-71 Q-38 -78 -31 -78 H31 Q38 -78 38 -71 V-58 Z', 'url(#red)') + line('M-20 -84 V-70 M20 -84 V-70', '#59636f', 5) + [0, 1, 2].map(r => [0, 1, 2, 3].map(i => box(-29 + i * 16, -50 + r * 15, 10, 9, 2, r === 1 && i === 2 ? '#4cc491' : '#d9d2c4')).join('')).join('');
/** A parcel. bad: a bug climbs out. label: at most three characters. */
export const parcel = (label, { bad = false, seal = '' } = {}) => ground(44, .15) + (bad ? path('M-42 -44 L0 -56 L42 -44 V-8 L0 4 L-42 -8 Z', 'url(#kraft)') + path('M-42 -44 L0 -32 V4 L-42 -8 Z', '#c99a62') + path('M-42 -44 L0 -32 L42 -44 L0 -56 Z', '#6e4a22') + path('M-42 -44 L-60 -58 L-16 -70 L0 -56 Z M42 -44 L60 -58 L16 -70 L0 -56 Z', '#e0b985') + at(22, -54, bug(.95)) + text(-21, -12, label, 14, { fill: '#5f3d18', w: 700 })
  : box(-42, -62, 84, 62, 4, 'url(#kraft)', 'stroke="#8f5d30" stroke-width="1.2"') + box(-8, -62, 16, 62, 0, '#ecd3a8') + box(-32, -42, 64, 24, 3, 'url(#paper)', 'stroke="#c9b99c"') + text(0, -24.5, label, 15, { fill: '#5f3d18', w: 700 }) + (seal === 'ok' ? at(36, -58, tick(), .7) : ''));
export const key = () => at(0, -30, dot(-30, 0, 20, 'none', 'stroke="url(#gold)" stroke-width="10"') + box(-11, -5, 62, 10, 3, 'url(#gold)', 'stroke="#b27511"') + box(30, 3, 8, 14, 2, 'url(#gold)', 'stroke="#b27511"') + box(42, 3, 8, 18, 2, 'url(#gold)', 'stroke="#b27511"'), 1, -16);
export const pass = (label = '临时通行证') => path('M-50 -62 H50 V-44 A9 9 0 0 0 50 -26 V-8 H-50 V-26 A9 9 0 0 0 -50 -44 Z', 'url(#ticket)', 'stroke="#2f62b5" stroke-width="1.5"') + line('M-32 -54 V-16', '#fff', 2, 'stroke-dasharray="4 5"') + text(8, -38, label, 13, { w: 700, fill: '#1d3f78' }) + line('M-22 -24 H38', '#7ea4dd', 3);
export const meter = () => path('M-46 -14 A46 46 0 0 1 46 -14 Z', 'url(#paper)', 'stroke="#59636f" stroke-width="4"') + line('M-34 -16 A34 34 0 0 1 -14 -44', '#4cc491', 8) + line('M-6 -48 A34 34 0 0 1 18 -44', '#f2b632', 8) + line('M24 -40 A34 34 0 0 1 34 -16', '#e0483c', 8) + line('M0 -16 L-14 -40', INK, 4) + dot(0, -16, 6, INK);
export const mic = () => line('M-22 -56 V-46 C-22 -20 22 -20 22 -46 V-56 M0 -26 V-6 M-18 -4 H18', '#59636f', 5) + box(-14, -92, 28, 56, 14, 'url(#steel)', 'stroke="#4d5663"') + line('M-8 -78 H8 M-8 -68 H8 M-8 -58 H8', '#59636f', 2.4);
export const puzzle = () => path('M-34 -66 H-10 C-16 -84 16 -84 10 -66 H34 V-42 C52 -48 52 -16 34 -22 V2 H-34 V-22 C-18 -18 -18 -46 -34 -42 Z', 'url(#green)', 'stroke="#0a5a3b" stroke-width="1.5"') + path('M-30 -62 H-6 Q-24 -54 -30 -46 Z', '#fff', 'opacity=".35"');
export const stamp = (t = '同意') => box(-12, -92, 24, 34, 11, 'url(#wood)', 'stroke="#7a4c22"') + path('M-12 -62 H12 L26 -38 H-26 Z', 'url(#wood)', 'stroke="#7a4c22"') + box(-32, -38, 64, 12, 3, 'url(#red)') + at(0, -9, `<rect x="-30" y="-12" width="60" height="22" rx="3" fill="none" stroke="${RED}" stroke-width="2.4"/>` + text(0, 6, t, 16, { fill: RED, w: 700 }), 1, -4);
export const board = (lines, c = INK) => line('M-44 0 L-36 -40 M44 0 L36 -40', '#8f5d30', 8) + box(-64, -118, 128, 88, 5, 'url(#wood)', 'stroke="#7a4c22"') + box(-56, -110, 112, 72, 3, '#f6ead2') + at(0, 0, box(-42, -102, 84, 56, 2, 'url(#paper)', 'stroke="#c9c2b2"') + dot(0, -101, 5, 'url(#pin)') + lines.map((t, i) => text(0, -78 + i * 21, t, 15.5, { w: 700, fill: c })).join(''), 1, 0);
export const modelFile = () => box(-38, -76, 76, 74, 6, 'url(#unit)', 'stroke="#2a3038"') + box(-22, -76, 44, 26, 2, 'url(#steelDoor)') + box(4, -72, 10, 18, 1, '#434b57') + box(-28, -42, 56, 36, 3, 'url(#paper)') + text(0, -18, '模型', 18, { w: 700 });
export const tag = (t, c = 'url(#gold)') => at(0, -34, path('M-46 0 L-26 -22 H46 V22 H-26 Z', c, 'stroke="#a9730f" stroke-width="1.5"') + dot(-26, 0, 6, '#fff', 'stroke="#a9730f"') + text(12, 7, t, 19, { w: 700, fill: '#5a3a05' }), 1, -8);
export const envelope = () => box(-46, -62, 92, 60, 5, 'url(#paper)', 'stroke="#b9b2a3" stroke-width="1.5"') + path('M-46 -58 L0 -24 L46 -58', 'none', 'stroke="#b9b2a3" stroke-width="3"') + line('M-45 -4 L-12 -32 M45 -4 L12 -32', '#d6d0c3', 2);
export const codeShot = () => box(-68, -126, 136, 90, 4, '#1d2433') + [[0, 40, '#7cc48d'], [10, 62, '#6fa8ff'], [10, 46, '#ffd166'], [20, 54, '#c9d3e3'], [10, 30, '#6fa8ff'], [0, 24, '#7cc48d']].map(([x, w, c], i) => line(`M${-58 + x} ${-116 + i * 14} h${w}`, c, 4)).join('');
/** A video call with a face that is not real. */
export const fakeCallShot = () => box(-68, -126, 136, 90, 4, '#22304a') + at(0, -36, person({ look: 2, badge: false }), .46) + at(0, -95, line('M-18 -22 L18 22 M-18 -6 L18 -6 M-18 6 H18', '#6fe3ff', 1.6, 'opacity=".8"')) + box(-64, -122, 34, 15, 4, 'url(#red)') + text(-47, -110.5, '老板', 12, { fill: '#fff', w: 700 });
export const chat = () => `<g filter="url(#soft)">${path('M-44 -82 H44 Q54 -82 54 -72 V-34 Q54 -24 44 -24 H4 L-16 -4 L-14 -24 H-44 Q-54 -24 -54 -34 V-72 Q-54 -82 -44 -82 Z', '#fff', 'stroke="#9aa5b3" stroke-width="1.5"')}</g>` + line('M-36 -62 H36 M-36 -46 H14', '#9db4d3', 5);

// ---------- scene parts ----------
/** A speech bubble. The tail points down to x = 0. */
export const says = (x, y, w, lines, c = INK) => { const h = 20 + lines.length * 25; return at(x, y, `<g filter="url(#soft)">${box(-w / 2, -h - 16, w, h, 14, '#fff', 'stroke="#c9c2b2" stroke-width="1.5"')}${path('M-12 -18 L2 2 L14 -18 Z', '#fff')}${line('M-12 -16.5 L2 2 L14 -16.5', '#c9c2b2', 1.5)}</g>` + lines.map((t, i) => text(0, -h + 10 + i * 25, t, 18, { fill: c, w: i ? 400 : 700 })).join('')); };
export const step = (x, y, n, t) => dot(x, y - 6, 15, INK) + text(x, y + .6, n, 18, { fill: '#fff', w: 700 }) + text(x + 24, y + .6, t, 19, { a: 'start', w: 700 });
export const shelf = (x, y, w) => box(x, y, w, 22, 3, 'url(#wood)') + line(`M${x + 14} ${y + 8} H${x + w * .42} M${x + w * .5} ${y + 13} H${x + w - 20}`, '#8f5d30', 1.4, 'opacity=".4"') + box(x, y + 22, w, 9, 2, 'url(#woodEdge)');
export const plate = (x, y, t) => box(x - 58, y - 19, 116, 34, 7, 'url(#paper)', 'stroke="#b99a6b" stroke-width="1.5" filter="url(#soft)"') + text(x, y + 5, t, 21, { w: 700 });
/** A note on the wall: picture, what, one line of detail. kind: risk or fix. */
export const note = (x, y, kind, art, what, more, where = '') => { const bad = kind === 'risk', c = bad ? RED : GREEN, h = where ? 204 : 184;
  return at(x, y, box(-106, 0, 212, h, 10, bad ? 'url(#cardR)' : 'url(#cardG)', `stroke="${bad ? '#e7b3ad' : '#a5d6bd'}" stroke-width="1.5" filter="url(#soft)"`) + dot(0, 2, 8, bad ? 'url(#pin)' : 'url(#pinG)', 'filter="url(#soft)"') + at(0, 112, art, .88) + text(0, 143, what, 21, { fill: c, w: 700 }) + text(0, 169, more, 16.5, { fill: INK }) + (where ? text(0, 192, where, 14.5, { fill: SOFT }) : '')); };
export const cable = (x1, x2, y, t) => line(`M${x1} ${y} H${x2 - 12}`, '#3c434e', 9) + line(`M${x1} ${y - 2} H${x2 - 12}`, '#8a929e', 2.4) + path(`M${x2 - 16} ${y - 13} L${x2 + 4} ${y} L${x2 - 16} ${y + 13} Z`, '#3c434e') + text((x1 + x2) / 2, y - 17, t, 17, { fill: '#3c434e', w: 700 });
export const drop = (x, y1, y2, c) => line(`M${x} ${y1} V${y2}`, c, 3, 'stroke-dasharray="2 8"');
export const tab = (x, y, t, fill) => box(x, y, t.length * 20 + 18, 34, 17, fill) + text(x + t.length * 10 + 9, y + 24, t, 19, { fill: '#fff', w: 700 });

export const svg = (name, w, h, label, body) => {
  const used = new Set([...body.matchAll(/url\(#(\w+)\)/g)].map(m => m[1])), defs = Object.entries(PAINT).filter(([k]) => used.has(k) || k === 'wall').map(([, v]) => v).join('') + (used.has('soft') ? FILTER : '');
  const all = `<defs>${defs}</defs>${box(0, 0, w, h, 18, 'url(#wall)')}${body}`;
  // Pages put several pictures into one document, so every id gets the name of its picture.
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${w} ${h}" role="img" aria-label="${label}" ${FONT}>${all.replace(/id="(\w+)"/g, `id="${name}-$1"`).replace(/url\(#(\w+)\)/g, `url(#${name}-$1)`)}</svg>\n`;
};

// ---------- icons for diagrams ----------
/** The same objects for Mermaid nodes. A label that starts with one of these emoji gets the object: [object, viewBox]. */
const ICONS = {
  '👤': [person(), '-76 -190 152 196'], '👔': [person({ look: 2 }), '-76 -190 152 196'], '🕵': [attacker(), '-76 -194 152 200'], '🤖': [robot(), '-72 -200 144 206'], '✋': [twoPeople(), '-66 -92 132 98'],
  '🛡': [gate(), '-76 -74 168 82'], '🚨': [bell(), '-58 -92 116 96'], '⛔': [cross(), '-25 -25 50 50'], '🌐': [globe(), '-46 -90 92 92'], '📜': [ledger(), '-58 -84 116 90'], '🧱': [bricks(), '-60 -88 120 92'],
  '🗄': [cabinet(), '-60 -154 120 162'], '🔑': [key(), '-58 -62 116 66'], '🔐': [safe(), '-90 -146 190 156'], '🪪': [idCard(), '-52 -98 104 86'], '🏭': [server(), '-70 -200 148 208'], '💬': [chat(), '-58 -88 116 92'],
  '📋': [clipboard(), '-44 -108 88 112'], '📦': [parcel('组件'), '-48 -68 96 74'], '⏹': [stopButton(), '-34 -42 68 56'], '📱': [phone(), '-38 -132 76 138'], '💻': [laptop(), '-98 -138 196 146'], '☁': [cloud(), '-76 -100 150 84'], '🎯': [magnifier(), '-46 -86 98 92'],
};
export const iconSheet = () => { const own = t => t.replace(/url\(#(\w+)\)/g, 'url(#obj-$1)');
  return `<svg width="0" height="0" style="position:absolute" aria-hidden="true"><defs>${[...Object.values(PAINT), FILTER].join('').replace(/id="(\w+)"/g, 'id="obj-$1"')}</defs>${Object.entries(ICONS).map(([e, [art, view]]) => `<symbol id="icon-${e.codePointAt(0).toString(16)}" viewBox="${view}">${own(art)}</symbol>`).join('')}</svg>`; };
