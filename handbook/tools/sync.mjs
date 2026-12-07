// Rewrite every table that repeats facts from another page. Edit the source, then run this; never edit the derived tables.
//   Source: product pages P01–P06 (name, bold one-liner, 完全做到的控制, 部分做到的控制, bold lead of 引入的风险 and 实现难点)
//           solution chapters (control definitions) and the checklist groups in chapter 17
//           the component number in the first line of each module in tools/src/adss
//   Derived: 落实控制的产品 in the chapters, name and 做什么 in P00, wording, 证据 and totals in chapter 17 (its groups stay by hand:
//            they hold the phase of each control), "NNN 条控制", link titles, the text of the baseline in chapter 18, the control list in scenario-scoping.html, the conditions and deadlines of SEV1–SEV4 in T02, the size of the baseline in README.md (source: chapter 15), the module table in tools/README.md
// Usage: node sync.mjs        check.mjs calls derive() and fails when a file is not up to date.
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join, dirname, resolve, basename } from 'node:path';
import { fileURLToPath } from 'node:url';

const HB = resolve(dirname(fileURLToPath(import.meta.url)), '..'), ROOT = resolve(HB, '..');
const read = p => readFileSync(p, 'utf8');
const list = d => readdirSync(join(HB, d)).filter(f => f.endsWith('.md')).sort().map(f => join(HB, d, f));
const DEF = /^(?:- )?\*\*([A-Z]{3}-\d{2})\*\*（(必须|应该)/gm;
const swap = (s, re, text, what) => { if (!re.test(s)) throw new Error(`找不到要更新的位置：${what}`); return s.replace(re, () => text); };

/** One entry per product section. `full` and `part` hold control numbers. The note on a partial control stays on the product page. */
export function readProducts() {
  const out = [];
  for (const p of list('products')) for (const sec of read(p).split(/^(?=##? |### )/m)) {
    const h = sec.match(/^### <a id="(k\d\d)"><\/a>(K\d\d) (.+)$/m);
    if (!h) continue;
    const row = n => sec.match(new RegExp(`^\\| ${n} \\| (.*) \\|$`, 'm'))?.[1] ?? (() => { throw new Error(`${h[2]} 缺少"${n}"`); })();
    const lead = n => row(n).match(/^\*\*(.+?)。\*\*/)?.[1] ?? (() => { throw new Error(`${h[2]} 的"${n}"要以一句加粗的概括开头`); })();
    out.push({ k: h[2], name: h[3].trim(), file: basename(p), group: read(p).match(/^# P\d\d (.+)$/m)[1], one: sec.match(/^\*\*(.+?)。\*\*$/m)[1],
      risk: lead('引入的风险'), hard: lead('实现难点'),
      full: [...row('完全做到的控制').matchAll(/\[([A-Z]{3}-\d{2})\]/g)].map(m => m[1]),
      part: row('部分做到的控制').split('<br>').filter(x => x !== '没有').map(x => x.match(/^\[([A-Z]{3}-\d{2})\]\([^)]+\)：\S/)?.[1] ?? (() => { throw new Error(`${h[2]} 的"部分做到的控制"要写成"[编号](链接)：做到什么；没有什么"：${x}`); })()) });
  }
  return out;
}

export function derive() {
  const out = new Map(), get = p => out.get(p) ?? read(p), P = readProducts();
  const link = (x, base = '') => `[${x.k} ${x.name}](${base}${x.file}#${x.k.toLowerCase()})`;
  const chapters = list('chapters'), find = n => chapters.find(p => basename(p).startsWith(n + '-'));
  const strength = new Map();

  for (const p of chapters.filter(p => !basename(p).startsWith('17-'))) {
    const s = read(p), ids = [...s.matchAll(DEF)].map(m => (strength.set(m[1], m[2]), m[1])).sort();
    if (!ids.length) continue;
    const mine = cs => cs.filter(c => c.slice(0, 3) === ids[0].slice(0, 3)).sort();
    const rows = P.map(x => [x, mine(x.full), mine(x.part)]).filter(([, full, part]) => full.length + part.length)
      .sort((a, b) => b[1].length + b[2].length - a[1].length - a[2].length || a[0].k.localeCompare(b[0].k));
    const covered = new Set(rows.flatMap(([, full, part]) => [...full, ...part])), none = ids.filter(c => !covered.has(c));
    const table = ['下表写 MVP 现在做到的程度。"部分做到"的控制差什么，见产品页。产品只做技术部分，制度和流程仍由责任角色落实。', '',
      '| 产品 | 在本章的作用 | 完全做到 | 部分做到 |', '|---|---|---|---|', ...rows.map(([x, full, part]) => `| ${link(x, '../products/')} | ${x.one} | ${full.join('、') || '—'} | ${part.join('、') || '—'} |`), '',
      ...none.length ? [`MVP 没有覆盖的控制：${none.join('、')}。它们靠制度、流程、合同或其他系统落实。`, ''] : []].join('\n');
    out.set(p, swap(s, /(?<=^### 4\.\d+ 落实控制的产品\n\n)[\s\S]*?(?=^## 5)/m, table + '\n', basename(p)));
  }

  const p00 = list('products').find(p => p.includes('P00-'));
  out.set(p00, get(p00).replace(/^\| (K\d\d) \| [^|]+ \| [^|]+ \|/gm, (m, k) => {
    const x = P.find(x => x.k === k); return x ? `| ${k} | [${x.name}](${x.file}#${k.toLowerCase()}) | ${x.one} |` : m;
  }));

  const full = new Set(P.flatMap(x => x.full)), part = new Set(P.flatMap(x => x.part).filter(c => !full.has(c)));
  out.set(p00, swap(get(p00), /^MVP 覆盖控制的程度：.+?。/m, `MVP 覆盖控制的程度：${strength.size} 条控制中，${full.size} 条至少有一个产品完全做到，${part.size} 条只做到一部分，${strength.size - full.size - part.size} 条没有产品。`, 'P00 的覆盖程度'));

  // Chapter 17: the text up to 理由 of each definition, and its 证据. A reference to a section gets the number of its chapter.
  const a = find('17'), text = new Map(), evidence = m => m.input.slice(m.index, m.input.indexOf('\n', m.index)).match(/证据：.+$/)?.[0] ?? (() => { throw new Error(`${m[1]} 没有写证据`); })();
  for (const p of chapters.filter(p => !basename(p).startsWith('17-'))) for (const m of read(p).matchAll(/^(?:- )?\*\*([A-Z]{3}-\d{2})\*\*（(必须|应该)）(.+?)(?=（(?:准入|约束|观测|响应)）|理由：|$)/gm))
    text.set(m[1], `（${m[2]}）${`${m[3].trim()}${evidence(m)}`.replace(/(?<!章)第 (5[\d.]*) 节/g, `第 ${basename(p).slice(0, 2)} 章第 $1 节`)}`);
  out.set(a, get(a).replace(/^(- \[ \] \*\*([A-Z]{3}-\d\d)\*\*).*$/gm, (m, h, c) => text.has(c) ? h + text.get(c) : m));
  // Chapter 18: the text of each baseline control. The rows are chosen by hand.
  const b = find('18'), short = c => text.get(c).replace(/^（..）/, '').replace(/ ?证据：.*$/, ''), group = {};
  out.set(b, get(b).replace(/^\| ([A-Z]{3}-\d\d) \|[^|\n]*\|$/gm, (m, c) => text.has(c) ? `| ${c} | ${short(c)} |` : m));
  for (const m of get(b).matchAll(/^\*\*([甲乙丙])组：[^\n]+\n\n((?:\|.*\n)+)/gm)) for (const c of m[2].matchAll(/^\| ([A-Z]{3}-\d\d) /gm)) group[c[1]] = m[1];
  const hr = join(HB, 'README.md');
  out.set(hr, swap(get(hr), /\d+ 条基线控制/, `${Object.keys(group).length} 条基线控制`, '基线控制的数量'));
  // The scoping tool lists the controls themselves: [number, 必须 = 1, baseline group, text]
  const sc = join(HB, 'interactive/scenario-scoping.html');
  out.set(sc, swap(get(sc), /(?<=\/\* sync:controls \*\/\n)[\s\S]*?(?=\s*\/\* \/sync \*\/)/, '  var CONTROLS = [\n' + [...text].sort(([x], [y]) => x < y ? -1 : 1)
    .map(([c, t]) => '    ' + JSON.stringify([c, +t.startsWith('（必须'), group[c] ?? '', short(c).replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')])).join(',\n') + '\n  ];', '定级工具的控制清单'));
  // Count the checklist by group
  const  count = {}; let stage = -1;
  for (const l of get(a).split('\n')) {
    const g = l.match(/^\*\*(准入|约束|观测|响应)\*\*$/), c = l.match(/^- \[ \] \*\*([A-Z]{3})-\d\d\*\*（(必须|应该)/);
    if (/^##/.test(l)) stage = -1;
    if (g) stage = ['准入', '约束', '观测', '响应'].indexOf(g[1]);
    if (c) { const n = count[c[1]] ??= Array(7).fill(0); if (stage < 0) throw new Error(`第 17 章的 ${l} 不在准入、约束、观测或响应之下`); n[stage]++; n[c[2] === '必须' ? 4 : 5]++; n[6]++; }
  }
  const sum = Object.values(count).reduce((x, y) => x.map((v, i) => v + y[i]), Array(7).fill(0));
  out.set(a, get(a).replace(/^(\| \[[^|]+ \| ([A-Z]{3}) \|)[ \d|]+$/gm, (m, h, k) => count[k] ? `${h} ${count[k].join(' | ')} |` : m)
    .replace(/^\| \*\*合计\*\* .*$/m, `| **合计** | — | ${sum.map(n => `**${n}**`).join(' | ')} |`));
  // A link such as [13 身份、权限与密钥](13-….md) always carries the title of its target
  const title = new Map(['chapters', 'products', 'templates'].flatMap(list).map(p => [basename(p), read(p).match(/^# (.+)$/m)[1].trim()]));
  for (const p of [...['chapters', 'products', 'templates'].flatMap(list), join(HB, 'README.md')])
    out.set(p, get(p).replace(/\[([PT]?\d\d) (?!章)([^\]]+)\](?=\((?:[^)#\s]*\/)?([PT]?\d\d-[^)#\/\s]+\.md)\))/g, (m, n, t, f) => title.has(f) && !/第 ?\d/.test(t) ? `[${title.get(f)}]` : m));

  // tools/README.md: component, command, module
  const tr = join(ROOT, 'tools/README.md'), src = join(ROOT, 'tools/src/adss'), mods = {};
  for (const f of readdirSync(src).filter(f => f.endsWith('.py')).sort()) for (const k of (read(join(src, f)).match(/^"""(K\d\d(?: and K\d\d)?)/)?.[1] ?? '').match(/K\d\d/g) ?? []) (mods[k] ??= []).push(f);
  const cat = [...get(p00).matchAll(/^\| (K\d\d) \| \[([^\]]+)\].*\| ([^|]+) \|$/gm)].sort((x, y) => x[1].localeCompare(y[1]));
  out.set(tr, swap(get(tr), /(?<=<!-- sync:modules -->\n)[\s\S]*?(?=<!-- \/sync -->)/, ['| 组件 | 名称 | 命令 | 模块（`src/adss/`） |', '|---|---|---|---|', ...cat.map(([, k, n, c]) => {
    if (!mods[k]) throw new Error(`没有模块在第一行写明 ${k}`);
    return `| ${k} | ${n} | ${c} | ${mods[k].map(f => `\`${f}\``).join('、')} |`; })].join('\n') + '\n', 'tools/README.md'));

  // T02: the conditions and deadlines of each severity level come from chapter 15
  const t02 = list('templates').find(p => p.includes('T02-')), sev = new Map([...read(find('15')).matchAll(/^\| (SEV\d) [^|]+ \| ([^|]+ \| [^|]+) \|/gm)].map(m => [m[1], m[2]]));
  if (sev.size !== 4) throw new Error('第 15 章的 SEV 表无法读取');
  out.set(t02, get(t02).replace(/^(\| (SEV\d) [^|]+ \|) [^|]+ \| [^|]+ \|/gm, (m, h, k) => `${h} ${sev.get(k)} |`));

  for (const p of [find('01'), join(HB, 'tools/shell-head.html')]) out.set(p, get(p).replace(/\d{3}(?= 条控制)/g, strength.size));
  return out;
}

export const stale = () => [...derive()].filter(([p, s]) => s !== read(p)).map(([p]) => p.slice(ROOT.length + 1));
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const d = [...derive()].filter(([p, s]) => s !== read(p));
  for (const [p, s] of d) { writeFileSync(p, s); console.log('更新', p.slice(ROOT.length + 1)); }
  console.log(d.length ? `共更新 ${d.length} 个文件` : '没有需要更新的内容');
}
