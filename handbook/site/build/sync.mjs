// Rewrite every table that repeats facts from another page. Edit the source, then run this; never edit the derived tables.
//   Source: product pages P01–P06 (bold one-liner, 完全做到的控制, 部分做到的控制, bold lead of 引入的风险 and 实现难点)
//           solution chapters (control definitions) and the checklist groups in chapter 17
//           the component number in the first line of each module below products/packages and products/frameworks
//           what each tool declares in its pyproject.toml
//           layers.mjs (layer → risk → control) and frameworks.mjs (external risk lists)
//           effects.mjs (what a measure against a root cause changes) and paths.mjs (how far a risk path is controlled)
//           the table of controls without a product in P00, section 1.2 (its counts are derived); the cases of chapter 19 and the scoping page (the numbers in P08, section 2.10)
//           catalog/components.yaml and catalog/tools.yaml (human-facing component and tool names)
//   Derived: the commands and the installation in products/packages/<tool>/README.md, sections 2.1–2.3 of chapter 01, the summary of the layers in README.md, the data in governance-map.html, 落实控制的产品 in the chapters, name and 做什么 in P00, wording, 证据 and totals in chapter 17 (its groups stay by hand:
//            they hold the phase of each control), "NNN 条控制", link titles, the text of the baseline in chapter 18, the key controls in section 4.3 of chapter 17 and in maturity-assessment.html (source: the mark 关键项 in the baseline tables of chapter 18), the control list in scenario-scoping.html, the conditions and deadlines of SEV1–SEV4 in T02, the size of the baseline in README.md (source: chapter 15), the number of interactive tools in README.md and shell-head.html (source: labs.mjs), the module table, and the table of the tools and what they need (source: their pyproject.toml) in products/README.md
// Usage: node handbook/site/build/sync.mjs        check.mjs calls derive() and fails when a file is not up to date.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { contentFiles } from './content.mjs';
import { join, dirname, resolve, basename, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { LAYERS, REFS, ROOTS, TRACKS, items, topics } from './layers.mjs';
import { FRAMEWORKS, OUTSIDE } from './frameworks.mjs';
import { componentsOf, declared, modules, registered, tools } from './commands.mjs';
import { LABS } from '../render/labs.mjs';
import { EFFECTS, KINDS } from './effects.mjs';
import { PATHS } from './paths.mjs';
import { loadScoping } from './scoping.mjs';
import { measure } from './cases.mjs';
import { readDefinitions } from './definitions.mjs';
import { loadCatalog } from './catalog.mjs';

const HB = resolve(dirname(fileURLToPath(import.meta.url)), '../..'), ROOT = resolve(HB, '..');
const CATALOG = loadCatalog(ROOT);
const CLI_CATALOG = join(ROOT, 'products/frameworks/inspection-runtime/src/inspection_runtime/cli_catalog.json');
const read = p => readFileSync(p, 'utf8');
const groupOf = name => name === 'products' ? 'capabilities' : name;
const list = name => contentFiles(HB, groupOf(name)).map(file => join(HB, file));
const pageOf = (name, n) => list(name).find(p => basename(p).startsWith(n + '-')) ?? (() => { throw new Error(`缺少 handbook/content/${groupOf(name)}/ 下的 ${n}-….md`); })();
const DEF = /^(?:- )?\*\*([A-Z]{3}-\d{2})\*\*（(必须|应该)/gm;
const swap = (s, re, text, what) => { if (!re.test(s)) throw new Error(`找不到要更新的位置：${what}`); return s.replace(re, () => text); };

const nameOf = k => CATALOG.components[k] ?? (() => { throw new Error(`catalog/components.yaml 没有 ${k}`); })();

/** One entry per product section. `full` and `part` hold control numbers. The note on a partial control stays on the product page. */
export function readProducts() {
  const out = [];
  for (const p of list('products')) for (const sec of read(p).split(/^(?=##? |### )/m)) {
    const h = sec.match(/^### <a id="(k\d\d)"><\/a>(K\d\d) (.+)$/m);
    if (!h) continue;
    const row = n => sec.match(new RegExp(`^\\| ${n} \\| (.*) \\|$`, 'm'))?.[1] ?? (() => { throw new Error(`${h[2]} 缺少"${n}"`); })();
    const lead = n => row(n).match(/^\*\*(.+?)。\*\*/)?.[1] ?? (() => { throw new Error(`${h[2]} 的"${n}"要以一句加粗的概括开头`); })();
    out.push({ k: h[2], name: nameOf(h[2]), file: p, group: read(p).match(/^# P\d\d (.+)$/m)[1], one: sec.match(/^\*\*(.+?)。\*\*$/m)[1],
      risk: lead('引入的风险'), hard: lead('实现难点'),
      full: [...row('完全做到的控制').matchAll(/\[([A-Z]{3}-\d{2})\]/g)].map(m => m[1]),
      part: row('部分做到的控制').split('<br>').filter(x => x !== '没有').map(x => x.match(/^\[([A-Z]{3}-\d{2})\]\([^)]+\)：\S/)?.[1] ?? (() => { throw new Error(`${h[2]} 的"部分做到的控制"要写成"[编号](链接)：做到什么；没有什么"：${x}`); })()) });
  }
  return out;
}

/** The table of controls without a product in P00: class → who → control numbers. Written by hand; check.mjs compares it with the product pages. */
export const uncovered = p00 => [...(p00.match(/^### 1\.2 [^\n]+\n[\s\S]*?(?=^##)/m)?.[0] ?? '').matchAll(/^\| ([^|]+) \| ([^|]+) \| ([^|]+) \| ([^|]+) \|$/gm)].slice(1)
  .filter(m => !/^-+$/.test(m[1])).map(m => ({ kind: m[1].trim(), controls: m[4].match(/[A-Z]{3}-\d\d/g) ?? [] }));

export function derive() {
  const out = new Map(), get = p => out.get(p) ?? read(p), P = readProducts();
  const href = (source, target) => relative(dirname(source), target).split(sep).join('/');
  const link = (source, product, label = product.name) => `[${label}](${href(source, product.file)}#${product.k.toLowerCase()})`;
  const chapters = list('solution'), find = n => pageOf('solution', n);
  // The heading of a product section carries the name in the catalog
  for (const p of list('products')) out.set(p, read(p).replace(/^(### <a id="k\d\d"><\/a>)(K\d\d) .+$/gm, (m, a, k) => `${a}${k} ${nameOf(k)}`));
  // Nothing is derived from a definition that cannot be cut into requirement, reason and evidence
  const broken = chapters.filter(p => !basename(p).startsWith('17-')).flatMap(p => readDefinitions(read(p)).filter(d => d.bad).map(d => `${p.slice(ROOT.length + 1)}:${d.line} ${d.id} 的定义行不合格式：${d.bad}`));
  if (broken.length) throw new Error(`${broken.join('\n')}\n写成：**XXX-NN**（必须）要求。理由：……证据：……`);
  const strength = new Map();

  for (const p of chapters.filter(p => !basename(p).startsWith('17-'))) {
    const s = read(p), ids = [...s.matchAll(DEF)].map(m => (strength.set(m[1], m[2]), m[1])).sort();
    if (!ids.length) continue;
    const mine = cs => cs.filter(c => c.slice(0, 3) === ids[0].slice(0, 3)).sort();
    const rows = P.map(x => [x, mine(x.full), mine(x.part)]).filter(([, full, part]) => full.length + part.length)
      .sort((a, b) => b[1].length + b[2].length - a[1].length - a[2].length || a[0].k.localeCompare(b[0].k));
    const covered = new Set(rows.flatMap(([, full, part]) => [...full, ...part])), none = ids.filter(c => !covered.has(c));
    const table = ['下表写 MVP 现在做到的程度。"部分做到"的控制差什么，见产品页。产品只做技术部分，制度和流程仍由责任角色落实。', '',
      '| 产品 | 在本章的作用 | 完全做到 | 部分做到 |', '|---|---|---|---|', ...rows.map(([x, full, part]) => `| ${link(p, x, `${x.k} ${x.name}`)} | ${x.one} | ${full.join('、') || '—'} | ${part.join('、') || '—'} |`), '',
      ...none.length ? [`MVP 没有覆盖的控制：${none.join('、')}。它们靠制度、流程、合同或其他系统落实。`, ''] : []].join('\n');
    out.set(p, swap(s, /(?<=^### 4\.\d+ 落实控制的产品\n\n)[\s\S]*?(?=^## 5)/m, table + '\n', basename(p)));
  }

  const p00 = pageOf('products', 'P00');
  out.set(p00, get(p00).replace(/^\| (K\d\d) \| [^|]+ \| [^|]+ \|/gm, (m, k) => {
    const x = P.find(x => x.k === k); return x ? `| ${k} | ${link(p00, x)} | ${x.one} |` : m;
  }));

  const full = new Set(P.flatMap(x => x.full)), part = new Set(P.flatMap(x => x.part).filter(c => !full.has(c)));
  out.set(p00, swap(get(p00), /^MVP 覆盖控制的程度：.+?。/m, `MVP 覆盖控制的程度：${strength.size} 条控制中，${full.size} 条至少有一个产品完全做到，${part.size} 条只做到一部分，${strength.size - full.size - part.size} 条没有产品。`, 'P00 的覆盖程度'));
  const split = uncovered(get(p00)), kinds = `没有产品的 ${split.reduce((n, x) => n + x.controls.length, 0)} 条控制分成四类：${split.map(x => `${x.kind} ${x.controls.length} 条`).join('，')}。`;
  out.set(p00, swap(get(p00), /^没有产品的 .+?。/m, kinds, 'P00 的四类统计'));
  // P00: the risk paths. How far each control goes comes from the product pages
  const far = c => full.has(c) ? '完全' : part.has(c) ? '部分' : '没有产品';
  out.set(p00, swap(get(p00), /(?<=<!-- sync:paths -->\n)[\s\S]*?(?=<!-- \/sync -->)/, ['| 风险路径 | 必要控制（MVP 做到的程度） | 必要的部署前提 | 已验证 | 没有验证 | 正常业务 | 结论 |', '|---|---|---|---|---|---|---|',
    ...PATHS.map(p => `| **${p.name}**（${p.cases}） | ${p.controls.map(c => `${c}（${far(c)}）`).join('、')} | ${p.premises.map(x => `${x.text}（${x.proof ? '已验证' : '没有验证'}）`).join('；')} | ${p.tested.map(x => x[0]).join('；')} | ${p.untested.join('；')} | ${p.normal} | ${p.verdict} |`), '',
    `${PATHS.length} 条路径中，结论是"已验证"的有 ${PATHS.filter(p => p.verdict === '已验证').length} 条。`, ''].join('\n') + '\n', 'P00 的风险路径'));
  // P08: numbers about this repository
  const p08 = pageOf('products', 'P08'), n8 = measure(read(find('19')), P, loadScoping(read(join(HB, 'interactive/scenario-scoping.html')))), pct = (a, b) => `${a} / ${b}（${(100 * a / b).toFixed(1)}%）`;
  out.set(p08, swap(get(p08), /(?<=<!-- sync:metrics -->\n)[\s\S]*?(?=<!-- \/sync -->)/, ['| 指标 | 怎样算 | 现在 |', '|---|---|---|',
    `| 业务验收样板覆盖率 | 第 19 章的样板中，有独立业务验收结果的数量 | ${pct(n8.tested.length, n8.cases)}。有附件的 ${n8.attached.length} 个；结论：${n8.results.join('，')} |`,
    `| 场景验收控制的完整实现比例 | 样板的安全验收附件直接引用的控制中，至少有一个产品完全做到的数量 | ${pct(n8.done.length, n8.cited.length)}。完全做到：${n8.done.join('、') || '没有'}；其余：${n8.cited.filter(c => !n8.done.includes(c)).join('、')} |`,
    `| S1 申请的非候选核对负担 | S1 样本的全量审计底稿中，非候选的行数 | ${pct(n8.idle, n8.rows)}。申请人的任务单是 ${n8.tasks} 行，另外引用 ${n8.shared} 条企业共用基线 |`, ''].join('\n') + '\n', 'P08 的三个指标'));
  out.set(p08, swap(get(p08), /^没有产品的 .+?。/m, kinds, 'P08 的四类统计'));

  // Chapter 17: the text up to 理由 of each definition, and its 证据. A reference to a section gets the number of its chapter.
  const a = find('17'), text = new Map(), evidence = m => m.input.slice(m.index, m.input.indexOf('\n', m.index)).match(/证据：.+$/)?.[0] ?? (() => { throw new Error(`${m[1]} 没有写证据`); })();
  for (const p of chapters.filter(p => !basename(p).startsWith('17-'))) for (const m of read(p).matchAll(/^(?:- )?\*\*([A-Z]{3}-\d{2})\*\*（(必须|应该)）(.+?)(?=（(?:准入|约束|观测|响应)）|理由：|$)/gm))
    text.set(m[1], `（${m[2]}）${m[3].trim()}${evidence(m)}`
      .replace(/(?<!章)第 (5[\d.]*) 节/g, `第 ${basename(p).slice(0, 2)} 章第 $1 节`)
      .replace(/(?<=\]\()([^:#)\s]+\.md)(?=[#)])/g, target => href(a, resolve(dirname(p), target))));
  out.set(a, get(a).replace(/^(- \[ \] \*\*([A-Z]{3}-\d\d)\*\*).*$/gm, (m, h, c) => text.has(c) ? h + text.get(c) : m));
  // Chapter 18: the text of each baseline control. The rows are chosen by hand.
  const b = find('18'), short = c => text.get(c).replace(/^（..）/, '').replace(/ ?证据：.*$/, ''), group = {};
  // The mark **关键项** in a row is set by hand: its criteria are in section 4.3 of chapter 17. It is kept here, and the lists of these controls come from it.
  const KEY = '**关键项**。', keys = [];
  out.set(b, get(b).replace(/^\| ([A-Z]{3}-\d\d) \|([^|\n]*)\|$/gm, (m, c, old) => { if (!text.has(c)) return m; const k = old.trim().startsWith(KEY); if (k) keys.push(c); return `| ${c} | ${k ? KEY : ''}${short(c)} |`; }));
  for (const m of get(b).matchAll(/^\*\*([甲乙丙])组：[^\n]+\n\n((?:\|.*\n)+)/gm)) for (const c of m[2].matchAll(/^\| ([A-Z]{3}-\d\d) /gm)) group[c[1]] = m[1];
  const reason = c => chapters.filter(p => !basename(p).startsWith('17-')).map(p => read(p).match(new RegExp(`^(?:- )?\\*\\*${c}\\*\\*（.*?理由：(.*?)证据：`, 'm'))?.[1]).find(Boolean).trim();
  const first = t => t.match(/^.*?。/)[0];
  out.set(a, swap(get(a), /(?<=<!-- sync:keys -->\n)[\s\S]*?(?=<!-- \/sync -->)/, ['| 关键项 | 组 | 要求（第一句） | 为什么（第一句） |', '|---|---|---|---|', ...keys.map(c => `| ${c} | ${group[c]} | ${first(short(c))} | ${first(reason(c))} |`), ''].join('\n') + '\n', '第 17 章的关键项'));
  const mt = join(HB, 'interactive/maturity-assessment.html');
  out.set(mt, swap(get(mt), /(?<=\/\* sync:keys \*\/\n)[\s\S]*?(?=\n\/\* \/sync \*\/)/, `var KEYS = ${JSON.stringify(keys.map(c => [c, group[c]]))};`, '成熟度自评的关键项'));
  const hr = join(HB, 'README.md');
  out.set(hr, swap(get(hr), /\d+ 条基线控制/, `${Object.keys(group).length} 条基线控制`, '基线控制的数量'));
  // The scoping tool lists the controls themselves: [number, 必须 = 1, baseline group, text, evidence]
  const finance = join(HB, 'interactive/financial-review.html');
  const domains = get(join(HB, 'content/industries/I01-financial-agents.md')).split('\n')
    .filter(line => /^\| 0[1-8] /.test(line)).map(line => line.split('|').slice(1,-1).map(s => s.trim()));
  if (domains.length !== 8 || domains.some((r,i) => r.length !== 4 || !r[0].startsWith('0'+(i+1)))) throw new Error('I01 八域表格式错误');
  out.set(finance, swap(get(finance), /(?<=\/\* sync:finance \*\/)[\s\S]*?(?=\/\* end \*\/)/, JSON.stringify(domains), 'I01 八域'));
  const sc = join(HB, 'interactive/scenario-scoping.html');
  out.set(sc, swap(get(sc), /(?<=\/\* sync:controls \*\/\n)[\s\S]*?(?=\s*\/\* \/sync \*\/)/, '  var CONTROLS = [\n' + [...text].sort(([x], [y]) => x < y ? -1 : 1)
    .map(([c, t]) => '    ' + JSON.stringify([c, +t.startsWith('（必须'), group[c] ?? '', short(c).replace(/\[([^\]]+)\]\([^)]+\)/g, '$1'), t.split('证据：').at(-1)])).join(',\n') + '\n  ];', '定级工具的控制清单'));

  // Layers: chapter 01 sections 2.1–2.3, the summary in README.md and the map. Phase of a control: its group in chapter 17. Support: the product pages.
  const PH = ['准入', '约束', '观测', '响应'], phase = new Map(), ids = cs => [...cs].sort().join('、');
  { let g = ''; for (const l of get(a).split('\n')) { const h = l.match(/^\*\*(准入|约束|观测|响应)\*\*$/), c = l.match(/^- \[ \] \*\*([A-Z]{3}-\d\d)\*\*/); if (h) g = h[1]; if (c) phase.set(c[1], g); } }
  const level = c => full.has(c) ? 0 : part.has(c) ? 1 : 2, tally = cs => cs.reduce((n, c) => (n[level(c)]++, n), [0, 0, 0]), of = l => l.topics.flatMap(t => t.controls);
  // Support in words, so that a cell can be read without the header: which products, and how far they go.
  const says = cs => { const [f, p, n] = tally(cs); return !cs.length ? '—' : f === cs.length ? '完全做到' : n === cs.length ? '没有产品' : `${n ? `${cs.length} 条中 ${f + p} 条有产品` : '都有产品'}${f ? `，${f} 条完全做到` : ''}`; };
  const makers = cs => P.filter(x => cs.some(c => x.full.includes(c) || x.part.includes(c))).map(x => link(one, x)).join('、');
  const support = cs => { const m = makers(cs); return m ? `${says(cs)}：${m}` : '没有产品，靠制度和流程'; };
  const named = t => { const fs = FRAMEWORKS.filter(f => items.some(i => i.f === f.key && i.topics.includes(t.id))); return fs.length ? `<span class="tip" data-tip="${fs.map(f => f.short).join('、')}">${fs.length} 份</span>` : '—'; };
  const chap = n => `[${n}](${href(one, find(n))})`, sumOf = k => LAYERS.reduce((n, l) => n + k(l), 0);
  const head = l => `${l.n} ${l.name}`, one = find('01'), outs = items.filter(i => !i.topics.length), bare = topics.filter(t => tally(t.controls)[2] === t.controls.length);
  const empty = LAYERS.flatMap(l => PH.filter(p => !of(l).some(c => phase.get(c) === p)).map(p => `${l.name}（${p}）`));
  const s21 = [`每一层的控制都应该覆盖准入、约束、观测和响应四个阶段。${empty.length ? `没有控制的阶段：${empty.join('、')}。` : '现在每一层都覆盖了四个阶段。'}没有产品的控制靠制度、流程、合同或其他系统落实。章节编号可以悬停查看标题。`, '',
    '| 层 | 要回答的问题 | 风险 | 控制 | MVP 支持 | 章节 |', '|---|---|---|---|---|---|',
    ...[['一次请求经过的七层', LAYERS.filter(l => !l.across)], ['贯穿每一层的五件事', LAYERS.filter(l => l.across)]].flatMap(([, ls]) => ls.map(l => `| **${head(l)}** | ${l.ask}？ | ${l.topics.length} 类 | ${of(l).length} 条 | ${says(of(l))} | ${l.chapters.map(chap).join('、')} |`)),
    `| **合计** | — | **${topics.length} 类** | **${sumOf(l => of(l).length)} 条** | **${says(LAYERS.flatMap(of))}** | — |`, ''].join('\n');
  const s22 = [`每一层用同一种格式。"MVP 支持"写哪些产品落实这类风险的控制，以及做到多少。"公开清单"是第 2.3 节的 ${FRAMEWORKS.length} 份清单中，有几份提到这类风险，悬停可以看到是哪几份。控制编号可以悬停查看要求，点击跳到定义。"参考"是公开的产品、项目和指南，括号中是值得参考的部分；列出不代表推荐。`, '', ...LAYERS.flatMap(l => [`**${head(l)}：${l.ask}？**`, '', '| 风险 | 怎样治理 | MVP 支持 | 公开清单 | 控制 |', '|---|---|---|---|---|',
    ...l.topics.map(t => `| ${t.name} | ${t.plan} | ${support(t.controls)} | ${named(t)} | ${ids(t.controls)} |`), '', `参考：${REFS[l.n].map(([who, name, url, what]) => `${who} [${name}](${url})（${what}）`).join('；')}。`, ''])].join('\n');
  const s23 = [`把 ${FRAMEWORKS.length} 份公开的风险清单逐条放进上面的表。共 ${items.length} 条：${items.length - outs.length} 条归入至少一类风险，${outs.length} 条在范围外，没有遗漏的条目。一条出现在多份清单中时，重复计算。归类由本方案完成，不是发布方的意见。`, '',
    '| 清单 | 发布 | 条目 | 已归入 | 范围外 |', '|---|---|---|---|---|', ...FRAMEWORKS.map(f => { const x = items.filter(i => i.f === f.key), n = x.filter(i => !i.topics.length).length; return `| [${f.name}](${f.url}) | ${f.date} | ${x.length} | ${x.length - n} | ${n || '—'} |`; }), '',
    '范围外的条目和原因：', '', '| 原因 | 条目 |', '|---|---|', ...Object.entries(OUTSIDE).map(([k, why]) => [why, outs.filter(i => i.out[0] === k)]).filter(([, x]) => x.length).map(([why, x]) => `| ${why} | ${x.map(i => `${i.name}（${i.id}）`).join('、')} |`), '',
    '**从表中能看到的缺口**', '', `- 没有任何产品支持的风险有 ${bare.length} 类：${bare.map(t => `${t.name}（${t.layer.name}）`).join('、')}。`, ...empty.length ? [`- 没有控制的格子：${empty.join('、')}。这些层在该阶段依靠其他层的控制。`] : [],
    '- 归入一类风险，只说明有对应的控制，不说明控制足够。控制是否有效，要用第 17 章的证据检查。', ''].join('\n');
  for (const [h, body, next] of [['2.1 十二层一览', s21, '### 2.2 '], ['2.2 每一层的风险和方案', s22, '### 2.3 '], ['2.3 有没有遗漏', s23, '### 2.4 ']])
    out.set(one, swap(get(one), new RegExp(`(?<=^### ${h.replace('.', '\\.')}\\n\\n)[\\s\\S]*?(?=^${next.replace('.', '\\.')})`, 'm'), body + '\n', `第 01 章 ${h}`));
  const tname = id => topics.find(t => t.id === id).name;
  out.set(one, swap(get(one), /(?<=<!-- sync:roots -->\n)[\s\S]*?(?=<!-- \/sync -->)/, ['| 根本原因 | 风险 | 根本的办法 | 其中基线 | 根本的办法有没有产品 | 只能减轻 |', '|---|---|---|---|---|---|',
    ...ROOTS.map(r => `| ${r.n} ${r.name} | ${r.topics.length} 类 | ${r.cuts.length} 条 | ${r.cuts.filter(c => group[c]).length} 条 | ${says(r.cuts)} | ${r.eases.length} 条 |`), '',
    '**能消除的条件。** 下面的后果只在前提成立时不会发生。反例测试只检查 MVP 的机制，不检查企业部署的前提。', '',
    ...Object.entries(EFFECTS).flatMap(([c, l]) => l.filter(x => x[0] === KINDS[0]).map(([, x]) => `- ${c}：不会发生"${x.consequence}"。前提：${x.premise}。反例测试：\`${x.test}\`。`)).sort(), '',
    ...ROOTS.flatMap(r => [`**根因 ${r.n}：${r.name}**`, '', `- 为什么：${r.why}。`, `- 评审时先问：${r.ask}`, `- 根本的办法：${r.cut}（${ids(r.cuts)}）。`, `- 只能减轻：${r.ease}（${ids(r.eases)}）。不能代替根本的办法。`,
      ...KINDS.map(k => [k, [...r.cuts, ...r.eases].sort().flatMap(c => (EFFECTS[c] ?? []).filter(x => x[0] === k).map(([, x]) => typeof x === 'string' ? `${c} ${x.replace(/。(?=条件)/, '，').replace(/。/g, '，')}` : c))]).filter(([, x]) => x.length).map(([k, x]) => `- 效果 · ${k}：${x.join('；')}。`), `- 边界：${r.limit}。`, `- 包括的风险：${r.topics.map(tname).join('；')}。`, ''])].join('\n') + '\n', '第 01 章的根本原因'));
  const tracked = topics.filter(t => TRACKS[t.id]);
  const trackLinks = row => row.replace(/(?<=\]\()(\d\d)-[\w-]+\.md(?=\))/g, (_, chapter) => href(one, find(chapter)));
  out.set(one, swap(get(one), /(?<=<!-- sync:tracks -->\n)[\s\S]*?(?=<!-- \/sync -->)/, [`${topics.length} 类风险中，${tracked.length} 类有明显的存量，适合拆成三条线：`, '', '| 层和场景 | ① 卡新增和更新 | ② 清存量 | ③ 定期巡查 | 看哪个数字 |', '|---|---|---|---|---|', ...tracked.map(t => `| **${head(t.layer)}**<br>${t.name} | ${trackLinks(TRACKS[t.id].join(' | '))} |`), ''].join('\n') + '\n', '第 01 章的三条线'));
  // Chapter 22: the products taken apart in section 4 of chapters 23–29
  const c22 = find('22'), cells = l => l.split('|').slice(1, -1).map(x => x.trim()), dis = ['23', '24', '25', '26', '27', '28', '29'].map(n => { const t = read(find(n)), rows = t.match(/^### 4\.\d+ 一眼对比\n[\s\S]*?((?:^\|.*\n)+)/m)?.[1].trim().split('\n').map(cells); if (!rows) throw new Error(`第 ${n} 章没有"一眼对比"表`); const k = rows[0].indexOf('来源'); if (k < 1) throw new Error(`第 ${n} 章的"一眼对比"没有"来源"一列`); return [n, t.match(/^# \d\d (.+)$/m)[1], rows.slice(2).map(r => [r[0], r[k]])]; });
  out.set(c22, swap(get(c22), /(?<=<!-- sync:ai4s -->\n)[\s\S]*?(?=<!-- \/sync -->)/, ['| 领域 | 拆解的产品和项目（来源） |', '|---|---|', ...dis.map(([n, t, r]) => `| [${n} ${t}](${href(c22, find(n))}) | ${r.map(([a, b]) => `${a}（${b}）`).join('；')} |`), '', `共 ${dis.reduce((n, d) => n + d[2].length, 0)} 行。有的行包含几个相近的项目。`, ''].join('\n') + '\n', '第 22 章的产品目录'));
  out.set(hr, swap(get(hr), /^十二层共 .*$/m, `十二层共 ${topics.length} 类风险、${sumOf(l => of(l).length)} 条控制。${FRAMEWORKS.length} 份公开风险清单的 ${items.length} 条中，${items.length - outs.length} 条已归入，${outs.length} 条写明了不管的原因。`, 'README 的分层摘要'));
  const riskName = new Map(chapters.flatMap(p => [...read(p).matchAll(/^\| ((?:[A-Z]{2,3}-)+R?\d{1,2}) \| (.+?) \|(.+)$/gm)].map(m => [m[1], basename(p).startsWith('20-') ? m[3].split('|')[0].trim() : m[2]])));
  const gm = join(HB, 'interactive/governance-map.html'), plain = t => t.replace(/\[([^\]]+)\]\([^)]+\)/g, '$1').replace(/[*`]/g, ''), home = c => [...chapters].find(p => new RegExp(`^(?:- )?\\*\\*${c}\\*\\*（`, 'm').test(read(p)) && !basename(p).startsWith('17-'));
  const homes = new Map([...text.keys()].map(c => [c.slice(0, 3), 0])); for (const k of homes.keys()) homes.set(k, href(gm, home([...text.keys()].find(c => c.startsWith(k)))));
  out.set(gm, swap(get(gm), /(?<=\/\* sync:map \*\/\n)[\s\S]*?(?=\s*\/\* \/sync \*\/)/, '  var MAP = ' + JSON.stringify({
    layers: LAYERS.map(l => ({ n: l.n, name: l.name, ask: l.ask, across: !!l.across, refs: REFS[l.n], topics: l.topics.map(t => ({ id: t.id, name: t.name, plan: t.plan, tracks: (TRACKS[t.id] ?? []).map(plain), risks: t.risks.map(r => [r, plain(riskName.get(r) ?? '')]), controls: t.controls })) })),
    controls: Object.fromEntries([...text].map(([c, t]) => [c, [+t.startsWith('（必须'), PH.indexOf(phase.get(c)), level(c), plain(short(c)), P.filter(x => x.full.includes(c)).map(x => x.k), P.filter(x => x.part.includes(c)).map(x => x.k)]])),
    products: Object.fromEntries(P.map(x => [x.k, [x.name, href(gm, x.file)]])), homes: Object.fromEntries(homes),
    lists: FRAMEWORKS.map(f => ({ key: f.key, name: f.name, date: f.date, items: items.filter(i => i.f === f.key).map(i => [i.id, i.name, i.topics, i.topics.length ? '' : OUTSIDE[i.out[0]]]) })) }) + ';', '分层治理地图'));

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
  const title = new Map([...list('solution'), ...list('products'), ...list('templates')].map(p => [basename(p), read(p).match(/^# (.+)$/m)[1].trim()]));
  for (const p of [...list('solution'), ...list('products'), ...list('templates'), join(HB, 'README.md')])
    out.set(p, get(p).replace(/\[([PT]?\d\d) (?!章)([^\]]+)\](?=\((?:[^)#\s]*\/)?([PT]?\d\d-[^)#\/\s]+\.md)\))/g, (m, n, t, f) => title.has(f) && !/第 ?\d/.test(t) ? `[${title.get(f)}]` : m));

  // products/README.md: component, command, module; then the shared entries of P00
  const tr = join(ROOT, 'products/README.md'), src = join(ROOT, 'products'), mods = {};
  for (const [f, text] of modules(src)) for (const k of componentsOf(text)) (mods[k] ??= []).push(f);
  const { components, shared } = declared(get(p00)), where = registered(src).commands, cat = components.sort((x, y) => x[0].localeCompare(y[0]));
  out.set(tr, swap(get(tr), /(?<=<!-- sync:modules -->\n)[\s\S]*?(?=<!-- \/sync -->)/, ['| 组件 | 名称 | 命令 | 模块（在各包的 `src/` 中） |', '|---|---|---|---|', ...cat.map(([k, n, cs]) => {
    if (!mods[k]) throw new Error(`没有模块在第一行写明 ${k}`);
    return `| ${k} | ${CATALOG.components[k] ?? n}（${k}） | ${cs.map(c => `\`${c}\``).join('、')} | ${mods[k].map(f => `\`${f}\``).join('、')} |`; }), '',
    '公共入口不属于单个组件：', '', '| 命令 | 做什么 | 模块（在各包的 `src/` 中） |', '|---|---|---|', ...shared.map(([c, what]) => {
      if (!where.has(c)) throw new Error(`P00 的公共入口 ${c} 没有在代码中注册`);
      return `| \`${c}\` | ${what} | \`${where.get(c).file}\` |`; })].join('\n') + '\n', 'products/README.md'));
  const names = xs => xs.map(n => `\`${n}\``).join('、') || '—';
  const all = tools(src), toolRows = all.map(t => `| [\`${t.name}\`](packages/${t.name}/README.md) | ${CATALOG.tools[t.name] ?? t.about} | ${t.task} | ${names(t.required.map(([n]) => n))} | ${names([...new Set(t.optional.flatMap(([ns]) => ns))])} |`);
  out.set(tr, swap(get(tr), /(?<=<!-- sync:tools -->\n)[\s\S]*?(?=<!-- \/sync -->)/, ['| 工具 | 用途 | 核心任务 | 必需的工具 | 可选的工具 |', '|---|---|---|---|---|', ...toolRows].join('\n') + '\n', '工具表'));

  // products/packages/<tool>/README.md: its commands with the product sections, and how to install it alone
  const code = modules(src), signs = t => [...code].some(([f, text]) => f.startsWith(`${t.name.replaceAll('-', '_')}/`) && text.includes('"--by"'));
  for (const t of all) {
    const page = join(src, 'packages', t.name, 'README.md');
    if (!existsSync(page)) throw new Error(`缺少 products/packages/${t.name}/README.md，每个工具要有一页说明。照 products/packages/endpoint-inventory/README.md 写`);
    const own = [...where].filter(([c]) => c.split(' ')[0] === t.name), sections = ks => ks.map(k => { const x = P.find(x => x.k === k); return link(page, x, `${x.name}（${k}）`); }).join('、') || `[公共入口](${href(page, p00)}#37-公共入口)`;
    const sets = t.optional.filter(([ns]) => ns.length), one = sets.find(([ns]) => ns.length === 1) ?? sets[0];
    out.set(page, swap(get(page), /(?<=<!-- sync:tool -->\n)[\s\S]*?(?=<!-- \/sync -->)/, [
      '演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。', '', '| 命令 | 做什么 | 产品说明和局限 |', '|---|---|---|',
      ...own.map(([c, x]) => `| \`${c}\` | ${x.about.replace(/K\d\d /g, '').split(`：${c} `)[0]} | ${sections(x.components)} |`), '',
      '## 单独安装', '', '需要 [uv](https://docs.astral.sh/uv/)。在 `products/` 目录运行，本页的其他命令也在这里运行：', '', '```bash', 'uv venv', 'source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境', `uv pip install ./packages/${t.name}`, '```', '',
      '已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。', '',
      ...(t.required.length ? ['一起安装的工具：', '', '| 工具 | 为什么需要 |', '|---|---|', ...t.required.map(([n, why]) => `| [\`${n}\`](../${n}/README.md) | ${why} |`), ''] : []),
      ...(sets.length ? [`可选的工具写在方括号中，例如 \`uv pip install "./packages/${t.name}[${one[2]}]"\`：`, '', '| 方括号中的名称 | 安装的工具 | 用在哪里 |', '|---|---|---|', ...sets.map(([ns, why, k]) => `| \`${k}\` | ${ns.map(n => `[\`${n}\`](../${n}/README.md)`).join('、')} | ${why} |`), ''] : []),
      ...(signs(t) && t.name !== 'reviewer-directory' ? ['写有 `--by <人员>` 的命令要本人在终端登录。先用 [`reviewer-directory`](../reviewer-directory/README.md) 登记人员。', ''] : []),
      '[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。',
    ].join('\n') + '\n', `${t.name} 的说明`));
  }

  out.set(CLI_CATALOG, JSON.stringify({ tools: CATALOG.tools, components: CATALOG.components, component_tools: CATALOG.componentTools }, null, 2) + '\n');

  // T02: the conditions and deadlines of each severity level come from chapter 15
  const t02 = pageOf('templates', 'T02'), sev = new Map([...read(find('15')).matchAll(/^\| (SEV\d) [^|]+ \| ([^|]+ \| [^|]+) \|/gm)].map(m => [m[1], m[2]]));
  if (sev.size !== 4) throw new Error('第 15 章的 SEV 表无法读取');
  out.set(t02, get(t02).replace(/^(\| (SEV\d) [^|]+ \|) [^|]+ \| [^|]+ \|/gm, (m, h, k) => `${h} ${sev.get(k)} |`));

  for (const p of [find('01'), join(HB, 'site/render/shell-head.html')]) out.set(p, get(p).replace(/\d{3}(?= 条控制)/g, strength.size));
  for (const p of [hr, join(HB, 'site/render/shell-head.html')]) out.set(p, swap(get(p), /\d+ 个交互工具/, `${LABS.length} 个交互工具`, `${basename(p)} 的交互工具数量`));
  return out;
}

function currentOutput(file) {
  try { return read(file); } catch (error) {
    if (file === CLI_CATALOG && error.code === 'ENOENT') return '';
    throw error;
  }
}

/** The files that are not up to date, each with the first line that differs. */
export const stale = () => [...derive()].map(([p, s]) => [p, s.split('\n'), currentOutput(p).split('\n')]).filter(([, a, b]) => a.join('\n') !== b.join('\n'))
  .map(([p, a, b]) => ({ file: p.slice(ROOT.length + 1), line: Math.min(b.length, b.findIndex((l, i) => l !== a[i]) + 1 || b.length) }));
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  let all; try { all = derive(); } catch (e) { console.error(`没有派生任何内容。${e.constructor === Error ? e.message : e.stack}`); process.exit(1); }
  const d = [...all].filter(([p, s]) => s !== currentOutput(p));
  for (const [p, s] of d) { writeFileSync(p, s); console.log('更新', p.slice(ROOT.length + 1)); }
  console.log(d.length ? `共更新 ${d.length} 个文件` : '没有需要更新的内容');
}
