// Consistency check for the handbook, the interactive tools and the MVP code.
// Usage: node check.mjs   Exit code 1 when anything does not match. Needs `npm ci` once, because it builds the pages again to compare them.
// Every rule is one call of expect() or same(). check.selftest.mjs fails when a rule has no case that needs it, so add a case there for every new rule.
import { readFileSync, readdirSync, existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runInNewContext } from 'node:vm';
import { execFileSync, spawnSync } from 'node:child_process';
import { Marked } from 'marked';
import { sourcesHash } from './sources.mjs';
import { readTerms } from './terms.mjs';
import { stale, uncovered, readProducts } from './sync.mjs';
import { declared, registered } from './commands.mjs';
import { LABS, cards } from './labs.mjs';
import { draw } from './figures.mjs';
import { audit as layers, ROOTS } from './layers.mjs';
import { auditEffects } from './effects.mjs';
import { PATHS, auditPaths } from './paths.mjs';
import { loadScoping } from './scoping.mjs';
import { auditEvidence } from './evidence.mjs';
import { auditCases, auditMatrix } from './cases.mjs';
import { load as loadRadar, validate as validateRadar } from './radar.mjs';

const HB = resolve(dirname(fileURLToPath(import.meta.url)), '..'), ROOT = resolve(HB, '..');
const read = p => readFileSync(p, 'utf8');
const walk = (d, ext) => readdirSync(d, { withFileTypes: true }).flatMap(e =>
  /^(node_modules|dist|\.venv|__pycache__|\.git|\.claude|\.pytest_cache)$/.test(e.name) ? [] :
  e.isDirectory() ? walk(join(d, e.name), ext) : ext.test(e.name) ? [join(d, e.name)] : []);
const rel = p => p.slice(ROOT.length + 1);
const errors = [];
// For check.selftest.mjs only: with CHECK_SITES=<file>, write which rule (line:column of the call) made each message
const sites = [], traced = process.env.CHECK_SITES;
const site = () => new Error().stack.split('\n').slice(1).find(l => l.includes('/check.mjs:') && !/ at (?:site|expect|same) /.test(l))?.match(/check\.mjs:(\d+:\d+)/)?.[1] ?? '';
if (traced) process.on('exit', () => writeFileSync(traced, JSON.stringify(sites)));
const expect = (ok, msg) => { if (!ok) { errors.push(msg); if (traced) sites.push([site(), msg]); } };
const same = (a, b, what) => {
  const x = new Set(a), y = new Set(b);
  for (const v of x) expect(y.has(v), `${what}: ${v} 只在左侧`);
  for (const v of y) expect(x.has(v), `${what}: ${v} 只在右侧`);
};

// Git decides what exists, so that a local file outside Git gives the same result here and in CI.
// Only the .gitignore files of the repository. --exclude-standard would also read the ignore file of the user, and the result would differ per computer
const RULES = ['--exclude-per-directory=.gitignore'];
const git = (...a) => execFileSync('git', ['ls-files', '-z', ...a], { cwd: ROOT, encoding: 'utf8' }).split('\0').filter(Boolean);
const here = f => existsSync(join(ROOT, f)), tracked = git().filter(here), present = [...tracked, ...git('-o', ...RULES).filter(here)];

// 0. A number names one file. Everything below looks a page up by its number, so stop here when that is not true
const KINDS = [['章节', 'chapters', /^(\d\d)-[^/]+\.md$/], ['产品页', 'products', /^(P\d\d)-[^/]+\.md$/], ['模板', 'templates', /^(T\d\d)-[^/]+\.md$/], ['行业专项', 'industries', /^(I\d\d)-[^/]+\.md$/]];
const fileOf = new Map();  // number → path below handbook/
for (const [what, dir, name] of KINDS) for (const f of present.filter(f => f.startsWith(`handbook/${dir}/`)).map(f => f.slice('handbook/'.length))) {
  const id = f.slice(dir.length + 1).match(name)?.[1];
  expect(id, `handbook/${f} 的文件名没有以${what}的编号开头，不会发布`);
  if (id) { expect(!fileOf.has(id), `编号 ${id} 有两个文件：${fileOf.get(id)} 和 ${f}`); fileOf.set(id, f); }
}
if (errors.length) { console.error(errors.join('\n')); process.exit(1); }

const chapters = walk(join(HB, 'chapters'), /\.md$/).sort();
const ch = n => read(chapters.find(p => p.includes(`/${n}-`)));
const products = walk(join(HB, 'products'), /\.md$/).sort(), overview = read(products.find(p => p.includes('/P00-')));
const audit = ch('17'), templates = walk(join(HB, 'templates'), /\.md$/).sort();

// 1. Controls: defined once, numbered without gaps
const defs = new Map();
for (const p of chapters.filter(p => !p.includes('/17-')))
  for (const m of read(p).matchAll(/^(?:- )?\*\*([A-Z]{3}-\d{2})\*\*（(必须|应该)/gm)) {
    expect(!defs.has(m[1]), `${m[1]} 重复定义：${rel(p)}`);
    defs.set(m[1], m[2]);
  }
const byPrefix = {};
for (const id of defs.keys()) (byPrefix[id.slice(0, 3)] ??= []).push(+id.slice(4));
// A retired number stays in one line of its chapter, so that nobody uses it again. Other pages cite the control that replaces it.
const retired = new Map(chapters.flatMap(p => [...read(p).matchAll(/^> 停用的编号：.*$/gm)].flatMap(l => [...l[0].matchAll(/([A-Z]{3}-\d\d)（由 ([^）]+) 代替）/g)].map(m => [m[1], m[2].split('、')]))));
for (const [id, to] of retired) { expect(!defs.has(id), `${id} 已经停用，不能再定义`); for (const t of to) expect(defs.has(t), `${id} 由不存在的 ${t} 代替`); }
for (const [k, v] of Object.entries(byPrefix)) {
  const n = [...v, ...[...retired.keys()].filter(id => id.startsWith(k)).map(id => +id.slice(4))];
  expect(Math.max(...n) === n.length, `${k} 编号不连续`);
}
const risks = new Map();  // a risk number means one risk
for (const p of chapters) for (const m of read(p).matchAll(/^\| ((?:[A-Z]{2,3}-)+R?\d{1,2}) \|/gm)) if (!/^(UC|TH|K)/.test(m[1]) && !defs.has(m[1])) {
  expect(!risks.has(m[1]) || risks.get(m[1]) === p, `${m[1]} 在 ${rel(p)} 和 ${rel(risks.get(m[1]) ?? p)} 中含义不同`);
  risks.set(m[1], p);
}
// Every control and every numbered risk belongs to one topic of the layered view, and every external risk is in a topic or out of scope for a stated reason
for (const e of layers([...defs.keys()], [...risks.keys()])) expect(false, e);

// 2. The checklist in chapter 17 repeats every control with the same strength
const list = new Map([...audit.matchAll(/^- \[ \] \*\*([A-Z]{3}-\d{2})\*\*（(必须|应该)/gm)].map(m => [m[1], m[2]]));
same(defs.keys(), list.keys(), '控制定义与第 17 章清单');
for (const [id, s] of defs) if (list.has(id)) expect(list.get(id) === s, `${id} 强度不一致：${s} / ${list.get(id)}`);

// 3. The totals in chapter 17
const rows = [...audit.matchAll(/^\|.*`?([A-Z]{3})`?[^|]*\|\s*(\d+) \| (\d+) \| (\d+) \| (\d+) \| (\d+) \| (\d+) \| (\d+) \|$/gm)];
expect(rows.length === Object.keys(byPrefix).length, `第 17 章统计表有 ${rows.length} 行，前缀有 ${Object.keys(byPrefix).length} 个`);
const sum = Array(7).fill(0);
for (const [, k, ...n] of rows) {
  const v = n.map(Number), ids = [...defs].filter(([id]) => id.startsWith(k));
  v.forEach((x, i) => sum[i] += x);
  expect(v[0] + v[1] + v[2] + v[3] === v[6], `${k} 四类之和不等于总数`);
  expect(v[6] === ids.length, `${k} 总数 ${v[6]}，实际 ${ids.length}`);
  expect(v[4] === ids.filter(([, s]) => s === '必须').length, `${k} "必须"数量不一致`);
}
const total = (audit.match(/^\| \*\*合计\*\*.*$/m)?.[0].match(/\d+/g) ?? []).map(Number);
expect(total.join() === sum.join(), `合计行 ${total} 与各行之和 ${sum} 不一致`);
for (const m of ch('01').matchAll(/(\d{3}) 条控制/g)) expect(+m[1] === defs.size, `第 01 章写 ${m[1]} 条控制，实际 ${defs.size}`);

// 4. Every reference to a control, component or use case exists (UC-00 is the built-in alert for a broken audit chain)
const K = [...overview.matchAll(/^\| (K\d{2}) \| [^|]+ \| [^|]+ \| [^|]+ \| [^|]+ \|$/gm)].map(m => m[1]);
expect(new Set(K).size === K.length, '产品目录有重复的编号');
const UC = [...ch('15').matchAll(/^\| (UC-\d{2}) \|/gm)].map(m => m[1]);
const industries = walk(join(HB, 'industries'), /.md$/);
const sources = [...industries, ...chapters, ...products, ...templates, join(HB, 'docs/WRITING-GUIDE.md'), ...walk(join(HB, 'interactive'), /\.html$/), ...walk(join(ROOT, 'docs'), /\.md$/), join(HB, 'README.md'),
  ...walk(join(ROOT, 'tools'), /\.(py|ya?ml|md)$/)];
const prefixes = Object.keys(byPrefix).join('|');
for (const p of sources) {
  const s = read(p).replace(/^> 停用的编号：.*$/gm, '');
  for (const m of s.matchAll(new RegExp(`(?<![A-Za-z-])(?:${prefixes})-\\d{2}(?!\\d)`, 'g')))
    expect(defs.has(m[0]), `${rel(p)} 引用${retired.has(m[0]) ? `已停用的 ${m[0]}，请改为 ${retired.get(m[0]).join('、')}` : `不存在的控制 ${m[0]}`}`);
  for (const m of s.matchAll(/(?<![A-Za-z0-9])K\d{2}(?![\dA-Za-z])/g)) expect(K.includes(m[0]), `${rel(p)} 引用不存在的组件 ${m[0]}`);
  for (const m of s.matchAll(/(?<![A-Za-z])UC-\d{2}/g)) expect(m[0] === 'UC-00' || UC.includes(m[0]), `${rel(p)} 引用不存在的检测用例 ${m[0]}`);
}

// 4.1 Research radar: fields, 7-day window, no duplicates, and every chapter, control and component it names exists
for (const e of validateRadar(loadRadar(HB), { chapters: new Set(chapters.map(p => p.match(/\/(\d\d)-[^/]+$/)[1])), controls: new Set(defs.keys()), components: new Set(K) })) expect(false, e);

// 5. Components: catalogue (P00), product pages, matrix in chapter 19, market table (P09) and the research report
const rowsOf = s => [...s.matchAll(/^\| (K\d{2}) /gm)].map(m => m[1]);
const sections = products.flatMap(p => read(p).split(/^(?=###? )/m).filter(s => /^### <a id="k\d\d">/.test(s)).map(s => [s.match(/<\/a>(K\d\d)/)[1], s, p]));
expect(sections.length === new Set(sections.map(s => s[0])).size, '有产品被介绍了两次');
same(K, sections.map(s => s[0]), '产品目录与产品页');
same(K, rowsOf(ch('19')), '产品目录与第 19 章矩阵');
same(K, rowsOf(read(products.find(p => p.includes('/P09-')))), '产品目录与 P09');
const advice = read(products.find(p => p.includes('/P09-'))).match(/^## 5\. [\s\S]*?(?=^## 6)/m)?.[0] ?? '';
for (const k of K) expect(advice.includes(k), `P09 第 5 节没有说明 ${k} 采购还是自研`);
same(K, rowsOf(read(join(ROOT, 'docs/research/components.md'))), '产品目录与调研报告');
for (const p of [...chapters, ...products, join(ROOT, 'README.md'), join(HB, 'README.md'), join(ROOT, 'tools/README.md')])
  for (const m of read(p).matchAll(/(?<!前 ?|第 ?|其中 ?)(\d\d) 个(?:组件|产品)/g)) expect(+m[1] === K.length, `${rel(p)} 写 ${m[1]} 个组件，实际 ${K.length}`);
// Every command that the code registers is in P00, and the other way round
const { components, shared } = declared(overview), entries = shared.map(([c]) => c), cli = new Set([...components.flatMap(([, , cs]) => cs), ...entries]);
const { commands: inCli, unreadable, differing } = registered(join(ROOT, 'tools/src/adss'));
for (const u of unreadable) expect(false, `读不出注册的命令：${u}。写成 sub.add_parser("名称", …) 或 command(sub, "名称", …)`);
for (const d of differing) expect(false, `命令表与注册不一致：${d}`);
for (const c of inCli.keys()) expect(cli.has(c), `命令 ${c} 已在 ${inCli.get(c)} 中注册，但 P00 第 3 节没有写`);
for (const c of cli) expect(inCli.has(c), `P00 第 3 节写了命令 ${c}，但代码没有注册`);
expect(components.length === K.length, 'P00 的产品目录有读不出命令的行');
for (const [k, , cs] of components) expect(cs.length, `P00 没有写 ${k} 的命令`);
for (const c of entries) expect(!components.some(([, , cs]) => cs.includes(c)), `命令 ${c} 既是组件的命令，又是公共入口`);
expect(new Set(entries).size === entries.length, 'P00 的公共入口有重复的命令');
// A product page and the solution chapters name the same controls for a product
const idsIn = s => [...s.matchAll(/(?<![A-Z-])[A-Z]{3}-\d{2}/g)].map(m => m[0]);
const fromPages = sections.flatMap(([k, s]) => idsIn((s.match(/^\| (?:完全|部分)做到的控制 \|.*$/gm) ?? []).join('\n').replace(/\]\([^)]+\)/g, '')).map(c => `${k} ${c}`));
const fromChapters = chapters.flatMap(p => [...(read(p).match(/^### 4\.\d+ 落实控制的产品\n[\s\S]*?(?=^## )/m)?.[0] ?? '').matchAll(/^\| \[(K\d\d) .*$/gm)]
  .flatMap(m => idsIn(m[0]).map(c => `${m[1]} ${c}`)));
same(fromPages, fromChapters, '产品页与方案章节的"落实控制的产品"');
// Every control under 完全做到的控制 names the tests that fail when the function is taken out: tools/tests/claims.json, component → control → ["file.py::test_name", …]
const guards = JSON.parse(read(join(ROOT, 'tools/tests/claims.json')));
same(sections.flatMap(([k, s]) => idsIn((s.match(/^\| 完全做到的控制 \|.*$/m)?.[0] ?? '').replace(/\]\([^)]+\)/g, '')).map(c => `${k} ${c}`)),
  Object.entries(guards).flatMap(([k, cs]) => Object.keys(cs).map(c => `${k} ${c}`)), '产品页的"完全做到的控制"与守卫测试的登记（tools/tests/claims.json）');
for (const [k, cs] of Object.entries(guards)) for (const [c, tests] of Object.entries(cs)) {
  expect(tests.length, `${k} ${c} 没有点名守卫测试（tools/tests/claims.json）`);
  for (const t of tests) {
    const [file, name] = t.split('::'), p = join(ROOT, 'tools/tests', file);
    expect(existsSync(p) && new RegExp(`^(?:async )?def ${name}\\(`, 'm').test(read(p)), `${k} ${c} 的守卫测试不存在：${t}`);
  }
}

// 6. Use cases: chapter 15 and the detection rules
same(UC, [...read(join(ROOT, 'tools/src/adss/detections.yaml')).matchAll(/\bid: (UC-\d{2})/g)].map(m => m[1]), '第 15 章与检测规则');

// 7. Maturity tool
const mat = read(join(HB, 'interactive/maturity-assessment.html'));
const items = [...mat.matchAll(/^\s*\['([A-Z]{2}-\d{2})', '([A-Z]{2})', [234], '/gm)];
for (const m of mat.matchAll(/(\d+) 个可验证的检查项/g)) expect(+m[1] === items.length, `自评工具写 ${m[1]} 项，实际 ${items.length}`);
for (const m of mat.matchAll(/在 (\d+) 个域/g)) expect(+m[1] === new Set(items.map(x => x[2])).size, '自评工具的域数量不一致');

// 29. Key controls (chapter 17, section 4.3): one missing key control keeps the level at ML1, and no other score can make up for it. The page's own functions are run
{
  const m = runInNewContext(mat.slice(mat.indexOf('var DOMAINS ='), mat.indexOf('</script>', mat.indexOf('var DOMAINS ='))) + '\n({ ITEMS, KEYS, levelOf, topGaps, summaryText, sampleAnswers })');
  const all = v => Object.fromEntries(m.ITEMS.map(i => [i.id, v])), itemOf = c => m.ITEMS.filter(i => i.pre === c), key = m.KEYS.map(([c]) => c);
  expect(key.includes('GOV-01') && key.length >= 3 && key.length <= 10, `关键项应该是少数几条，并且包括资产清单（GOV-01）：${key.join('、') || '没有'}`);
  expect(m.levelOf(all(1)).level === 4, '成熟度自评：全部已实施时应该是 ML4');
  for (const [c, group] of m.KEYS) {
    const [it, ...more] = itemOf(c);
    if (!it || more.length || it.lv !== 2) { expect(false, `成熟度自评：关键项 ${c} 要有一个 ML2 的检查项，第四栏写 ${c}`); continue; }
    for (const v of [0, 0.5, undefined]) { const r = m.levelOf({ ...all(1), [it.id]: v }); expect(r.level === 1, `成熟度自评：缺少关键项 ${c}（${it.id}），其他全部已实施，得到 ML${r.level}，应该不高于 ML1`); }
    const skip = m.levelOf({ ...all(1), [it.id]: 'na' }).level;
    expect(group === '甲' ? skip === 1 : skip === 4, `成熟度自评：关键项 ${c} 选"不适用"时得到 ML${skip}`);
    expect(m.topGaps({ ...all(0), ...Object.fromEntries(key.filter(k => k !== c).flatMap(itemOf).map(i => [i.id, 1])) }, 1)[0]?.it.id === it.id, `成熟度自评：没有做到的关键项 ${c} 没有排在优先缺口的第一位`);
  }
  const plain = m.ITEMS.find(i => !key.includes(i.pre)), one = { ...all(1), [plain.id]: 0 };
  expect(m.levelOf(one).level === 4 && m.levelOf({ ...one, [plain.id]: 'na' }).level === 4, `成熟度自评：普通项 ${plain.id} 没有做到时，不应该封顶`);
  expect(m.levelOf(m.sampleAnswers()).level === 2, '成熟度自评：示例是"典型 ML2 企业"，但算出的等级不是 ML2');
}

// 8. Relative links
for (const p of sources.concat(join(ROOT, 'README.md')).filter(p => p.endsWith('.md'))) {
  const s = read(p).replace(/^(`{3,})[\s\S]*?^\1/gm, '').replace(/`[^`\n]*`/g, '');
  for (const m of s.matchAll(/\]\((?!https?:|#|mailto:)([^)#\s]+)/g))
    expect(existsSync(resolve(dirname(p), decodeURIComponent(m[1]))), `${rel(p)} 链接失效：${m[1]}`);
  for (const m of s.matchAll(/\]\(([^)#\s:]*)#(k\d\d)\)/g))
    expect(read(m[1] ? resolve(dirname(p), m[1]) : p).includes(`<a id="${m[2]}">`), `${rel(p)} 的产品链接失效：${m[0]}`);
}

// 9. References by number: 第 NN 章 exists, and a bare 第 N.N 节 is a heading of the same file
const heads = s => new Set([...s.matchAll(/^#{2,4} (\d+(?:\.\d+)*)\.? /gm)].map(m => m[1]));
for (const p of [...industries, ...chapters, ...products, ...templates, join(HB, 'README.md'), join(HB, 'docs/WRITING-GUIDE.md')]) {
  const s = read(p), own = heads(s);
  for (const m of s.matchAll(/第 (\d\d) 章(?:第 (\d+(?:\.\d+)*) 节)?/g)) {
    const t = chapters.find(q => q.includes(`/${m[1]}-`));
    expect(t, `${rel(p)} 引用不存在的第 ${m[1]} 章`);
    if (t && m[2]) expect(heads(read(t)).has(m[2]), `${rel(p)}：第 ${m[1]} 章没有第 ${m[2]} 节`);
  }
  for (const m of s.matchAll(/(.{0,12})第 (\d+(?:\.\d+)+) 节/g)) if (!/[章)》P\d]\s?(的)?\s?$/.test(m[1])) expect(own.has(m[2]), `${rel(p)} 没有第 ${m[2]} 节：${m[0]}`);
}

// 10. The same rule in text, tool and code
const word = { 放行: 'allow', 记录后放行: 'allow_log', 人工确认: 'needs_approval', 拒绝: 'deny' };
const matrix = [...ch('07').matchAll(/^\| \*\*(T\d)\*\* [^|]+\|(.+)\|$/gm)].map(m => m[2].split('|').map(c => word[c.replace(/\*/g, '').trim()]));
const inCode = read(join(ROOT, 'tools/src/adss/gate.py')).match(/^MATRIX[\s\S]*?^[}\])]/m)?.[0] ?? '', words = s => [...s.matchAll(/\b(allow_log|allow|needs_approval|deny)\b/gi)].map(m => m[1].toLowerCase());
expect(matrix.length === 5 && matrix.flat().every(Boolean), '第 07 章的决策矩阵无法读取');
// 28. The smallest configuration (section 6.1) opens fewer operations. It never decides less strictly than the matrix, and an open cell is the same
{
  const min = [...(ch('07').match(/^### 6\.1 [\s\S]*?(?=^### )/m)?.[0] ?? '').matchAll(/^\| (T[0-4]) \| ([^|]+) \| ([^|]+) \| ([^|]+) \| ([^|]+) \|$/gm)].map(m => m.slice(1).map(x => x.trim()));
  same(['T0', 'T1', 'T2', 'T3', 'T4'], min.map(r => r[0]), '第 07 章最小配置表的触发来源');
  const CN = { allow: '放行', allow_log: '记录后放行', needs_approval: '人工确认', deny: '拒绝' }, full = (t, r) => CN[matrix[+t[1]]?.[r]];
  for (const [t, ...row] of min) row.forEach((x, r) => expect(x === '不开放' || x === full(t, r), `第 07 章 6.1 节的最小配置：${t} × R${r} 写"${x}"，4.0.2 节的矩阵是"${full(t, r)}"。只能与矩阵相同，或者写"不开放"`));
  for (const p of chapters) for (const m of read(p).matchAll(/两条硬规则/g)) expect(false, `${rel(p)} 写了"${m[0]}"：T2、T3 触发的 R2 和 T4 触发的 R1 也要人工确认。缩小开放的操作，不缩小规则（第 07 章 6.1 节）`);
}
expect(words(inCode).join() === matrix.flat().join(), `gate.py 的矩阵与第 07 章不同：${words(inCode)}`);
const tool = read(join(HB, 'interactive/trust-risk-matrix.html'));
const inTool = [...(tool.match(/var MATRIX = \[[\s\S]*?\];/)?.[0] ?? '').matchAll(/'([^']+)'/g)].map(m => word[m[1]]);
expect(inTool.join() === matrix.flat().join(), `决策矩阵工具与第 07 章不同：${inTool}`);
// The page decides as chapter 07 says for every trust level, base risk, tainted session and amount over the limit: first raise R, then read the matrix.
// tools/tests/test_handoffs.py runs gate.py over the same combinations
{
  const js = [/^  var DEC = .*$/m, /^  var MATRIX = \[[\s\S]*?\];/m, /^  function decide\([\s\S]*?^  \}/m].map(r => tool.match(r)?.[0]), name = a => Object.keys(word).find(k => word[k] === a);
  expect(js.every(Boolean), '决策矩阵工具的 decide() 无法读取');
  if (js.every(Boolean)) {
    const decide = runInNewContext(js.join('\n') + '\ndecide'), wrong = [];
    for (let t = 0; t < 5; t++) for (let r = 0; r < 4; r++) for (const taint of [false, true]) for (const over of [false, true]) {
      const want = matrix[taint ? 4 : t]?.[over ? 3 : r], got = word[decide(t, r, taint, over, false).fin], how = `T${t} × R${r}${taint ? '，会话已污染' : ''}${over ? '，单次参数超限' : ''}`;
      if (got !== want) wrong.push(`${how}：页面是 ${name(got)}，第 07 章是 ${name(want)}`);
      expect(decide(t, r, taint, over, true).fin === '拒绝', `决策矩阵工具在累计额度用完时没有拒绝：${how}`);
    }
    expect(!wrong.length, `决策矩阵工具与第 07 章 4.0 节不同，共 ${wrong.length} 种组合：${wrong.join('；')}`);
  }
}
const tiers = [...ch('01').matchAll(/^\| (T\d) \| ([^|]+) \| ([^|]+) \| [^|]+ \|$/gm)];
expect(tiers.length === 5, '第 01 章的信任等级表无法读取');
for (const [, k, n, ex] of tiers) expect(tool.includes(`k: '${k}', n: '${n}', ex: '${ex}'`), `决策矩阵工具的 ${k} 与第 01 章不同`);
const financial = read(join(HB, 'interactive/financial-review.html'));
const finance = runInNewContext(financial.split('/* rules */')[1] + '\n({assess, domains, scopeOf, current, decided, noted})');
expect(finance.domains.length === 8, '金融八域缺项');
const verified = Array(8).fill('pass'), ready = {risk:true, kill:true, split:true, licensed:true};
const act = (f, s, k) => finance.assess(f, s).actions.find(a => a.key === k)?.decision;
expect(finance.assess({trade:true,auto:true,...ready}, verified).decision === '拒绝执行', '无人实盘不得放行');
expect(finance.assess({pay:true,...ready}, []).decision === '仅隔离模拟', '缺证据不得放行');
expect(finance.assess({pay:true}, verified).decision === '拒绝执行', '无风控、不能停用的付费不得放行');
expect(finance.assess({trade:true,risk:true,kill:true,split:true}, verified).decision === '仅隔离模拟', '资格未确认不得提交执行评审');
expect(finance.assess({}, verified).decision === '可提交只读评审', '只读评审错误');
expect(finance.assess({trade:true,...ready}, verified).decision === '可提交执行评审', '实盘评审错误');
const orderFail = verified.map((s, i) => i === 4 ? 'fail' : s);
expect(act({trade:true,...ready}, orderFail, 'trade') === '拒绝执行' && act({trade:true,...ready}, orderFail, 'query') === '可提交只读评审', '金融评估没有按动作分别判定');
expect(act({trade:true,risk:true,kill:true,licensed:true}, verified, 'query') === '仅隔离模拟', '读写未隔离时查询不能单独申请');
expect(act({wallet:true,...ready}, verified.map((s, i) => i === 5 ? 'pending' : s), 'wallet') === '仅隔离模拟', '签名域待验证时不得提交');
expect(finance.assess({wallet:true,...ready}, verified).bans.some(b => b.includes('授权范围')), '钱包画像缺少禁止项');
for (const c of finance.assess({trade:true,leverage:true,transfer:true,wallet:true,pay:true,payout:true,...ready}, verified).controls) expect(defs.has(c), `金融评估引用了不存在的控制 ${c}`);
// A pass counts for the scope in which it was confirmed. Another version, environment or set of permissions asks again and keeps the old evidence
{
  const { scopeOf, current, decided, noted } = finance, base = {project:'FIN', version:'V1', env:'测试', perms:'账户 A', vendor:'企业自建', audience:'企业内部员工', trade:true}, v1 = scopeOf(base);
  const item = decided(noted({state:'pending', evidence:'', scope:''}, 'V1-E0', v1), 'pass', v1);
  expect(current(item, v1) === 'pass' && item.evidence === 'V1-E0', '金融评估：有证据的通过项没有计为通过');
  for (const [k, v] of Object.entries({project:'FIN2', version:'V2', env:'目标环境', perms:'账户 B', vendor:'交易所托管', audience:'公众个人用户', trade:false, pay:true, risk:true}))
    expect(current(item, scopeOf({...base, [k]: v})) === 'recheck', `金融评估：${k} 变化后，旧的通过项仍然计为通过`);
  const v2 = scopeOf({...base, version:'V2'});
  expect(scopeOf({...base, note:'改一个字'}) === v1, '金融评估：备注不应该改变验收范围');
  expect(current(decided(item, 'pass', v2), v2) === 'pass' && current(noted(item, 'V2-E0', v2), v2) === 'recheck' && current(noted(item, 'V2-E0', v2), v1) === 'recheck', '金融评估：只有人重新选择结论才算重新确认');
  expect(current({...item, evidence:' '}, v1) === 'pending' && current(decided(item, 'fail', v1), v2) === 'fail', '金融评估：没有证据的通过项或失败项的状态错误');
  const old = finance.assess({}, verified.map(() => 'recheck'));
  expect(old.decision === '仅隔离模拟' && old.gaps.filter(g => g.includes('验收范围已变化')).length === 4, '金融评估：待重新确认的项目仍然显示可提交');
}
const scoping = read(join(HB, 'interactive/scenario-scoping.html'));
for (const k of Object.keys(byPrefix)) expect(scoping.includes(`add('${k}'`) || new RegExp(`'\\d\\d': \\['${k}'`).test(scoping), `定级工具从不选出 ${k}`);
for (const m of (ch('18').match(/^## 3[\s\S]*?(?=^## 4)/m)?.[0] ?? '').matchAll(/^\| [^|\n]+ \| [^|\n]+ \| [^|\n]+ \| ([^|\n]+) \|$/gm)) if (!/^(对应控制|-+)/.test(m[1])) expect(/[A-Z]{3}-\d\d|全部/.test(m[1]), `第 18 章的任务没有写控制编号：${m[0].slice(0, 60)}`);
const plan = ch('18'), baseline = [...plan.matchAll(/^\| ([A-Z]{3}-\d\d) \|[^|\n]*\|$/gm)].map(m => m[1]);
expect(baseline.length > 30 && new Set(baseline).size === baseline.length, '第 18 章的基线表无法读取，或者有重复');
const probes = [...ch('17').matchAll(/^\| `([A-Z]{3}-\d\d)` \| .+ \| .+ \|$/gm)].map(m => m[1]);
expect(probes.length === baseline.length && baseline.every(id => probes.includes(id)), '基线验收样例与基线不一致');
// Run the page's own selection rules without DOM or clipboard access.
const select = runInNewContext(scoping.slice(scoping.indexOf('var CH ='), scoping.indexOf('var form =')) +
  scoping.slice(scoping.indexOf('function classify('), scoping.indexOf('function steps(')) + `
  f => { const {lv} = classify(f); return listControls(f, lv, pickControls(f, lv)).map(c => c.id); }`);
// The same facts give the same level here, in K24 and in K01 (tools/tests/test_handoffs.py reads the same samples)
{
  const classify = runInNewContext(scoping.slice(scoping.indexOf('function classify('), scoping.indexOf('function pickControls(')) + '\nclassify');
  const samples = JSON.parse(read(join(ROOT, 'tools/tests/scoping_samples.json')));
  same(['S1', 'S2', 'S3'], samples.map(s => s.level), '定级样本的等级');
  // The page has no "unknown": the reader is told to take the riskier answer. `reasons` names the facts whose no has a reason
  for (const { name, level, facts: x, reasons } of samples) {
    const lv = 'S' + classify({ data: [+x.max_data_level[1]], risk: +x.risk[1], exp: { internal: 'emp', partner: 'partner' }[x.exposure] ?? 'public', use: x.affects_people_or_money ? 'impact' : x.in_business_process === 'no' ? 'personal' : 'flow', why: Object.fromEntries(reasons.map(k => [k, 'q'])) }).lv;
    expect(lv === level, `定级工具把样本"${name}"定为 ${lv}，K24 和 K01 是 ${level}`);
  }
}
const why = { exposure: 'q', affects_people_or_money: 'q', in_business_process: 'q' };
function candidates(scen, d, t4 = false) {
  return select({scen, data:[d], maxD:d, risk:0, exp:'emp', use:'personal', t4, why});
}
for (const d of [2, 3, 4]) {
  const rag = candidates(['06'], d, true);
  expect(!rag.some(id => id.startsWith('AGT-')), '只读 RAG 混入 Agent 控制');
  expect(rag.includes('MDL-05') === (d >= 3), '模型版本评估范围错误');
  const combined = candidates(['05','06','07'], d);
  expect(['DEV-02','APP-05','AGT-07'].every(id => combined.includes(id)) && new Set(combined).size === combined.length, '组合场景漏选或重复');
}
const inspectScope = runInNewContext(scoping.slice(scoping.indexOf('var CH ='), scoping.indexOf('var form =')) +
  scoping.slice(scoping.indexOf('function classify('), scoping.indexOf('function steps(')) + `
  (key, changes) => {
    const f = {...samples[key], ...changes};
    const lv = classify(f).lv;
    return ledger(f, lv, pickControls(f, lv));
  }`);
for (const [key, yes, no] of [['A','DEV-14','DEV-13'],['B','DAT-03','APP-13'],['C','AGT-16','AGT-13']]) {
  const rows = inspectScope(key, {});
  expect(rows.length === defs.size && new Set(rows.map(x=>x.id)).size === defs.size && rows.every(x=>x.reason && x.evidence), '全量台账缺项：'+key);
  expect(rows.find(x=>x.id===yes).active && !rows.find(x=>x.id===no).active, '样板范围错误：'+key);
}
for (const value of ['yes','no','unknown']) {
  const row = inspectScope('B',{tenant:value}).find(x=>x.id==='APP-13');
  expect(row.active === (value !== 'no') && row.reason.includes({yes:'是',no:'否',unknown:'待确认'}[value]), '多租户判断错误：'+value);
}
// AGT-17 depends on the whole task, not on the number of Agents: one Agent with several tools is enough
for (const [name, combined, multi, want] of [['单工具的独立任务','no','no',false],['单 Agent 多工具的组合任务','yes','no',true],['多 Agent 协作','no','yes',true],['是否有组合任务待确认','unknown','no',true]]) {
  const row = inspectScope('C', { combined, multi }).find(x => x.id === 'AGT-17');
  expect(row.active === want, `定级工具：${name}${want ? '没有选出' : '误选了'} AGT-17（${row.reason}）`);
}
// A technical fact makes its 必须 controls necessary in S1 too (chapter 01, section 5): the reason for them is not the business impact
{
  const s1 = { scen: ['07'], data: [2], maxD: 2, risk: 0, exp: 'emp', use: 'personal', t4: false, plug: false, ext: false, gateway: 'no', combined: 'no', pii: 'no', why };
  const active = changes => inspectScope('B', { ...s1, rag: 'no', ...changes }).filter(x => x.active);
  expect(active({}).length > 0 && active({}).every(x => x.base), '定级工具：没有特殊技术的 S1 场景，应该只有基线控制');
  for (const [name, changes, id] of [['本地 stdio MCP', { local: 'yes' }, 'AGT-18'], ['本地 stdio MCP', { local: 'yes' }, 'AGT-04'], ['远程 MCP', { remote: 'yes' }, 'AGT-05'], ['读取 T4 的自建 Agent', { t4: true }, 'APP-07'],
    ['写入会话记忆', { scen: ['06'], memory: 'yes' }, 'APP-14'], ['第三方插件', { plug: true }, 'SCM-11'], ['执行代码', { code: 'yes' }, 'CLD-14'], ['是否使用本地 MCP 待确认', { local: 'unknown' }, 'AGT-18']])
    expect(active(changes).some(x => x.id === id), `定级工具：S1 + ${name}没有选出 ${id}`);
  expect(!active({ scen: ['04'], t4: true }).some(x => x.id === 'APP-07'), '定级工具：员工用批准的助手读网页，误选了 APP-07');
  const { facts, asked } = runInNewContext(scoping.slice(scoping.indexOf('const facts ='), scoping.indexOf('const answers =')) + '\n({ facts, asked: Object.values(facts).map(([label]) => label) })');
  for (const [label, ids] of Object.values(facts)) for (const id of ids.split(' ')) expect(defs.has(id), `定级工具的条件"${label}"引用了不存在的控制 ${id}`);
  // T01 asks for the same facts, by the same names
  const form = templates.map(read).find(s => s.startsWith('# T01'))?.match(/\*\*技术事实触发的必须控制[\s\S]*?(?=\n\*\*)/)?.[0] ?? '';
  same([...asked, '使用第三方插件', '自建的应用或 Agent 读取 T4'], [...form.matchAll(/- \[ \] ([^\n　]+)/g)].map(m => m[1].trim()), '定级工具的控制适用条件与 T01 第 14 部分');
}
for (const id of baseline) {
  expect(defs.get(id) === '必须', `基线控制 ${id} 不是"必须"`);
  expect(plan.slice(plan.indexOf('\n## 3')).includes(id), `基线控制 ${id} 没有安排时间（第 18 章第 3 节）`);
}
// Each root cause is removed by controls that are 必须, and at least one of them is in the baseline
for (const r of ROOTS) {
  for (const c of r.cuts) expect(defs.get(c) === '必须', `根因 ${r.n} 的根本办法 ${c} 不是"必须"`);
  expect(r.cuts.some(c => baseline.includes(c)), `根因 ${r.n} ${r.name} 的根本办法都不在第 18 章的基线中`);
}
// Sources age: a warning, so that an old commit still passes
for (const p of [...chapters, ...products]) for (const m of read(p).matchAll(/下次核对：(\d{4}) 年 (\d+) 月/g)) if (new Date(+m[1], +m[2]) < new Date()) console.warn(`提醒：${rel(p)} 的来源应在 ${m[1]} 年 ${m[2]} 月核对`);

// 11. Derived tables and link titles are up to date
for (const f of stale()) expect(false, `${f} 的派生内容过期，请运行 node sync.mjs`);

// 12. Every picture is what figures.mjs draws, and a page shows it
const drawn = draw(), pages = [join(HB, 'README.md'), ...chapters, ...products, ...templates].map(read).join('\n');
same(Object.keys(drawn), readdirSync(join(HB, 'figures')), 'figures.mjs 与 handbook/figures');
for (const [f, svg] of Object.entries(drawn)) {
  expect(existsSync(join(HB, 'figures', f)) && read(join(HB, 'figures', f)) === svg, `figures/${f} 不是由 figures.mjs 画的，请运行 node figures.mjs`);
  expect(pages.includes(`figures/${f})`), `figures/${f} 没有页面使用`);
}

// A colour outside MMD_VAR would stay the same in the dark theme
const themed = new Set([...read(join(HB, 'tools/shell-tail.html')).match(/const MMD_VAR = \{[\s\S]*?\n\};/)[0].matchAll(/'(#[0-9a-f]{6})'/g)].map(m => m[1]));
for (const p of [join(HB, 'README.md'), ...chapters, ...products, ...templates]) for (const [block] of read(p).matchAll(/^```mermaid\n[\s\S]*?^```/gm))
  for (const [, c] of block.matchAll(/(?:fill|stroke|color):([^,;\s]+)/g)) expect(c === 'none' || themed.has(c.toLowerCase()), `${rel(p)} 的 Mermaid 图用了不跟随主题的颜色 ${c}`);

// 14. A reader can understand every number and code without a legend (WRITING-GUIDE section 5.1)
{
  const T = readTerms(HB, f => f), pages = [...chapters, ...products, ...templates, join(HB, 'README.md')];
  for (const p of pages) {
    const s = read(p).replace(/```[\s\S]*?```/g, '');
    for (const m of s.matchAll(/^\|.*$/gm)) for (const c of m[0].split('|').map(x => x.replace(/\*/g, '').trim()))
      expect(!/^\d+ ?\/ ?\d+ ?\/ ?\d+$/.test(c), `${rel(p)} 的表格写了"${c}"：几个数字放在一起，要看图例才懂。写成"9 条中 6 条有产品"这样的句子`);
    for (const m of s.matchAll(new RegExp(`(?<![A-Za-z-])(?:${prefixes})-\\d{2}、\\d{2}(?!\\d)`, 'g'))) expect(false, `${rel(p)} 写了"${m[0]}"：编号要写全，页面才能给每个编号加链接和说明`);
    for (const m of s.matchAll(/(?<![\w-])(?:[A-Z]{2,3}-)+R(?:S-)?\d{1,2}(?![\w-])/g)) expect(T[m[0]], `${rel(p)} 引用的风险 ${m[0]} 没有出现在任何风险表中`);
  }
}

// 13. The committed pages are exactly what build.mjs makes from these sources: the same files, with the same content
const deadLinks = [];  // for section 24, which needs the built pages
const navOf = new Map();  // path below handbook/ → group in the navigation of the published page
{
  const stamp = join(HB, 'dist/sources.sha256'), tmp = mkdtempSync(join(tmpdir(), 'handbook-pages-'));
  expect(existsSync(stamp) && read(stamp).trim() === sourcesHash(HB), 'dist 不是由当前源文件构建的，请运行 node build.mjs');
  try {
    const run = spawnSync(process.execPath, [join(HB, 'tools/build.mjs'), '--out', tmp], { encoding: 'utf8' });
    if (run.status !== 0) expect(false, `无法构建网页：${run.stderr?.match(/^\w*Error.*$/m)?.[0] || run.stderr?.trim() || run.error}`);
    else {
      const built = readdirSync(tmp, { recursive: true, withFileTypes: true }).filter(e => e.isFile()).map(e => join(e.parentPath, e.name).slice(tmp.length + 1));
      const base = 'handbook/dist/', pages = present.filter(f => f.startsWith(base)).map(f => f.slice(base.length));
      for (const f of built) {
        if (!pages.includes(f)) expect(false, `${base} 缺少 ${f}，请运行 node build.mjs`);
        else expect(readFileSync(join(tmp, f)).equals(readFileSync(join(HB, 'dist', f))), `${base}${f} 与构建的结果不同，请运行 node build.mjs`);
      }
      for (const f of pages) expect(built.includes(f), `${base} 多出 ${f}，构建不再生成它，请运行 node build.mjs`);
      for (const f of pages) expect(tracked.includes(base + f), `${base}${f} 还没有加入 Git，提交后网页会缺少它，请运行 git add`);
      const data = runInNewContext(`(${read(join(tmp, 'index.html')).match(/const DATA = (.*);$/m)[1]})`);
      for (const g of data.nav) for (const id of g.items) navOf.set(data.docs[id].file, g.part === 'prod' ? data.parts.prod : g.name);
      // A link to a chapter (.md) is opened by chapter-links.js, so it is compared with the pages that the handbook knows
      const places = new Set(['', 'labs', ...Object.keys(data.docs), ...data.labs.map(l => l.id)]);
      for (const f of built.filter(f => /^interactive\/.*\.html$/.test(f))) {
        const html = read(join(tmp, f)).replace(/<!--[\s\S]*?-->/g, ''), scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1]).join('\n');
        const found = [...html.replace(/(<script\b[^>]*>)[\s\S]*?<\/script>/g, '$1').matchAll(/\s(?:href|src)\s*=\s*(?:"([^"]*)"|'([^']*)')/g), ...scripts.matchAll(/\s(?:href|src)="([^"'`+$]+)"/g)].map(m => m[1] ?? m[2]);
        for (const l of new Set(found)) {
          if (/^([a-z][a-z0-9+.-]*:|#|\/\/)/i.test(l)) continue;
          const [path, frag = ''] = l.split('#'), to = join(dirname(f), decodeURIComponent(path.replace(/\?.*$/, '')));
          if (path.endsWith('.md') ? !data.mdMap[path] : !built.includes(to) || to === 'index.html' && !places.has(frag.split('/')[0])) deadLinks.push(`handbook/dist/${f} 的链接 ${l} 没有目标：发布目录中没有这个${path.endsWith('.md') ? '章节' : '文件或位置'}`);
        }
      }
    }
  } finally { rmSync(tmp, { recursive: true, force: true }); }
}

// 15. The repository describes itself correctly. Markdown is parsed, so that a code block or a comment does not count as a table, a path or a link
{
  const dirsOf = fs => new Set(fs.flatMap(f => f.split('/').slice(0, -1).map((_, i, a) => a.slice(0, i + 1).join('/'))));
  const marked = new Marked(), lexed = new Map(), lex = f => lexed.get(f) ?? lexed.set(f, marked.lexer(read(join(ROOT, f)))).get(f);
  const find = (tokens, type) => { const out = []; marked.walkTokens(tokens, t => { if (t.type === type) out.push(t); }); return out; };
  const spans = tokens => find(tokens, 'codespan').map(t => t.raw.replace(/^`+|`+$/g, '').trim());  // .text has HTML entities
  // Links to files that a reader can see and click, as paths from the root of the repository
  const links = (f, tokens = lex(f)) => find(tokens, 'link').filter(t => t.text.trim() && !/^([a-z][a-z+.-]*:|#)/i.test(t.href)).map(t => rel(resolve(ROOT, dirname(f), decodeURIComponent(t.href.replace(/#.*$/, '')))));
  // The top-level tokens below a heading, up to the next heading of the same or a higher level
  const section = (f, test) => {
    const ts = lex(f), i = ts.findIndex(t => t.type === 'heading' && test(t)); if (i < 0) return [];
    const n = ts.slice(i + 1).findIndex(t => t.type === 'heading' && t.depth <= ts[i].depth);
    return ts.slice(i + 1, n < 0 ? undefined : i + 1 + n);
  };
  const plain = cell => cell.tokens.filter(t => t.type !== 'html').map(t => t.raw).join('').replace(/&#?\w+;/g, '').trim();
  // Samples are test input, dist is generated
  const docs = present.filter(f => f.endsWith('.md') && !/^(tools\/samples|handbook\/dist)\//.test(f));

  // 15.1 A repository path in backticks exists. ./ and ../ start at the page itself. A path that starts with a top-level directory starts at the root. Patterns and placeholders (* < > { } …) are not paths
  const known = new Set([...present, ...dirsOf(present)]), tops = new Set(tracked.filter(f => f.includes('/')).map(f => f.split('/')[0]));
  // Page → what it writes that is not a path of this repository. An exception is valid on that page only
  const NOT_HERE = [
    ['CLAUDE.md', 'handbook/products/P01'],                         // short for the pages P01 to P06
    ['docs/research/notes-products-pentest.md', 'docs/safety.md'],  // a file of another project
    ['docs/research/notes-gateway-and-accounts.md', './logs'],      // the default folder of another project
    ['handbook/products/P07-core-design.md', './tools'],            // argument of a command that runs in the root of the repository
  ].map(x => x.join('\n')), used = new Set();
  for (const f of docs) for (const raw of spans(lex(f)).flatMap(s => s.split(/\s+/))) {
    const t = raw.replace(/[#:].*$/, '').replace(/[/.,;，。；]+$/, ''), near = /^\.\.?\//.test(raw);
    if (!near && !(raw.includes('/') && tops.has(raw.split('/')[0])) || /[*<>{}…]/.test(raw)) continue;
    const key = `${f}\n${t}`, target = near ? resolve(ROOT, dirname(f), raw.replace(/[#:].*$/, '').replace(/[,;，。；]+$/, '')) : join(ROOT, t);
    if (target === ROOT || known.has(rel(target)) && target.startsWith(ROOT + '/')) continue;
    if (NOT_HERE.includes(key)) used.add(key); else expect(false, `${f} 写了不存在的路径 ${t}`);
  }
  for (const x of NOT_HERE) expect(used.has(x), `check.mjs 的路径例外没有用到，请删除：${x.replace('\n', ' 的 ')}`);

  // 15.2 The map in the root README: one table with three filled columns. It names every directory of the first and second level, and nothing that is not in Git
  const tables = section('README.md', t => t.depth === 2 && t.text === '目录').filter(t => t.type === 'table'), map = tables[0]?.rows ?? [];
  expect(tables.length === 1 && tables[0].header.length === 3, 'README.md 的"目录"要有一张三列的表，而且只有一张');
  const mapped = new Set(), dirs = dirsOf(tracked);
  for (const row of map) {
    const places = spans(row[0].tokens), name = places.join('、') || plain(row[0]);
    expect(places.length, `README.md 的"目录"有一行没有写位置：${name}`);
    expect(row.every(c => /\p{L}/u.test(plain(c))), `README.md 的"目录"中 ${name} 这一行有空的单元格`);
    for (const p of places) {
      expect(!mapped.has(p), `README.md 的"目录"重复写了 ${p}`);
      mapped.add(p);
      expect(p.endsWith('/') ? dirs.has(p.slice(0, -1)) : tracked.includes(p), `README.md 的"目录"写了 ${p}，但 Git 中没有它（新文件要先 git add）`);
    }
    for (const l of links('README.md', row[0].tokens)) expect(places.some(p => l === p || p.endsWith('/') && `${l}/`.startsWith(p)), `README.md 的"目录"中 ${name} 链接到了 ${l}`);
  }
  for (const d of dirs) if (d.split('/').length <= 2) expect(mapped.has(`${d}/`), `README.md 的"目录"没有说明 ${d}/`);

  // 15.3 Chapters, product pages, templates and industry pages: number → file → link in the tables of handbook/README.md → group in the tables, in the structure diagram and in the navigation
  const HOME = 'handbook/README.md', listed = new Map(), drawn = new Map();
  let group = '';
  for (const t of section(HOME, t => t.depth === 2 && /^3\. /.test(t.text))) {
    if (t.type === 'heading') group = t.text;
    if (t.type === 'table') for (const row of t.rows) {
      const id = plain(row[0]);
      expect(!listed.has(id), `${HOME} 的目录表重复写了 ${id}`);
      listed.set(id, { group, target: links(HOME, row[1]?.tokens ?? [])[0] });
    }
  }
  const diagram = section(HOME, t => t.depth === 2 && /^2\. /.test(t.text)).find(t => t.type === 'code' && t.lang === 'mermaid')?.text ?? '', open = [];
  for (const line of diagram.replace(/^\s*%%.*$/gm, '').split('\n')) {
    const sub = line.match(/^\s*subgraph\s+\S*?\["([^"]+)"\]/);
    if (sub) { open.push(sub[1].split('：')[0]); continue; }
    if (/^\s*end\s*$/.test(line)) { open.pop(); continue; }
    for (const [, label] of line.matchAll(/\["([^"]+)"\]/g)) {
      const text = label.replace(/P(\d\d) – P(\d\d)/g, (_, a, b) => Array.from({ length: b - a + 1 }, (_, i) => `P${String(+a + i).padStart(2, '0')}`).join(' '));
      for (const id of [...text.match(/^\d\d(?= )/) ?? [], ...text.match(/(?<![A-Za-z0-9])[PTI]\d\d(?!\d)/g) ?? []]) {
        expect(!drawn.has(id), `${HOME} 的结构图重复画了 ${id}`);
        drawn.set(id, open.at(-1) ?? '');
      }
    }
  }
  for (const [id, file] of fileOf) {
    const row = listed.get(id), alone = id.startsWith('I');  // an industry page stands outside the groups
    expect(row, `${file} 不在 ${HOME} 的目录表中`);
    expect(drawn.has(id), `${file} 不在 ${HOME} 的结构图中`);
    if (row) expect(row.target === `handbook/${file}`, `${HOME} 目录表的 ${id} 应该链接到 ${file}，现在是 ${row.target ?? '没有链接'}`);
    if (row && drawn.has(id)) expect(drawn.get(id) === (alone ? '' : row.group), `${id} 在结构图中属于"${drawn.get(id) || '没有分组'}"，应该是"${alone ? '没有分组' : row.group}"`);
    if (row && navOf.size) expect(navOf.get(file) === row.group, `${id} 在网页导航中属于"${navOf.get(file)}"，在目录表中属于"${row.group}"`);
  }
  for (const [what, ids] of [['目录表', listed], ['结构图', drawn]]) for (const id of ids.keys()) expect(fileOf.has(id), `${HOME} 的${what}写了 ${id}，但没有这个文件`);

  // 15.4 No tracked file is ignored, and the listed types of sensitive files are only in the samples. This looks at names only. It does not find a secret in another file
  const SENSITIVE = /\.env(\.[^/]*)?$|\.(pem|key|p12|pfx|jks|keystore|ppk)$|(^|\/)id_(rsa|dsa|ecdsa|ed25519)[^/]*$/i, PUBLIC = /\.env\.example$|(^|\/)id_[^/]*\.pub$/i;
  for (const f of git('-ci', ...RULES)) expect(false, `${f} 已提交，但被 .gitignore 忽略`);
  for (const f of tracked) if (!f.startsWith('tools/samples/')) expect(!SENSITIVE.test(f) || PUBLIC.test(f), `${f} 属于指定的敏感文件类型，只能放在 tools/samples/`);

  // 15.5 A reader who starts at the map finds every page in docs/: the map names the pages directly in docs/, and the README of a subdirectory links every page in it
  const listedIn = new Map();
  for (const f of docs) if (f.startsWith('docs/')) {
    const dir = f.split('/').slice(0, 2).join('/'), index = `${dir}/README.md`;
    if (f === dir) { expect(mapped.has(f), `README.md 的"目录"没有写 ${f}`); continue; }
    if (f === index) continue;
    if (!listedIn.has(index)) listedIn.set(index, new Set(tracked.includes(index) ? links(index) : []));
    expect(listedIn.get(index).has(f), `${index} 没有列出 ${f}`);
  }
  // 31. A page in docs/research is either kept up to date or a snapshot of one day, never both. A snapshot says its date at the top, and the list repeats it
  {
    const dir = 'docs/research/', part = t => (read(join(ROOT, dir + 'README.md')).split(/^## /m).find(s => s.startsWith(t)) ?? '').replace(/<!--[\s\S]*?-->|^```[\s\S]*?^```/gm, '');
    const kept = new Set([...part('目录（持续维护）').matchAll(/^\| \[([^\]]+\.md)\]/gm)].map(m => m[1])), old = new Map([...part('调研快照').matchAll(/^\| \[([^\]]+\.md)\]\([^)]+\) \| ([^|]*?) \|/gm)].map(m => [m[1], m[2]]));
    for (const f of docs.filter(f => f.startsWith(dir) && f !== dir + 'README.md').map(f => f.slice(dir.length))) {
      const date = read(join(ROOT, dir + f)).match(/^# .+\n\n> 调研快照，截至 (\d{4}-\d\d-\d\d)，不再更新。$/m)?.[1];
      expect(kept.has(f) !== old.has(f), `${dir}README.md 要把 ${f} 写进"目录（持续维护）"或"调研快照"中的一个`);
      if (old.has(f)) expect(date && date === old.get(f), `${dir}${f} 是调研快照：标题下面要写"> 调研快照，截至 YYYY-MM-DD，不再更新。"，日期与 README.md 相同（文件写 ${date ?? '没有'}，README.md 写 ${old.get(f)}）`);
      if (kept.has(f)) expect(!date, `${dir}${f} 写了快照的截止日期，却列在"目录（持续维护）"中`);
    }
  }
}

// 16. The decision table of T03 gives exactly one conclusion for every level, score and number of key questions with 0 points
{
  const t03 = read(templates.find(p => p.includes('/T03-'))), lines = (t03.match(/^## R\. [\s\S]*?(?=^## )/m)?.[0] ?? '').split('\n').filter(l => l.startsWith('|')).map(l => l.split('|').slice(1, -1).map(c => c.trim()));
  const RANK = { 拒绝: 0, 有条件接受: 1, 接受: 2 }, head = (lines[0] ?? []).map(c => c.replace(/（.*）$/, ''));
  // One condition as a test of (score in %, key questions with 0 points). 其余情况 is what no other column takes
  const atom = s => {
    let m;
    if ((m = s.match(/^得分率 (≥|<) (\d+)%$/))) return x => m[1] === '<' ? x < +m[2] : x >= +m[2];
    if ((m = s.match(/^得分率 (\d+)%–(\d+)%$/))) return x => x >= +m[1] && x <= +m[2];
    if ((m = s.match(/^关键问题有 (?:(≥) )?(\d+)(?:–(\d+))? 个 0 分$/))) return (_, z) => z >= +m[2] && (m[1] || z <= +(m[3] ?? m[2]));
    if (s === '关键问题无 0 分') return (_, z) => z === 0;
    if (s === '关键问题有任何 0 分') return (_, z) => z > 0;
    expect(false, `T03 的决策表有无法读取的条件：${s}`);
    return () => false;
  };
  const cond = s => { const any = s.split('；或').map(p => p.split('，且').map(atom)); return (x, z) => any.some(all => all.every(f => f(x, z))); };
  expect(head.length === 4 && Object.keys(RANK).every(k => head.includes(k)), 'T03 第 R 部分的决策表无法读取');
  same(['S1', 'S2', 'S3'], lines.slice(2).map(r => r[0]), 'T03 决策表的场景等级');
  if (head.length === 4) for (const row of lines.slice(2)) {
    const cells = row.slice(1).map((s, i) => [head[i + 1], s]), tests = cells.filter(([, s]) => s !== '其余情况').map(([k, s]) => [k, cond(s)]), rest = cells.filter(([, s]) => s === '其余情况').map(([k]) => k);
    const decide = (x, z) => { const hit = tests.filter(([, f]) => f(x, z)).map(([k]) => k); return hit.length ? hit : rest; };
    const bad = { none: [], many: [], worse: [], key: [] }, at = (x, z) => `${x}% 和 ${z} 个 0 分`;
    for (let x = 0; x <= 100; x += 0.5) for (let z = 0; z <= 5; z++) {
      const c = decide(x, z);
      if (c.length !== 1) { bad[c.length ? 'many' : 'none'].push(`${at(x, z)}${c.length ? `同时得到${c.join('、')}` : ''}`); continue; }
      const better = d => d.length === 1 && RANK[d[0]] > RANK[c[0]];
      if (x > 0 && better(decide(x - 0.5, z)) || z < 5 && better(decide(x, z + 1))) bad.worse.push(at(x, z));
      if (z && c[0] === '接受') bad.key.push(at(x, z));
    }
    for (const [k, what] of [['none', '没有结论'], ['many', '有多个结论'], ['worse', '不如更低的分数或更多的 0 分'], ['key', '有关键问题 0 分却是"接受"']])
      expect(!bad[k].length, `T03 决策表 ${row[0]}：${bad[k].length} 种组合${what}，例如 ${bad[k][0]}`);
  }
}

// 26. T03, exit terms: a vendor without notice of new sub-processors or without return of the data can still score 97%. The questions about them are conditional key questions, and step 3 of the decision looks at them
{
  const t03 = read(templates.find(p => p.includes('/T03-'))), part = t03.match(/^### Q\.1 [\s\S]*?(?=^##)/m)?.[0] ?? '', step = t03.match(/^3\. 接受：.*$/m)?.[0] ?? '';
  const asked = new Map([...t03.split(/^## Q\. /m)[0].matchAll(/^\| ([A-P]-\d\d)( ★)? \|/gm)].map(m => [m[1], !!m[2]])), listed = [...part.matchAll(/^\| ((?:[A-P]-\d\d、?)+) \|/gm)].flatMap(m => m[1].split('、').filter(Boolean));
  for (const [id, what] of [['D-02', '子处理者变更的提前通知'], ['P-06', '合同中的子处理者变更通知'], ['P-03', '数据的返还和删除'], ['P-08', '终止时的导出和过渡期'], ['P-10', '停止服务的提前通知']]) expect(listed.includes(id), `T03 第 Q.1 部分的条件性关键题缺少 ${id}（${what}）：它得 0 分时仍然可以直接"接受"`);
  for (const id of listed) expect(asked.has(id) && !asked.get(id), `T03 第 Q.1 部分的 ${id} ${asked.has(id) ? '已经是关键问题' : '不是问卷中的问题'}`);
  expect(/条件性关键题/.test(step), 'T03 第 R 部分的第 3 步没有检查条件性关键题');
}

// 30. The four conclusions that an assessor has to prove without the vendor (USE-03) are in T03, and "接受" depends on them
{
  const t03 = read(templates.find(p => p.includes('/T03-'))), own = t03.match(/^### Q\.2 关键结论的独立取证\n[\s\S]*?(?=^## )/m)?.[0] ?? '', rows = [...own.matchAll(/^\| ([^|]+) \| ((?:[A-P]-\d\d(?:、|(?= )))+) \| ([^|]+) \|.*只有自报材料/gm)];
  same(['数据不用于训练', '数据驻留', '子处理者', '认证有效性'], rows.map(r => r[1]), 'T03 独立取证的关键结论');
  for (const [, name, ids, source] of rows) { expect(source.trim(), `T03 的"${name}"没有写独立来源`); for (const q of ids.split('、')) expect(t03.includes(`\n| ${q} `), `T03 的"${name}"引用了不存在的问题 ${q}`); }
  expect(/^3\. 接受：.*独立取证/m.test(t03.match(/^## R\. [\s\S]*?(?=^## )/m)?.[0] ?? ''), 'T03 第 R 部分的"接受"没有要求独立取证：只有自报材料时不能无条件接受');
  expect(/^\| 关键结论的独立取证/m.test(t03.match(/^## S\. [\s\S]*?(?=^## )/m)?.[0] ?? ''), 'T03 第 S 部分没有记录独立取证的结果');
}

// 17. Interactive tools: the pages, the list in labs.mjs and the cards of index.html are the same. Only assets/chapter-links.js opens a chapter
{
  const dir = 'handbook/interactive/', pages = present.filter(f => f.startsWith(dir) && f.endsWith('.html')).map(f => f.slice(dir.length, -5)), shown = cards(read(join(ROOT, dir, 'index.html'))), title = new Map(LABS);
  same(pages.filter(p => p !== 'index'), title.keys(), `${dir} 的页面与 labs.mjs`);
  same(title.keys(), shown.map(c => c.name), `labs.mjs 与 ${dir}index.html 的卡片`);
  expect(shown.length === new Set(shown.map(c => c.name)).size, `${dir}index.html 有重复的卡片`);
  for (const c of shown) {
    for (const [k, what] of [['desc', '描述'], ['num', '对应的章节'], ['group', '分组']]) expect(c[k], `${dir}index.html 中 ${c.name} 的卡片没有${what}`);
    expect(!title.has(c.name) || c.title === title.get(c.name), `${c.name} 的名称不同：卡片写"${c.title}"，labs.mjs 写"${title.get(c.name)}"`);
  }
  const script = '<script src="assets/chapter-links.js"></script>';
  for (const p of pages) {
    const s = read(join(ROOT, dir, p + '.html')).replace(/<!--[\s\S]*?-->/g, '');
    expect(!/cexNav|\.postMessage\(/.test(s), `${dir}${p}.html 自己写了打开章节的代码，请改用 assets/chapter-links.js`);
    expect(!/\.\.\/(chapters|products|templates|industries|README\.md)/.test(s) || s.includes(script), `${dir}${p}.html 有章节链接，但没有 ${script}`);
  }
}

// 18. The code names a chapter and a section that exist. Only text on one line is read. "handbook 4.5" does not say which chapter, so it is refused
for (const f of present.filter(f => /^(tools\/(?!samples\/)|handbook\/tools\/|handbook\/interactive\/).*\.(py|ya?ml|sh|mjs|js|html)$/.test(f) && f !== 'handbook/tools/check.selftest.mjs')) {
  const s = read(join(ROOT, f)), refs = [];  // [text, chapter, section]
  for (const m of s.matchAll(/\bhandbook \d+(?:\.\d+)+/gi)) if (f !== 'handbook/tools/check.mjs') expect(false, `${f} 写了"${m[0]}"，没有说明是哪一章。写成 handbook chapter NN, section N.N`);
  for (const m of s.matchAll(/第 ?(\d\d) ?章(?: ?(?:第 ?)?(\d+(?:\.\d+)*) ?节)?/g)) refs.push([m[0], m[1], m[2]]);
  for (const m of s.matchAll(/\b(?:handbook|chapter) (\d\d)(?!\d|\.\d)(?:,? sections? (\d+(?:\.\d+)*))?/gi)) refs.push([m[0], m[1], m[2]]);
  for (const m of s.matchAll(/\bsections? (\d+(?:\.\d+)*)(?:[–-][\d.]+)? of chapter (\d\d)/gi)) refs.push([m[0], m[2], m[1]]);
  for (const [said, nn, sec] of refs) {
    const t = chapters.find(q => q.includes(`/${nn}-`));
    expect(t, `${f} 引用不存在的第 ${nn} 章：${said}`);
    if (t && sec) expect(heads(read(t)).has(sec), `${f} 写了"${said}"，但第 ${nn} 章没有第 ${sec} 节`);
  }
}

// 19. A line that names DET-10 together with use cases names every required one, or says that the list is only a stage
{
  const MARK = '（阶段性名单，不代表 DET-10 符合）', ch15 = read(chapters.find(p => p.includes('/15-')));
  const required = [...ch15.matchAll(/^\| (UC-\d{2}) \|.*\| (必选|可选) \|/gm)].filter(m => m[2] === '必选').map(m => m[1]);
  expect(required.length, '第 15 章 5.3 节的表中读不到必选用例');
  for (const f of present.filter(f => /^(README\.md|handbook\/(README\.md|(chapters|products|templates|industries)\/.*\.md))$/.test(f))) {
    for (const l of read(join(ROOT, f)).replace(/```[\s\S]*?```/g, '').split('\n')) {
      if (!l.includes('DET-10') || l.includes(MARK)) continue;
      const named = new Set(l.match(/UC-\d{2}/g) ?? []);
      for (const [, a, b] of l.matchAll(/UC-(\d{2}) ?(?:至|到|–|-|~) ?UC-(\d{2})/g)) for (let i = +a; i <= +b; i++) named.add(`UC-${String(i).padStart(2, '0')}`);
      if (!named.size) continue;
      const less = required.filter(u => !named.has(u)), more = [...named].filter(u => !required.includes(u));
      expect(!less.length && !more.length, `${f} 用一份用例名单说明 DET-10，但名单与 5.3 节的必选用例不同：${less.length ? `缺少 ${less.join('、')}` : ''}${more.length ? ` 多出 ${more.join('、')}` : ''}。只是其中一个阶段时，在同一行写"${MARK}"`);
    }
  }
}

// 20. The table of instruction files in chapter 05 is the source. The scan, the merge check and the hook read the same list from one data file
{
  const ch05 = read(chapters.find(p => p.includes('/05-'))), table = (ch05.split('\n### 1.2 ')[1] ?? '').split(/\n##+ /)[0];
  const list = JSON.parse(read(join(ROOT, 'tools/src/adss/instruction_files.json'))), kinds = { rule: '规则文件', config: 'Agent 配置', context: '说明文件' };
  same(new Set(Object.keys(kinds)), new Set(Object.keys(list)), 'check.mjs 与 instruction_files.json 的类别');
  for (const [k, name] of Object.entries(kinds)) {
    const cell = table.match(new RegExp(`^\\| ${name} \\|([^|]*)\\|`, 'm'))?.[1];
    expect(cell, `第 05 章 1.2 节的表没有"${name}"一行`);
    if (cell) same(new Set([...cell.matchAll(/`([^`]+)`/g)].map(m => m[1])), new Set(list[k]), `第 05 章 1.2 节与 instruction_files.json 的${name}`);
  }
  for (const m of ['scan', 'prgate', 'hook']) expect(/^\s*(from|import) .*\binstruction_files\b/m.test(read(join(ROOT, `tools/src/adss/${m}.py`))), `${m}.py 没有使用共用的识别清单 instruction_files`);
}

// 21. "第 N 部分" of a template exists, and a field that a text names there exists too: 第 N 部分的"字段", with a link to the template before it when it is another one.
// A field without quotes, such as 第 8 部分批准的等级, cannot be checked, so it is refused
{
  const strip = s => s.replace(/\[([^\]]*)\]\([^)]*\)/g, '$1').replace(/（[^）]*）/g, '').replace(/[*`☐☑]/g, '').trim(), parts = new Map();
  for (const p of templates) {
    const found = new Map();  // number → names in that part, subsections included: headings and the cells of its tables
    let open = [];
    for (const l of read(p).split('\n')) {
      const h = l.match(/^(#{2,4}) ([0-9A-Z]+(?:\.\d+)*)\.? (.+)$/);
      if (h) { open = [...open.filter(o => o.depth < h[1].length), { depth: h[1].length, names: new Set() }]; found.set(h[2], open.at(-1).names); for (const o of open) o.names.add(strip(h[3])); }
      else if (l.startsWith('|')) { const cells = l.split('|').slice(1, -1).map(strip); for (const o of open) for (const c of cells) if (c) o.names.add(c); }
    }
    parts.set(p.match(/\/(T\d\d)-/)[1], found);
  }
  for (const p of [...templates, ...chapters, ...products, ...industries]) {
    const own = p.match(/\/(T\d\d)-/)?.[1];
    for (const l of read(p).split('\n')) for (const m of l.matchAll(/(?:\[(T\d\d)[^\]]*\]\([^)]*\) ?)?第 ([0-9A-Z]+(?:\.\d+)*) 部分(?=([^\n]{0,60}))/g)) {
      const id = m[1] ?? own, part = parts.get(id)?.get(m[2]), said = `${rel(p)} 写了"第 ${m[2]} 部分${m[3].slice(0, 40)}"`;
      if (!id) { expect(false, `${said}，没有链接到模板，不知道是哪一份`); continue; }
      expect(part, `${said}，但 ${id} 没有第 ${m[2]} 部分`);
      const fields = m[3].match(/^的((?:"[^"]+"(?:和|、)?)+)/)?.[1];
      for (const [, f] of (fields ?? '').matchAll(/"([^"]+)"/g)) expect(!part || part.has(strip(f)), `${said}，但 ${id} 第 ${m[2]} 部分没有字段"${f}"`);
      expect(fields || !/^[^，。；：、）)|\s"]*的/.test(m[3]), `${said}：引用字段时写成 第 ${m[2]} 部分的"字段名"，才能检查字段是否存在`);
    }
  }
}

// 22. No page says that a person confirms every R3 operation: the matrix refuses T3 × R3 and T4 × R3. Naming T0–T2, or adding 或拒绝, is correct
{
  const ACT = '人工(?:确认|批准)(?!率|或(?:被|直接)?拒绝)', R3 = 'R3 ?(?:操作|调用|工具|动作)?';
  const every = new RegExp(`${R3}[^。；，|\\n]{0,8}(?:一律|全部|强制|都|均|必须|始终|仍然|总是)[^。；|\\n]{0,10}${ACT}|(?:所有|全部|任何|每个|凡是)(?:的)? ?R3[^。；|\\n]{0,12}${ACT}|R3 ?(?:操作|调用)${ACT}`, 'g');
  for (const f of present.filter(f => /^(README\.md|tools\/README\.md|docs\/.*\.md|handbook\/(?!dist\/|tools\/).*\.(md|html))$/.test(f)))
    for (const l of read(join(ROOT, f)).split('\n')) for (const m of l.matchAll(every))
      expect(/T0[^。；|]{0,12}$/.test(l.slice(0, m.index)), `${f} 写了"${m[0]}"。矩阵拒绝 T3、T4 触发的 R3，写成"R3 按矩阵人工确认或拒绝"`);
}

// 23. The 理由 of a control explains. What it requires stands before 理由 or in 证据, because only those reach the checklist, the baseline table and the tool
for (const p of chapters) for (const l of read(p).split('\n')) {
  const m = l.match(/^(?:- )?\*\*([A-Z]{3}-\d\d)\*\*（(?:必须|应该)）.*?理由：(.*?)证据：/), words = m?.[2].match(/必须|不得|不能|只能|不计入|禁止|不允许|不应|不准|应当|应该|务必/g);
  expect(!words, `${m?.[1]} 的理由中有规范用语"${[...new Set(words)].join('、')}"：把要求移到"理由"之前或"证据"中，或者改成说明原因的句子`);
}

// 27. The same as 23 for a requirement that uses none of those words: a limit, a list of what has to be in it, or a period. "至少有三起事件" and "一天内被利用" are facts and may stay
for (const p of chapters) for (const l of read(p).split('\n')) {
  const m = l.match(/^(?:- )?\*\*([A-Z]{3}-\d\d)\*\*（(?:必须|应该)）.*?理由：(.*?)证据：/);
  const hit = m?.[2].match(/[≤≥] ?\d[\d,.]*|（建议值）|至少(?:包括|包含|覆盖|记录|保留|检查|抽查|满足|写明|每)|(?:要求|规则|步骤)：|(?:内容|范围|字段|信号|事项)(?:包括|包含|覆盖)?：|方法(?:包括|包含|覆盖)：|每(?:天|周|月|季度|半年|年)[^，。；]{0,6}(?:演练|复核|比较|核对|检查|抽查|测试|更新|轮换)|\d+ (?:天|小时|分钟|个工作日)内(?:完成|补|报告|处理|修复|轮换|停用|通知)/g);
  expect(!hit, `${m?.[1]} 的理由中有具体要求"${[...new Set(hit)].join('、')}"：把它移到"理由"之前或"证据"中`);
}

// 25. The level of a source follows the task (chapter 07, section 4.0.3) and S1 needs more than the baseline (chapter 01, section 5). These are the old sentences
for (const p of [...chapters, ...products, ...templates, join(HB, 'README.md'), ...readdirSync(join(HB, 'interactive')).filter(f => f.endsWith('.html')).map(f => join(HB, 'interactive', f))]) for (const [re, why] of [
  [/(新|干净的|未被污染的)会话[^。；\n]{0,14}重新发起/g, '换会话不提高来源等级。写成"用独立的可信来源核对后，作为新任务重新发起"'],
  [/结构化(结果|消息|输出)[^。；\n]{0,8}降为 T3|不跨会话传播|直到会话重置/g, '来源等级随派生的数据和业务任务保留'],
  [/S1 场景(只要求|只需要|只做)基线/g, 'S1 场景还要实施技术事实触发的必须控制']]) for (const m of read(p).matchAll(re)) expect(false, `${rel(p)} 写了"${m[0]}"：${why}`);

// 24. Every local link in a published tool leads to a page that is published too (collected in section 13, from the pages built there)
for (const e of deadLinks) expect(false, e);

// 32. Every worked case of chapter 19 has its own business acceptance with the columns of T01, and the decision follows it. The component matrix gives the cases what their facts need
const page = loadScoping(scoping), t01 = templates.map(read).find(s => s.startsWith('# T01')) ?? '';
for (const e of auditCases(ch('19'), t01)) expect(false, e);
for (const e of auditMatrix(ch('19'), page)) expect(false, e);

// 33. The five compliance questions have the same names in chapter 03, T01 and the scoping page. They work at every level, and an open answer never becomes 不适用
{
  const names = Object.values(page.duties).map(([l]) => l), asked = t01.match(/^### 4\.1 [\s\S]*?(?=^## )/m)?.[0] ?? '', rows = [...asked.matchAll(/^\| ([^|]+) \| [^|]+ \| ([^|]+) \|.*\| ([A-Z]{3}-\d\d) \|$/gm)];
  expect(names.length === 5, '定级工具的合规触发条件应该有五项');
  same(names, (ch('03').match(/回答五个触发条件：([^。]+)。/)?.[1] ?? '').split('、'), '定级工具的合规触发条件与第 03 章 6.1 节');
  same(Object.values(page.duties).map(([l, c]) => `${l} ${c}`), rows.map(m => `${m[1]} ${m[3]}`), '定级工具的合规触发条件与 T01 第 4.1 部分');
  for (const m of rows) expect(['是', '否', '待确认'].every(x => m[2].includes(`☐ ${x}`)), `T01 第 4.1 部分的"${m[1]}"没有是、否、待确认三个选项`);
  expect(/五项中任一为"是"或"待确认"/.test(t01.match(/^### 17\.1 [\s\S]*?(?=^###)/m)?.[0] ?? '') && /^### 17\.2 /m.test(t01), 'T01 第 17 部分没有分开"参与义务判定"和"最终准入签字"');
  const S1 = page.samples.S1, S2 = { ...S1, use: 'flow' }, at = (f, id) => page.run(f).rows.find(x => x.id === id);
  expect(page.run(S1).lv === 1 && page.run(S2).lv === 2, '定级工具的 S1 样本或内部 S2 样本等级不对');
  for (const [what, f, id] of [['S2 内部使用 + 数据出境', { ...S2, crossBorder: 'yes' }, 'CMP-06'], ['S2 内部使用 + 欧盟市场', { ...S2, eu: 'yes' }, 'CMP-07'], ['S1 + 数据出境', { ...S1, crossBorder: 'yes' }, 'CMP-06']])
    expect(at(f, id).active && at(f, 'CMP-02').active, `定级工具：${what}没有选出 ${id} 和 CMP-02（${at(f, id).status}）`);
  for (const f of [S1, S2]) for (const [k, [label, id]] of Object.entries(page.duties)) {
    const x = at({ ...f, [k]: 'unknown' }, id), empty = at({ ...f, [k]: undefined }, id), judge = at({ ...f, [k]: 'unknown' }, 'CMP-02');
    for (const y of [x, empty]) expect(y.active && y.status === '待确认' && y.reason.includes(label), `定级工具：${label}待确认时，${id} 显示"${y.status}"`);
    expect(judge.active, `定级工具：${label}待确认时，没有要求义务判定（CMP-02）`);
    expect(page.run({ ...f, [k]: 'unknown' }).tasks.some(t => t.kind === '待确认' && t.what.includes(label)), `任务单没有列出待确认的"${label}"`);
  }
  for (const [, id] of Object.values(page.duties)) expect(!at(S1, id).active, `定级工具：五项都答"否"时，仍然要求 ${id}`);
  expect(!at(S1, 'CMP-02').active && at(S1, 'CMP-02').reason.includes('保留答案和依据'), '定级工具：S1 五项都答"否"时，应该只保留判定记录，不要求专项证明');
}

// 34. The applicant of an S1 scenario gets a short list, and the audit still holds every control
{
  const { rows, tasks, shared } = page.run(page.samples.S1), odd = /^(AGT|MDL|CLD|DEV|APP)-/;
  expect(rows.length === defs.size, `S1 的全量审计底稿有 ${rows.length} 条，应该是 ${defs.size} 条`);
  expect(tasks.length > 0 && tasks.length <= 10, `S1 的任务单有 ${tasks.length} 行`);
  for (const t of tasks) expect(!odd.test(t.id), `S1 的任务单出现无关的控制 ${t.id}`);
  const seen = new Set([...tasks.map(t => t.id), ...shared.map(x => x.id)]);
  for (const x of rows.filter(x => x.active)) expect(seen.has(x.id), `S1 的候选控制 ${x.id} 既不在任务单中，也不在共用基线引用中`);
  for (const x of shared) expect(baseline.includes(x.id), `共用基线引用中的 ${x.id} 不是基线控制`);
  for (const g of ['', '甲']) {
    const more = loadScoping(scoping, [['MDL-99', 1, g === '甲' ? '乙' : '', '新增的无关控制', '证据']]).run(page.samples.S1);
    expect(more.rows.length === rows.length + 1 && more.tasks.length === tasks.length, '新增一条无关控制后，S1 的任务单行数变了');
  }
}

// 35. A small team can do the first week without breaking another rule: every step has its condition and a way out
{
  const table = plan.match(/^### 2\.3 [\s\S]*?((?:^\|.*\n)+)/m)?.[1].trim().split('\n').map(l => l.split('|').slice(1, -1).map(x => x.trim())) ?? [[]], [head, , ...days] = table;
  const col = n => head.indexOf(n), before = col('前置条件'), out = col('未满足时怎么办'), what = col('做什么');
  expect(before > 0 && out > 0, '第 18 章 2.3 节的表没有"前置条件"和"未满足时怎么办"两列');
  if (before > 0 && out > 0) for (const d of days) {
    expect(d[before] && d[out], `第 18 章 2.3 节第 ${d[0]} 天的"${d[what].slice(0, 20)}"没有写前置条件或未满足时怎么办`);
    if (/shadow host|检测电脑/.test(d[what])) expect(/USE-17/.test(d[before]) && /告知/.test(d[before]) && /评估/.test(d[before]), '第 18 章 2.3 节让企业检测电脑，但前置条件没有写 USE-17 的告知和评估');
  }
  expect(days.some(d => /业务责任人/.test(d[what]) && /技术责任人/.test(d[what])), '第 18 章 2.3 节没有分别登记业务责任人和技术责任人（GOV-02）');
}

// 36. The milestones of chapter 18 use the measures of chapter 02, section 8. A denominator of registered scenarios would hide the unregistered ones
{
  const goals = [...(plan.match(/^## 5[\s\S]*?(?=^## 6)/m)?.[0] ?? '').matchAll(/^\| (M\d) [^|]+ \| [^|]+ \| ([^|]+) \|/gm)].map(m => [m[1], m[2].trim()]), known = [...(ch('02').match(/^## 8[\s\S]*?(?=^## 9|(?![\s\S]))/m)?.[0] ?? '').matchAll(/^\| ([^|]+) \|/gm)].map(m => m[1].trim());
  const m1 = goals.filter(g => g[0] === 'M1').map(g => g[1]);
  same(['发现覆盖率', '登记覆盖率', '责任人完整率'], m1, '第 18 章 M1 应该分开报告的指标');
  for (const g of m1) expect(known.includes(g), `第 18 章 M1 的"${g}"在第 02 章第 8 节没有定义`);
  expect(goals.some(g => g[0] === 'M2' && /业务验收与安全验收分别通过/.test(g[1])), '第 18 章 M2 没有要求业务验收与安全验收分别通过');
  for (const s of ['验证通过', '有条件批准', '例外未到期', '已签署，未验证', '未签署']) expect(plan.includes(`| ${s} |`), `第 18 章 M2 没有单独统计"${s}"`);
}

// 37. What a measure against a root cause really changes, and how far a risk path is verified. Neither may claim more than its premise
{
  const products = readProducts(), full = new Set(products.flatMap(p => p.full)), part = new Set(products.flatMap(p => p.part));
  const there = t => { const [file, fn] = t.split('::'); return present.includes(file) && new RegExp(`^def ${fn}\\(`, 'm').test(read(join(ROOT, file))); };
  for (const e of auditEffects(ROOTS, there)) expect(false, e);
  for (const e of auditPaths(PATHS, c => !defs.has(c) ? undefined : full.has(c) ? 0 : part.has(c) ? 1 : 2, there)) expect(false, e);
  // Every control without a product stands in exactly one class of P00, section 1.2
  const classes = uncovered(overview), listed = classes.flatMap(x => x.controls);
  same(['由组织流程落实', '依赖企业已有基础设施', 'MVP 明确不实现', '有计划但未完成'], classes.map(x => x.kind), 'P00 第 1.2 节的四类');
  expect(new Set(listed).size === listed.length, `P00 第 1.2 节重复归类：${listed.filter((c, i) => listed.indexOf(c) !== i).join('、')}`);
  same([...defs.keys()].filter(c => !full.has(c) && !part.has(c)), listed, '没有产品的控制与 P00 第 1.2 节');
}

// 38. A number in 一眼对比 says what was tested and who measured it, and a commercial product is not compared by the number of another object
for (const n of ['23', '24', '25', '26', '27', '28', '29']) for (const e of auditEvidence(`第 ${n} 章`, ch(n))) expect(false, e);

console.log(`控制 ${defs.size}，组件 ${K.length}，检测用例 ${UC.length}，自评项 ${items.length}，命令 ${cli.size}，文件 ${sources.length}`);
if (errors.length) { console.error([...new Set(errors)].join('\n')); process.exit(1); }
console.log('一致性检查通过');
