// Consistency check for the handbook, the interactive tools and the MVP code.
// Usage: node check.mjs   Exit code 1 when anything does not match.
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sourcesHash } from './sources.mjs';

const HB = resolve(dirname(fileURLToPath(import.meta.url)), '..'), ROOT = resolve(HB, '..');
const read = p => readFileSync(p, 'utf8');
const walk = (d, ext) => readdirSync(d, { withFileTypes: true }).flatMap(e =>
  /^(node_modules|dist|\.venv|__pycache__|\.git|\.claude|\.pytest_cache)$/.test(e.name) ? [] :
  e.isDirectory() ? walk(join(d, e.name), ext) : ext.test(e.name) ? [join(d, e.name)] : []);
const rel = p => p.slice(ROOT.length + 1);
const errors = [];
const expect = (ok, msg) => { if (!ok) errors.push(msg); };
const same = (a, b, what) => {
  const x = new Set(a), y = new Set(b);
  for (const v of x) expect(y.has(v), `${what}: ${v} 只在左侧`);
  for (const v of y) expect(x.has(v), `${what}: ${v} 只在右侧`);
};

const chapters = walk(join(HB, 'chapters'), /\.md$/).sort();
const ch = n => read(chapters.find(p => p.includes(`/${n}-`)));
const products = walk(join(HB, 'products'), /\.md$/).sort(), overview = read(products.find(p => p.includes('/P00-')));
const audit = ch('17');

// 1. Controls: defined once, numbered without gaps
const defs = new Map();
for (const p of chapters.filter(p => !p.includes('/17-')))
  for (const m of read(p).matchAll(/^(?:- )?\*\*([A-Z]{3}-\d{2})\*\*（(必须|应该)/gm)) {
    expect(!defs.has(m[1]), `${m[1]} 重复定义：${rel(p)}`);
    defs.set(m[1], m[2]);
  }
const byPrefix = {};
for (const id of defs.keys()) (byPrefix[id.slice(0, 3)] ??= []).push(+id.slice(4));
for (const [k, v] of Object.entries(byPrefix)) expect(Math.max(...v) === v.length, `${k} 编号不连续`);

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
const sources = [...chapters, ...products, ...walk(join(HB, 'interactive'), /\.html$/), ...walk(join(ROOT, 'docs'), /\.md$/), join(HB, 'README.md'),
  ...walk(join(ROOT, 'tools'), /\.(py|ya?ml|md)$/)];
const prefixes = Object.keys(byPrefix).join('|');
for (const p of sources) {
  const s = read(p);
  for (const m of s.matchAll(new RegExp(`(?<![A-Za-z-])(?:${prefixes})-\\d{2}(?!\\d)`, 'g'))) expect(defs.has(m[0]), `${rel(p)} 引用不存在的控制 ${m[0]}`);
  for (const m of s.matchAll(/(?<![A-Za-z0-9])K\d{2}(?![\dA-Za-z])/g)) expect(K.includes(m[0]), `${rel(p)} 引用不存在的组件 ${m[0]}`);
  for (const m of s.matchAll(/(?<![A-Za-z])UC-\d{2}/g)) expect(m[0] === 'UC-00' || UC.includes(m[0]), `${rel(p)} 引用不存在的检测用例 ${m[0]}`);
}

// 5. Components: catalogue (P00), product pages, matrix in chapter 19, market table (P09) and the research report
const rowsOf = s => [...s.matchAll(/^\| (K\d{2}) /gm)].map(m => m[1]);
const sections = products.flatMap(p => read(p).split(/^(?=###? )/m).filter(s => /^### <a id="k\d\d">/.test(s)).map(s => [s.match(/<\/a>(K\d\d)/)[1], s, p]));
expect(sections.length === new Set(sections.map(s => s[0])).size, '有产品被介绍了两次');
same(K, sections.map(s => s[0]), '产品目录与产品页');
same(K, rowsOf(ch('19')), '产品目录与第 19 章矩阵');
same(K, rowsOf(read(products.find(p => p.includes('/P09-')))), '产品目录与 P09');
same(K, rowsOf(read(join(ROOT, 'docs/research/components.md'))), '产品目录与调研报告');
for (const p of [...chapters, ...products, join(ROOT, 'README.md'), join(HB, 'README.md'), join(ROOT, 'tools/README.md')])
  for (const m of read(p).matchAll(/(?:全部|定义了) ?(\d+) 个组件/g)) expect(+m[1] === K.length, `${rel(p)} 写 ${m[1]} 个组件，实际 ${K.length}`);
const code = walk(join(ROOT, 'tools/src'), /\.py$/).map(read).join('\n'), cli = new Set();
for (const m of overview.matchAll(/^\| (K\d{2}) \|.*\| ([^|]+) \|$/gm))
  for (const c of m[2].matchAll(/`([a-z-]+)`/g)) { cli.add(c[1]); expect(code.includes(`"${c[1]}"`), `${m[1]} 的命令 ${c[1]} 不存在`); }
// A product page and the solution chapters name the same controls for a product
const idsIn = s => [...s.matchAll(/(?<![A-Z-])[A-Z]{3}-\d{2}/g)].map(m => m[0]);
const fromPages = sections.flatMap(([k, s]) => idsIn(s.match(/^\| 支持的控制 \|.*$/m)?.[0] ?? '').map(c => `${k} ${c}`));
const fromChapters = chapters.flatMap(p => [...(read(p).match(/^### 4\.\d+ 落实控制的产品\n[\s\S]*?(?=^## )/m)?.[0] ?? '').matchAll(/^\| \[(K\d\d) .*$/gm)]
  .flatMap(m => idsIn(m[0]).map(c => `${m[1]} ${c}`)));
same(fromPages, fromChapters, '产品页与方案章节的"落实控制的产品"');

// 6. Use cases: chapter 15 and the detection rules
same(UC, [...read(join(ROOT, 'tools/src/adss/detections.yaml')).matchAll(/\bid: (UC-\d{2})/g)].map(m => m[1]), '第 15 章与检测规则');

// 7. Maturity tool
const mat = read(join(HB, 'interactive/maturity-assessment.html'));
const items = [...mat.matchAll(/^\s*\['([A-Z]{2}-\d{2})', '([A-Z]{2})', [234], '/gm)];
for (const m of mat.matchAll(/(\d+) 个可验证的检查项/g)) expect(+m[1] === items.length, `自评工具写 ${m[1]} 项，实际 ${items.length}`);
for (const m of mat.matchAll(/在 (\d+) 个域/g)) expect(+m[1] === new Set(items.map(x => x[2])).size, '自评工具的域数量不一致');

// 8. Relative links
for (const p of sources.concat(join(ROOT, 'README.md')).filter(p => p.endsWith('.md'))) {
  const s = read(p).replace(/^(`{3,})[\s\S]*?^\1/gm, '').replace(/`[^`\n]*`/g, '');
  for (const m of s.matchAll(/\]\((?!https?:|#|mailto:)([^)#\s]+)/g))
    expect(existsSync(resolve(dirname(p), decodeURIComponent(m[1]))), `${rel(p)} 链接失效：${m[1]}`);
  for (const m of s.matchAll(/\]\(([^)#\s:]*)#(k\d\d)\)/g))
    expect(read(m[1] ? resolve(dirname(p), m[1]) : p).includes(`<a id="${m[2]}">`), `${rel(p)} 的产品链接失效：${m[0]}`);
}

// 9. dist was built from these sources
const stamp = join(HB, 'dist/sources.sha256');
expect(existsSync(stamp) && read(stamp).trim() === sourcesHash(HB), 'dist 不是由当前源文件构建的，请运行 node build.mjs');

console.log(`控制 ${defs.size}，组件 ${K.length}，检测用例 ${UC.length}，自评项 ${items.length}，命令 ${cli.size}，文件 ${sources.length}`);
if (errors.length) { console.error([...new Set(errors)].join('\n')); process.exit(1); }
console.log('一致性检查通过');
