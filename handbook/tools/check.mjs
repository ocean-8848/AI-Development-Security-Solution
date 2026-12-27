// Consistency check for the handbook, the interactive tools and the MVP code.
// Usage: node check.mjs   Exit code 1 when anything does not match. Needs `npm ci` once, because it builds the pages again to compare them.
// Every rule is one call of expect(), same() or need(). check.selftest.mjs fails when a rule has no case that needs it, so add a case there for every new rule.
// A message has three parts: what is wrong, where (file:line, when a line can be named) and how to repair it. about() sets the repair for the rules that follow it.
// A rule that looks at each member of a list says nothing when the list is empty. So the list goes through need() first, or is compared with its source by same().
import { readFileSync, readdirSync, existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runInNewContext } from 'node:vm';
import { execFileSync, spawnSync } from 'node:child_process';
const HB = resolve(dirname(fileURLToPath(import.meta.url)), '..'), ROOT = resolve(HB, '..'), TOOLS = join(ROOT, 'tools'), src = f => join(TOOLS, place(TOOLS, f));
// The three modules that share the list of instruction files, and the table of the old commands
const LIST_USERS = ['component-trust/src/component_trust/component_scan', 'development-review/src/development_review/change_checks', 'coding-agent-hooks/src/coding_agent_hooks/client_events'].map(m => `tools/packages/${m}.py`), MOVED = 'tools/migration.json';
const read = p => readFileSync(p, 'utf8');
const walk = (d, ext) => readdirSync(d, { withFileTypes: true }).flatMap(e =>
  /^(node_modules|dist|\.venv|__pycache__|\.git|\.claude|\.pytest_cache)$/.test(e.name) ? [] :
  e.isDirectory() ? walk(join(d, e.name), ext) : ext.test(e.name) ? [join(d, e.name)] : []);
const rel = p => p.slice(ROOT.length + 1);
const errors = [];
let repair = '';
const about = s => { repair = s; };
// For check.selftest.mjs only: with CHECK_SITES=<file>, write which rule (line:column of the call) made each message
const sites = [], traced = process.env.CHECK_SITES;
const site = () => new Error().stack.split('\n').slice(1).find(l => l.includes('/check.mjs:') && !/ at (?:site|expect|same|need) /.test(l))?.match(/check\.mjs:(\d+:\d+)/)?.[1] ?? '';
if (traced) process.on('exit', () => writeFileSync(traced, JSON.stringify(sites)));
/** @param where  text such as path:line, or a function that finds it: it runs only when the rule fails   @param fix  replaces the text of about() */
const expect = (ok, msg, where, fix = repair) => {
  if (ok) return;
  const place = typeof where === 'function' ? where() : where;
  errors.push([msg, ...place ? [`    位置：${place}`] : [], `    怎么改：${fix}`].join('\n'));
  if (traced) sites.push([site(), errors.at(-1)]);
};
const same = (a, b, what, where) => {
  const x = new Set(a), y = new Set(b), find = v => where && (() => where(v));
  if (!x.size && !y.size) expect(false, `${what}：两边都没有读到内容，等于没有检查`, find(''));
  for (const v of x) expect(y.has(v), `${what}: ${v} 只在左侧`, find(v));
  for (const v of y) expect(x.has(v), `${what}: ${v} 只在右侧`, find(v));
};
const need = (list, n, what, where, fix) => { const size = list.size ?? list.length; expect(size >= n, `${what}：只读到 ${size} 项，至少应该有 ${n} 项。读不到内容，后面的检查就等于没有做`, where, fix); return list; };
// path:line of a position in a file, and of the first line that holds a text. Text that a rule does not look at is blanked, not removed, so that positions stay right
const at = (p, i) => `${rel(p)}:${read(p).slice(0, i).split('\n').length}`;
const near = (p, ...texts) => { const ls = read(p).split('\n'); for (const t of texts.filter(Boolean)) { const i = ls.findIndex(l => l.includes(t)); if (i >= 0) return `${rel(p)}:${i + 1}`; } return rel(p); };
const blank = s => s.replace(/[^\n]/g, ' ');
const stop = () => { console.error([...new Set(errors)].join('\n')); process.exit(1); };
// Broken input can also stop a rule half-way. Then show what was found so far, and say that the rest was not checked
process.on('uncaughtException', e => {
  const from = e.stack?.match(/(check|sync|\w+)\.mjs:\d+/)?.[0] ?? '', lost = e.code === 'ENOENT' && e.path ? `缺少 ${e.path.startsWith(ROOT) ? rel(e.path) : e.path}` : '';
  errors.push(`检查没有做完，停在 ${from}：${lost || e.message}\n    怎么改：${lost ? '恢复这个文件，或者同时改掉需要它的地方' : '先改上面列出的问题，再重新运行。没有其他问题时，看这个位置读的是哪个文件，它的格式变了'}`);
  stop();
});

// Git decides what exists, so that a local file outside Git gives the same result here and in CI.
// Only the .gitignore files of the repository. --exclude-standard would also read the ignore file of the user, and the result would differ per computer
const RULES = ['--exclude-per-directory=.gitignore'];
const git = (...a) => execFileSync('git', ['ls-files', '-z', ...a], { cwd: ROOT, encoding: 'utf8' }).split('\0').filter(Boolean);
const here = f => existsSync(join(ROOT, f)), tracked = git().filter(here), present = [...tracked, ...git('-o', ...RULES).filter(here)];

// 0. Every file that the rules need is there, and a number names one file. Everything below looks a page up by its number, so stop here when that is not true
about('恢复文件：git checkout HEAD -- <路径>。确实要删除时，同时改掉需要它的地方');
{
  const lost = (f, who) => expect(here(f), `缺少 ${f}。需要它的是：${who}`);
  // The scripts load each other: read from the code, so nobody keeps this list by hand
  for (const f of readdirSync(join(HB, 'tools')).filter(f => f.endsWith('.mjs') && f !== 'check.selftest.mjs')) for (const m of read(join(HB, 'tools', f)).matchAll(/\b(?:from|import|load)\s*\(?\s*'\.\/([^']+)'/g)) lost(`handbook/tools/${m[1]}`, `handbook/tools/${f}`);
  for (const [f, who] of [['README.md', '目录和组件数量的检查'], ['handbook/README.md', '章节目录、结构图和网页首页'], ['handbook/docs/WRITING-GUIDE.md', '网页的写作指南'], ['tools/README.md', '命令表'], ['docs/research/README.md', '调研目录'], ['docs/research/components.md', '产品目录与调研报告的比较'],
    ['handbook/radar/items.json', '研究动态页和各章的"最新动态"'], ['handbook/tools/build.mjs', '构建网页'], ['handbook/tools/shell-head.html', '构建网页'], ['handbook/tools/shell-tail.html', '构建网页'], ['handbook/tools/package.json', '网页指纹'], ['handbook/tools/package-lock.json', '网页指纹和 npm ci'],
    ['handbook/interactive/index.html', '交互工具的卡片'], ['handbook/interactive/assets/common.css', '构建交互工具'], ['handbook/interactive/assets/chapter-links.js', '交互工具的章节链接'],
    ['tools/tests/claims.json', '"完全做到的控制"的守卫测试'], ['tools/tests/scoping_samples.json', '定级工具、K24 和 K01 的比较'], ['tools/pyproject.toml', '命令的比较'], ['tools/frameworks/security-policies/src/security_policies/trust_risk_matrix.py', '决策矩阵的比较'], ['tools/packages/incident-response/src/incident_response/resources/event_detection_rules.yaml', '检测用例的比较'],
    ['tools/frameworks/security-policies/src/security_policies/resources/instruction_files.json', '第 05 章识别清单的比较'], ...LIST_USERS.map(f => [f, '共用识别清单的检查']), [MOVED, '迁移表']]) lost(f, who);
  // Pages with a number. The rules name them by number; the table of contents gives the full name of a page that is gone
  const index = here('handbook/README.md') ? read(join(HB, 'README.md')) : '', titled = new Map([...index.matchAll(/^\| ([PTI]?\d\d) \| \[[^\]]*\]\(([^)#]+\.md)\)/gm)].map(m => [m[1], m[2]]));
  const WHO = { '01': '分层表、信任等级和控制总数', '02': '度量指标的定义', '03': '五个合规触发条件', '05': '指令文件的识别清单', '07': '决策矩阵和最小配置', 15: '检测用例和事件等级', 17: '审计清单、统计和关键项', 18: '基线、三阶段计划和里程碑', 19: '组件矩阵和三个样板', 22: 'AI 赋能安全的产品目录',
    ...Object.fromEntries([23, 24, 25, 26, 27, 28, 29].map(n => [n, '"一眼对比"表'])), P00: '产品目录、命令和没有产品的控制', ...Object.fromEntries([1, 2, 3, 4, 5, 6].map(n => [`P0${n}`, '产品小节和"做到的控制"'])), P08: '三个指标', P09: '市场对照和采购建议', T01: '准入评审的字段', T02: '事件等级的派生内容', T03: '供应商问卷的决策表' };
  const dirOf = id => ({ P: 'products', T: 'templates', I: 'industries' }[id[0]] ?? 'chapters');
  for (const id of new Set([...titled.keys(), ...Object.keys(WHO)].sort())) {
    const dir = dirOf(id), found = present.some(f => f.startsWith(`handbook/${dir}/${id}-`) && f.endsWith('.md')) || titled.has(id) && !WHO[id] && here(`handbook/${titled.get(id)}`);  // a row with a wrong number is for section 15.3
    expect(found, `缺少 handbook/${titled.get(id) ?? `${dir}/${id}-….md`}。需要它的是：${[WHO[id], titled.has(id) && 'handbook/README.md 的目录表'].filter(Boolean).join('、')}`);
  }
}
if (errors.length) stop();
about('给文件换一个没有用过的编号，或者删除多余的一个。文件名写成"编号-英文短名.md"');
const KINDS = [['章节', 'chapters', /^(\d\d)-[^/]+\.md$/], ['产品页', 'products', /^(P\d\d)-[^/]+\.md$/], ['模板', 'templates', /^(T\d\d)-[^/]+\.md$/], ['行业专项', 'industries', /^(I\d\d)-[^/]+\.md$/]];
const fileOf = new Map();  // number → path below handbook/
for (const [what, dir, name] of KINDS) for (const f of present.filter(f => f.startsWith(`handbook/${dir}/`)).map(f => f.slice('handbook/'.length))) {
  const id = f.slice(dir.length + 1).match(name)?.[1];
  expect(id, `handbook/${f} 的文件名没有以${what}的编号开头，不会发布`);
  if (id) { expect(!fileOf.has(id), `编号 ${id} 有两个文件：${fileOf.get(id)} 和 ${f}`); fileOf.set(id, f); }
}
if (errors.length) stop();

// Loaded only now, so that a missing script is reported above and not as an error of Node
const load = f => import(f);
const { Marked } = await load('marked').catch(() => { expect(false, '没有安装 marked', '', '在 handbook/tools 运行 npm ci'); stop(); });
const { sourcesHash } = await load('./sources.mjs'), { readTerms } = await load('./terms.mjs'), { stale, uncovered, readProducts } = await load('./sync.mjs'), { declared, moved, place, registered } = await load('./commands.mjs');
const { LABS, cards } = await load('./labs.mjs'), { draw } = await load('./figures.mjs'), { audit: layers, ROOTS } = await load('./layers.mjs'), { FRAMEWORKS } = await load('./frameworks.mjs'), { auditEffects } = await load('./effects.mjs');
const { PATHS, auditPaths } = await load('./paths.mjs'), { loadScoping } = await load('./scoping.mjs'), { auditEvidence } = await load('./evidence.mjs'), { auditCases, auditMatrix, readCases } = await load('./cases.mjs');
const { load: loadRadar, validate: validateRadar } = await load('./radar.mjs'), { DASHED, PLAIN, systemOf } = await load('./codes.mjs'), { readDefinitions } = await load('./definitions.mjs');
about('恢复这个页面；确实不要这个工具时，同时删除 labs.mjs 中的一行和 index.html 中的卡片');
for (const [name, title] of LABS) expect(here(`handbook/interactive/${name}.html`), `缺少 handbook/interactive/${name}.html。需要它的是：labs.mjs 中的"${title}"`, () => near(join(HB, 'tools/labs.mjs'), `'${name}'`));
if (errors.length) stop();

const chapters = walk(join(HB, 'chapters'), /\.md$/).sort();
const ch = n => read(chapters.find(p => p.includes(`/${n}-`)));
const products = walk(join(HB, 'products'), /\.md$/).sort(), overview = read(products.find(p => p.includes('/P00-')));
const pageOf = n => (/^\d/.test(n) ? chapters : n[0] === 'P' ? products : templates).find(p => p.includes(`/${n}-`));  // path of a page by its number
const audit = ch('17'), templates = walk(join(HB, 'templates'), /\.md$/).sort();

// 1. Controls: defined once, numbered without gaps
about('只改主责章节的定义行，写成：**XXX-NN**（必须）要求。理由：……证据：……。编号接着往后排，也跳过停用的编号。然后运行 node sync.mjs');
const defs = new Map(), defAt = new Map();  // number → 必须 or 应该, and number → path:line
for (const p of chapters.filter(p => !p.includes('/17-'))) for (const d of readDefinitions(read(p))) expect(!d.bad, `${d.id} 的定义行不合格式：${d.bad}`, `${rel(p)}:${d.line}`);
for (const p of chapters.filter(p => !p.includes('/17-')))
  for (const m of read(p).matchAll(/^(?:- )?\*\*([A-Z]{3}-\d{2})\*\*（(必须|应该)/gm)) {
    expect(!defs.has(m[1]), `${m[1]} 重复定义：${rel(p)}`, () => `${at(p, m.index)}，第一次在 ${defAt.get(m[1])}`);
    defAt.set(m[1], at(p, m.index));
    defs.set(m[1], m[2]);
  }
const byPrefix = {};
for (const id of defs.keys()) (byPrefix[id.slice(0, 3)] ??= []).push(+id.slice(4));
// A retired number stays in one line of its chapter, so that nobody uses it again. Other pages cite the control that replaces it.
const retired = new Map(chapters.flatMap(p => [...read(p).matchAll(/^> 停用的编号：.*$/gm)].flatMap(l => [...l[0].matchAll(/([A-Z]{3}-\d\d)（由 ([^）]+) 代替）/g)].map(m => [m[1], m[2].split('、')]))));
for (const p of chapters) for (const m of read(p).matchAll(/^.*停用的编号：.*$/gm)) expect(/^> 停用的编号：(?:[A-Z]{3}-\d\d（由 [A-Z]{3}-\d\d(?:、[A-Z]{3}-\d\d)* 代替）[；。]?)+$/.test(m[0]), `${rel(p)} 的停用编号读不出来`, () => at(p, m.index), '写成：> 停用的编号：XXX-NN（由 YYY-NN 代替）；XXX-NN（由 YYY-NN 代替）。');
const retiredAt = id => near(chapters.find(p => read(p).includes(`${id}（由 `)), `${id}（由 `);
for (const [id, to] of retired) { expect(!defs.has(id), `${id} 已经停用，不能再定义`, () => defAt.get(id)); for (const t of to) expect(defs.has(t), `${id} 由不存在的 ${t} 代替`, () => retiredAt(id)); }
for (const [k, v] of Object.entries(byPrefix)) {
  const n = [...v, ...[...retired.keys()].filter(id => id.startsWith(k)).map(id => +id.slice(4))];
  expect(Math.max(...n) === n.length, `${k} 编号不连续`, () => defAt.get(`${k}-${String(Math.max(...v)).padStart(2, '0')}`));
}
const risks = new Map();  // a risk number means one risk
for (const p of chapters) for (const m of read(p).matchAll(/^\| ((?:[A-Z]{2,3}-)+R?\d{1,2}) \|/gm)) if (!/^(UC|TH|K)/.test(m[1]) && !defs.has(m[1])) {
  expect(!risks.has(m[1]) || risks.get(m[1]) === p, `${m[1]} 在 ${rel(p)} 和 ${rel(risks.get(m[1]) ?? p)} 中含义不同`, () => at(p, m.index), '给其中一个风险换一个编号，并更新 layers.mjs');
  risks.set(m[1], p);
}
// Every control and every numbered risk belongs to one topic of the layered view, and every external risk is in a topic or out of scope for a stated reason
for (const e of layers([...defs.keys()], [...risks.keys()])) expect(false, e, () => near(join(HB, 'tools/layers.mjs'), e.match(/(?:控制|风险) ((?:[A-Z]{2,3}-)+R?\d+)/)?.[1], e.match(/主题 ([a-z]\w*)/)?.[1]), '在 handbook/tools/layers.mjs 中把编号归入一个主题；控制的编号写错时改成存在的编号');

// 2. The checklist in chapter 17 repeats every control with the same strength
about('在第 17 章的对应阶段加一行 - [ ] **XXX-NN**，或者删除多出的一行。文字、强度和统计由 node sync.mjs 填写');
const list = new Map([...audit.matchAll(/^- \[ \] \*\*([A-Z]{3}-\d{2})\*\*（(必须|应该)/gm)].map(m => [m[1], m[2]]));
same(defs.keys(), list.keys(), '控制定义与第 17 章清单', v => defAt.get(v) ?? near(pageOf('17'), `**${v}**`));
for (const [id, s] of defs) if (list.has(id)) expect(list.get(id) === s, `${id} 强度不一致：${s} / ${list.get(id)}`, () => near(pageOf('17'), `**${id}**`));

// 3. The totals in chapter 17
about('不要手工改数字，运行 node sync.mjs。增加前缀时，在第 17 章的统计表加一行');
const rows = [...audit.matchAll(/^\|.*`?([A-Z]{3})`?[^|]*\|\s*(\d+) \| (\d+) \| (\d+) \| (\d+) \| (\d+) \| (\d+) \| (\d+) \|$/gm)];
expect(rows.length === Object.keys(byPrefix).length, `第 17 章统计表有 ${rows.length} 行，前缀有 ${Object.keys(byPrefix).length} 个`, () => near(pageOf('17'), '| **合计**'));
const sum = Array(7).fill(0);
for (const [, k, ...n] of rows) {
  const v = n.map(Number), ids = [...defs].filter(([id]) => id.startsWith(k));
  v.forEach((x, i) => sum[i] += x);
  expect(v[0] + v[1] + v[2] + v[3] === v[6], `${k} 四类之和不等于总数`, () => near(pageOf('17'), `| ${k} |`));
  expect(v[6] === ids.length, `${k} 总数 ${v[6]}，实际 ${ids.length}`, () => near(pageOf('17'), `| ${k} |`));
  expect(v[4] === ids.filter(([, s]) => s === '必须').length, `${k} "必须"数量不一致`, () => near(pageOf('17'), `| ${k} |`));
}
const total = (audit.match(/^\| \*\*合计\*\*.*$/m)?.[0].match(/\d+/g) ?? []).map(Number);
expect(total.join() === sum.join(), `合计行 ${total} 与各行之和 ${sum} 不一致`, () => near(pageOf('17'), '| **合计**'));
for (const p of [pageOf('01'), join(HB, 'tools/shell-head.html')]) for (const m of need([...read(p).matchAll(/(\d{3}) 条控制/g)], 1, `${rel(p)} 中"NNN 条控制"的总数`, rel(p))) expect(+m[1] === defs.size, `${p === pageOf('01') ? '第 01 章' : rel(p)}写 ${m[1]} 条控制，实际 ${defs.size}`, () => at(p, m.index));

// 4. Every reference to a control, component or use case exists (UC-00 is the built-in alert for a broken audit chain)
about('改成存在的编号：控制查主责章节的定义行，其他编号查 handbook/tools/codes.mjs 写的来源。真的有新的编号体系时，先在 codes.mjs 登记');
const K = [...overview.matchAll(/^\| (K\d{2}) \| [^|]+ \| [^|]+ \| [^|]+ \| [^|]+ \|$/gm)].map(m => m[1]);
expect(new Set(K).size === K.length, '产品目录有重复的编号', () => near(pageOf('P00'), `| ${K.find((k, i) => K.indexOf(k) !== i)} |`));
const UC = [...ch('15').matchAll(/^\| (UC-\d{2}) \|/gm)].map(m => m[1]);
const industries = walk(join(HB, 'industries'), /.md$/);
const sources = [...industries, ...chapters, ...products, ...templates, join(HB, 'docs/WRITING-GUIDE.md'), ...walk(join(HB, 'interactive'), /\.html$/), ...walk(join(ROOT, 'docs'), /\.md$/), join(HB, 'README.md'),
  ...walk(join(ROOT, 'tools'), /\.(py|ya?ml|md)$/)];
const prefixes = Object.keys(byPrefix).join('|');
// The numbers of each system in codes.mjs, read from its source. A set that is empty would make every number of that system wrong, or hide that the source cannot be read
const first = (s, re) => new Set([...s.matchAll(re)].map(m => m[1]));
const IDS = { cases: new Set(['UC-00', ...UC]), risks: new Set(risks.keys()), threats: first(ch('01'), /^\| (TH-\d{2}) \|/gm), items: first(read(join(HB, 'interactive/maturity-assessment.html')), /^\s*\['([A-Z]{2}-\d{2})', /gm), lists: new Set(FRAMEWORKS.flatMap(f => f.items.map(([id]) => id))),
  components: new Set(K), maturity: first(audit, /^\| (ML\d) \|/gm), severity: first(ch('15'), /^\| (SEV\d) /gm) };
for (const x of [...DASHED, ...PLAIN]) if (x.ids) need(IDS[x.ids], 2, `${x.name}的编号（${x.source}）`, 'handbook/tools/codes.mjs', '来源的格式变了，读不出编号。改回原来的格式，或者更新 check.mjs 中的 IDS');
for (const x of DASHED) for (const k of x.prefixes) expect(!byPrefix[k], `前缀 ${k} 既是控制，又登记为${x.name}`, () => near(join(HB, 'tools/codes.mjs'), `'${k}'`), '给控制换一个前缀，或者从 codes.mjs 中删除');
for (const p of sources.concat(join(ROOT, 'README.md'))) {
  const s = read(p).replace(/^> 停用的编号：.*$/gm, blank).replace(/\bGHSA(-[0-9a-z]{4}){3}\b/g, blank);  // a whole advisory number can begin with two digits
  // Any prefix, so that a misspelled one is found too
  for (const m of s.matchAll(/(?<![A-Za-z-])([A-Z]{2,4})-\d{2}(?!\d)/g)) {
    if (defs.has(m[0])) continue;
    const x = systemOf(m[1]), close = Object.keys(byPrefix).filter(k => defs.has(k + m[0].slice(-3)) && [...k].filter((c, i) => c !== m[1][i]).length <= 1 && k.length === m[1].length);
    if (byPrefix[m[1]]) expect(false, `${rel(p)} 引用${retired.has(m[0]) ? `已停用的 ${m[0]}，请改为 ${retired.get(m[0]).join('、')}` : `不存在的控制 ${m[0]}`}`, () => at(p, m.index));
    else if (!x) expect(false, `${rel(p)} 引用 ${m[0]}，但前缀 ${m[1]} 不是控制，也没有在 codes.mjs 中登记${close.length ? `。是不是 ${close.map(k => k + m[0].slice(-3)).join(' 或 ')}` : ''}`, () => at(p, m.index));
    else if (x.ids) expect(IDS[x.ids].has(m[0]), `${rel(p)} 引用不存在的${x.name} ${m[0]}`, () => at(p, m.index));
  }
  for (const x of PLAIN) if (x.ids) for (const m of s.matchAll(x.shape)) expect(IDS[x.ids].has(m[0]), `${rel(p)} 引用不存在的${x.name} ${m[0]}`, () => at(p, m.index));
}

// 4.1 Research radar: fields, 7-day window, no duplicates, and every chapter, control and component it names exists
about('改 handbook/radar/items.json 中的这一条，格式见 handbook/tools/radar.mjs 的 validate()');
const news = loadRadar(HB), NEWS = join(HB, 'radar/items.json');
need(Array.isArray(news) ? news : [0], 1, '研究动态的条目', rel(NEWS), '条目被清空了。从 Git 恢复 handbook/radar/items.json');
for (const e of validateRadar(news, { chapters: new Set(chapters.map(p => p.match(/\/(\d\d)-[^/]+$/)[1])), controls: new Set(defs.keys()), components: new Set(K) })) expect(false, e, () => near(NEWS, `"${e.match(/items\.json ([^：]+)：/)?.[1]}"`));

// 5. Components: catalogue (P00), product pages, matrix in chapter 19, market table (P09) and the research report
about('每个组件在 P00 目录、P01–P06 的产品小节、第 19 章第 10 节、P09 和 docs/research/components.md 各有一处。补上缺少的一处，或者删除多出的一处');
const rowsOf = s => [...s.matchAll(/^\| (K\d{2}) /gm)].map(m => m[1]);
const sections = products.flatMap(p => read(p).split(/^(?=###? )/m).filter(s => /^### <a id="k\d\d">/.test(s)).map(s => [s.match(/<\/a>(K\d\d)/)[1], s, p]));
expect(sections.length === new Set(sections.map(s => s[0])).size, '有产品被介绍了两次', () => { const [k, , p] = sections.find((x, i) => sections.findIndex(y => y[0] === x[0]) !== i); return at(p, read(p).lastIndexOf(`<a id="${k.toLowerCase()}">`)); });
same(K, sections.map(s => s[0]), '产品目录与产品页', v => near(pageOf('P00'), `| ${v} |`));
same(K, rowsOf(ch('19')), '产品目录与第 19 章矩阵', v => near(pageOf('19'), `| ${v} `, '## 10. '));
same(K, rowsOf(read(products.find(p => p.includes('/P09-')))), '产品目录与 P09', v => near(pageOf('P09'), `| ${v} `, '| K01 '));
const advice = read(products.find(p => p.includes('/P09-'))).match(/^## 5\. [\s\S]*?(?=^## 6)/m)?.[0] ?? '';
for (const k of K) expect(advice.includes(k), `P09 第 5 节没有说明 ${k} 采购还是自研`, () => near(pageOf('P09'), '## 5. '));
same(K, rowsOf(read(join(ROOT, 'docs/research/components.md'))), '产品目录与调研报告', v => near(join(ROOT, 'docs/research/components.md'), `| ${v} `, '| K01 '));
{
  const counts = [...chapters, ...products, join(ROOT, 'README.md'), join(HB, 'README.md'), join(ROOT, 'tools/README.md'), join(HB, 'tools/shell-head.html')].flatMap(p => [...read(p).matchAll(/(?<!前 ?|第 ?|其中 ?)(\d\d) 个(?:组件|产品)/g)].map(m => [p, m]));
  for (const [p, m] of need(counts, 1, '写"NN 个组件"或"NN 个产品"的位置', 'README.md')) expect(+m[1] === K.length, `${rel(p)} 写 ${m[1]} 个组件，实际 ${K.length}`, () => at(p, m.index), '改成 P00 产品目录的行数');
}
about('命令写在 P00 第 3 节和各工具的 cli.py 中，两边要相同，写成"程序 子命令"。改完运行 node sync.mjs，tools/README.md 由它更新');
// Every command that the code registers is in P00, and the other way round
const { components, shared } = declared(overview), entries = shared.map(([c]) => c), cli = new Set([...components.flatMap(([, , cs]) => cs), ...entries]);
const { commands: inCli, unreadable, differing } = registered(TOOLS), tableAt = c => near(src(inCli.get(c).table), `"${c.split(' ')[1] ?? ''}": (`);
for (const u of unreadable) expect(false, `读不出命令表：${u}。每行写成 "子命令": ("模块", "K00 说明"),`, () => { const [f, code] = u.split('：'); return near(src(f.split(' ')[0]), code, 'COMMANDS = {'); });
for (const d of differing) expect(false, `命令表与代码不一致：${d}`, () => { const f = d.match(/\w+\/\w+\.py/)?.[0]; const own = d.match(/(?:packages|frameworks)\/[\w-]+\/pyproject\.toml/)?.[0]; return own ? near(join(TOOLS, own), '[project.scripts]', '[project]') : f && existsSync(src(f)) ? near(src(f), 'COMMANDS = {', 'def arguments(') : near(join(TOOLS, 'pyproject.toml'), 'dependencies = ['); }, '命令、模块、cli.py 的 COMMANDS 和 pyproject.toml 的入口写成一样');
for (const c of inCli.keys()) expect(cli.has(c), `命令 ${c} 已在 ${inCli.get(c).table} 中登记，但 P00 第 3 节没有写`, () => tableAt(c));
// Row by row, not only the two sets: a command that two components share, or that stands in the wrong row, leaves the sets equal
for (const [c, { components: ks }] of inCli) if (cli.has(c)) {
  const rows = components.filter(([, , cs]) => cs.includes(c)).map(([k]) => k);
  expect([...rows].sort().join() === [...ks].sort().join(), `命令 ${c} 在 P00 中属于 ${rows.join('、') || '公共入口'}，在 ${inCli.get(c).table} 中属于 ${ks.join('、') || '公共入口'}`, () => near(pageOf('P00'), `\`${c}\``), '改 P00 第 3 节的"命令"一栏，或者改 COMMANDS 中说明的组件编号');
}
for (const c of cli) expect(inCli.has(c), `P00 第 3 节写了命令 ${c}，但没有工具登记它`, () => near(pageOf('P00'), `\`${c}\``));
expect(components.length === K.length, 'P00 的产品目录有读不出命令的行', () => near(pageOf('P00'), ...K.filter(k => !components.some(c => c[0] === k)).map(k => `| ${k} |`)), '产品目录的每一行写成 | K01 | [名称](链接) | …… | `命令` |');
for (const [k, , cs] of components) expect(cs.length, `P00 没有写 ${k} 的命令`, () => near(pageOf('P00'), `| ${k} |`));
for (const c of entries) expect(!components.some(([, , cs]) => cs.includes(c)), `命令 ${c} 既是组件的命令，又是公共入口`, () => near(pageOf('P00'), `| \`${c}\` |`));
expect(new Set(entries).size === entries.length, 'P00 的公共入口有重复的命令', () => near(pageOf('P00'), `| \`${entries.find((c, i) => entries.indexOf(c) !== i)}\` |`));
// The old commands of `adss` stand only in tools/migration.json and in the section of tools/README.md that is made from it
about('改 tools/migration.json，再运行 node sync.mjs。左边是旧的名称或位置，右边是现在的');
const OLD = moved(TOOLS), TR = join(ROOT, 'tools/README.md'), oldAt = c => near(join(ROOT, MOVED), `"${c}": `);
need(OLD.commands, 40, '迁移表中的命令', MOVED), need(OLD.files, 80, '迁移表中的模块和文件', MOVED);
for (const [a, b] of OLD.commands) expect(inCli.has(b), `旧命令 adss ${a} 改为 ${b}，但没有工具登记它`, () => oldAt(a));
for (const [a, b] of OLD.actions) expect([...inCli.keys()].some(c => b.startsWith(`${c} `)), `旧命令 adss ${a} 改为 ${b}，但没有工具登记它`, () => oldAt(a));
for (const [a, b] of OLD.files) {
  expect(!existsSync(join(TOOLS, a)), `迁移表的旧位置 ${a} 还在`, () => oldAt(a));
  expect(existsSync(join(TOOLS, b)), `迁移表的新位置 ${b} 不存在`, () => oldAt(a));
}
for (const x of (() => { const s = read(join(ROOT, MOVED)); return [...s.matchAll(/^ {2}"([^"]+)": /gm)].map(m => m[1]).filter((k, i, all) => all.indexOf(k) !== i); })()) expect(false, `迁移表把 ${x} 写了两次`, () => oldAt(x));
about('改成新命令：对照 tools/README.md 的"从旧命令迁移"');
{
  // "由 adss … 生成" stands in files that older versions wrote, see tools/tests/contracts/stored_names.json
  const form = new RegExp(`(?<![\\w./:-]|由 )adss["'\\s,]+(${OLD.commands.map(([a]) => a).sort((x, y) => y.length - x.length).join('|')})(?![\\w-])|src/adss\\b|tools/src/`, 'g');
  for (const f of present.filter(f => /\.(md|ya?ml|json|toml|sh|html|css|js|mjs|py|txt|example)$|Dockerfile$/.test(f) && !/^(CLAUDE\.md$|handbook\/dist\/|handbook\/tools\/check\.|docs\/GOAL\.md$|tools\/(tests|samples)\/|tools\/migration\.json$|tools\/packages\/[\w-]+\/tests\/)/.test(f))) {
    const s = read(join(ROOT, f)), clean = f === 'tools/README.md' ? s.replace(/^## 从旧命令迁移\n[\s\S]*?(?=^## )/m, x => x.replace(/[^\n]/g, ' ')) : s;
    for (const m of clean.matchAll(form)) expect(false, `${f} 还写着旧的命令或路径：${m[0].replace(/\s+/g, ' ')}`, () => at(join(ROOT, f), m.index));
  }
}
const sectionAt = v => { const [k, c] = v.split(' '), x = sections.find(s => s[0] === k); if (!x) return ''; const from = read(x[2]).indexOf(x[1]), i = x[1].indexOf(`[${c}]`); return at(x[2], from + Math.max(i, 0)); };
// A product page and the solution chapters name the same controls for a product
about('改 P01–P06 的产品小节，再运行 node sync.mjs；章节中的表不要手工改');
const idsIn = s => [...s.matchAll(/(?<![A-Z-])[A-Z]{3}-\d{2}/g)].map(m => m[0]);
const fromPages = sections.flatMap(([k, s]) => idsIn((s.match(/^\| (?:完全|部分)做到的控制 \|.*$/gm) ?? []).join('\n').replace(/\]\([^)]+\)/g, '')).map(c => `${k} ${c}`));
const fromChapters = chapters.flatMap(p => [...(read(p).match(/^### 4\.\d+ 落实控制的产品\n[\s\S]*?(?=^## )/m)?.[0] ?? '').matchAll(/^\| \[(K\d\d) .*$/gm)]
  .flatMap(m => idsIn(m[0]).map(c => `${m[1]} ${c}`)));
same(fromPages, fromChapters, '产品页与方案章节的"落实控制的产品"', sectionAt);
// Every control under 完全做到的控制 names the tests that fail when the function is taken out: tools/tests/claims.json, component → control → ["packages/<tool>/tests/file.py::test_name", …]
about('在 tools/tests/claims.json 的这个组件和控制下写"从 tools/ 算起的路径::测试名"。没有去掉功能就会失败的测试时，把控制移到"部分做到的控制"');
const GUARDS = join(ROOT, 'tools/tests/claims.json'), guards = JSON.parse(read(GUARDS)), guardAt = (k, c) => { const s = read(GUARDS); return at(GUARDS, Math.max(s.indexOf(`"${c}"`, s.indexOf(`"${k}"`)), 0)); };
same(sections.flatMap(([k, s]) => idsIn((s.match(/^\| 完全做到的控制 \|.*$/m)?.[0] ?? '').replace(/\]\([^)]+\)/g, '')).map(c => `${k} ${c}`)),
  Object.entries(guards).flatMap(([k, cs]) => Object.keys(cs).map(c => `${k} ${c}`)), '产品页的"完全做到的控制"与守卫测试的登记（tools/tests/claims.json）', sectionAt);
for (const [k, cs] of Object.entries(guards)) for (const [c, tests] of Object.entries(cs)) {
  expect(tests.length, `${k} ${c} 没有点名守卫测试（tools/tests/claims.json）`, () => guardAt(k, c));
  for (const t of tests) {
    const [file, name] = t.split('::'), p = join(TOOLS, file);
    expect(existsSync(p) && new RegExp(`^(?:async )?def ${name}\\(`, 'm').test(read(p)), `${k} ${c} 的守卫测试不存在：${t}`, () => near(join(ROOT, 'tools/tests/claims.json'), t));
  }
}

// 6. Use cases: chapter 15 and the detection rules
about('检测用例成对添加：第 15 章 5.3 节的表和 tools/packages/incident-response/src/incident_response/resources/event_detection_rules.yaml 各一处');
same(UC, [...read(join(ROOT, 'tools/packages/incident-response/src/incident_response/resources/event_detection_rules.yaml')).matchAll(/\bid: (UC-\d{2})/g)].map(m => m[1]), '第 15 章与检测规则', v => UC.includes(v) ? near(pageOf('15'), `| ${v} |`) : near(join(ROOT, 'tools/packages/incident-response/src/incident_response/resources/event_detection_rules.yaml'), `id: ${v}`));

// 7. Maturity tool. The page's own list is read, so that a check item which this pattern misses is found
const MATURITY = join(HB, 'interactive/maturity-assessment.html'), mat = read(MATURITY);
about('改 handbook/interactive/maturity-assessment.html。检查项写在 ITEMS 中，每项一行；删掉检查项时，确认每个控制前缀仍然有一项');
const items = [...mat.matchAll(/^\s*\['([A-Z]{2}-\d{2})', '([A-Z]{2})', [234], '/gm)];
const maturity = runInNewContext(mat.slice(mat.indexOf('var DOMAINS ='), mat.indexOf('</script>', mat.indexOf('var DOMAINS ='))) + '\n({ DOMAINS, ITEMS, KEYS, levelOf, topGaps, summaryText, sampleAnswers })');
{
  const lineOf = v => near(MATURITY, `['${v}'`, `'${v}'`, 'var ITEMS =');
  same(items.map(m => m[1]), maturity.ITEMS.map(i => i.id), '成熟度自评：能读出的检查项与页面的 ITEMS', lineOf);
  expect(new Set(maturity.ITEMS.map(i => i.id)).size === maturity.ITEMS.length, '成熟度自评有重复的检查项编号', () => near(MATURITY, 'var ITEMS ='));
  same(maturity.DOMAINS.map(d => d.id), maturity.ITEMS.map(i => i.dom), '成熟度自评的域与检查项所在的域', lineOf);
  // The source of what has to be asked: every control prefix has at least one item, in the domain that names the prefix
  same(Object.keys(byPrefix).map(k => `${maturity.DOMAINS.find(d => d.pre.split(' / ').includes(k))?.id ?? '没有域'} ${k}`), maturity.ITEMS.map(i => `${i.dom} ${i.pre.slice(0, 3)}`), '控制前缀与成熟度自评的检查项', v => lineOf(v.split(' ')[1]));
}
for (const m of need([...mat.matchAll(/(\d+) 个可验证的检查项/g)], 1, '自评工具写"N 个可验证的检查项"的位置', rel(MATURITY))) expect(+m[1] === items.length, `自评工具写 ${m[1]} 项，实际 ${items.length}`, () => at(MATURITY, m.index));
for (const m of need([...mat.matchAll(/在 (\d+) 个域/g)], 1, '自评工具写"在 N 个域"的位置', rel(MATURITY))) expect(+m[1] === new Set(items.map(x => x[2])).size, '自评工具的域数量不一致', () => at(MATURITY, m.index));

// 29. Key controls (chapter 17, section 4.3): one missing key control keeps the level at ML1, and no other score can make up for it. The page's own functions are run
about('关键项由第 18 章 2.2 节的标记决定，改完运行 node sync.mjs；等级和缺口的算法在 maturity-assessment.html 的 levelOf()、valueOf() 和 topGaps()');
{
  const m = maturity, fn = n => () => near(MATURITY, `function ${n}(`);
  const all = v => Object.fromEntries(m.ITEMS.map(i => [i.id, v])), itemOf = c => m.ITEMS.filter(i => i.pre === c), key = m.KEYS.map(([c]) => c);
  expect(key.includes('GOV-01') && key.length >= 3 && key.length <= 10, `关键项应该是少数几条，并且包括资产清单（GOV-01）：${key.join('、') || '没有'}`, () => near(pageOf('18'), '**关键项**'));
  expect(m.levelOf(all(1)).level === 4, '成熟度自评：全部已实施时应该是 ML4', fn('levelOf'));
  for (const [c, group] of m.KEYS) {
    const its = itemOf(c), it = its[0], scope = m.ITEMS.filter(i => key.includes(i.pre) && i.pre.slice(0, 3) === c.slice(0, 3));
    if (!it || its.some(i => i.lv !== 2)) { expect(false, `成熟度自评：关键项 ${c} 要有 ML2 的检查项，第四栏写 ${c}`, () => near(MATURITY, `'${c}'`, 'var ITEMS =')); continue; }
    for (const it of its) for (const v of [0, 0.5, undefined]) { const r = m.levelOf({ ...all(1), [it.id]: v }); expect(r.level === 1, `成熟度自评：缺少关键项 ${c}（${it.id}），其他全部已实施，得到 ML${r.level}，应该不高于 ML1`, fn('levelOf')); }
    const none = { ...all(1), ...Object.fromEntries(scope.map(i => [i.id, 'na'])) }, skip = m.levelOf(none).level;
    // "No agent" is one fact: one item that says so while another one of the same scope is answered is an unanswered item
    if (scope.length > 1) for (const it of its) for (const [ans, how] of [[{ ...all(1), [it.id]: 'na' }, '只有它选'], [{ ...none, [it.id]: 1 }, '同类的其他项选']]) expect(m.levelOf(ans).level === 1, `成熟度自评：${it.id}（${c}）与同类的关键项适用性不一致（${how}"不适用"），得到 ML${m.levelOf(ans).level}，应该不高于 ML1`, fn('skipped'));
    expect(group === '甲' ? skip === 1 : skip === 4, `成熟度自评：关键项 ${c} 选"不适用"时得到 ML${skip}`, fn('canSkip'));
    expect(m.topGaps({ ...all(0), ...Object.fromEntries(key.filter(k => k !== c).flatMap(itemOf).map(i => [i.id, 1])) }, 1)[0]?.it.pre === c, `成熟度自评：没有做到的关键项 ${c} 没有排在优先缺口的第一位`, fn('topGaps'));
  }
  // The matrix decides every cell of trust level and operation level. An item about one of them asks for a part of AGT-08, so it cannot be made up for by others
  const cells = m.ITEMS.filter(i => /\bT\d|\bR[23]\b/.test(i.text));
  for (const i of cells) expect(i.pre === 'AGT-08', `成熟度自评：${i.id} 问的是 T × R 矩阵的一部分，第四栏要写 AGT-08，不能写 ${i.pre}`, () => near(MATURITY, `'${i.id}'`));
  for (const [name, asks] of [['R3 的确认', /R3 操作/], ['全部工具调用经过网关', /所有 Agent 工具调用/], ['T4 内容不能触发 R2', /T4.*R2/]]) expect(cells.some(i => asks.test(i.text)), `成熟度自评：关键项 AGT-08 没有问"${name}"`, () => near(MATURITY, "'AGT-08'", 'var ITEMS ='));
  const plain = m.ITEMS.find(i => !key.includes(i.pre));
  if (plain) {
    const one = { ...all(1), [plain.id]: 0 };
    expect(m.levelOf(one).level === 4 && m.levelOf({ ...one, [plain.id]: 'na' }).level === 4, `成熟度自评：普通项 ${plain.id} 没有做到时，不应该封顶`, fn('levelOf'));
  }
  expect(m.levelOf(m.sampleAnswers()).level === 2, '成熟度自评：示例是"典型 ML2 企业"，但算出的等级不是 ML2', fn('sampleAnswers'));
}

// 8. Relative links
about('改成存在的文件或产品锚点，路径从这一页所在的目录算起');
for (const p of sources.concat(join(ROOT, 'README.md')).filter(p => p.endsWith('.md'))) {
  const s = read(p).replace(/^(`{3,})[\s\S]*?^\1/gm, blank).replace(/`[^`\n]*`/g, blank);
  for (const m of s.matchAll(/\]\((?!https?:|#|mailto:)([^)#\s]+)/g))
    expect(existsSync(resolve(dirname(p), decodeURIComponent(m[1]))), `${rel(p)} 链接失效：${m[1]}`, () => at(p, m.index));
  for (const m of s.matchAll(/\]\(([^)#\s:]*)#(k\d\d)\)/g))
    expect(read(m[1] ? resolve(dirname(p), m[1]) : p).includes(`<a id="${m[2]}">`), `${rel(p)} 的产品链接失效：${m[0]}`, () => at(p, m.index));
}

// 9. References by number: 第 NN 章 exists, and a bare 第 N.N 节 is a heading of the same file
about('改成存在的章和节。节号以目标章的标题为准');
const heads = s => new Set([...s.matchAll(/^#{2,4} (\d+(?:\.\d+)*)\.? /gm)].map(m => m[1]));
for (const p of [...industries, ...chapters, ...products, ...templates, join(HB, 'README.md'), join(HB, 'docs/WRITING-GUIDE.md')]) {
  const s = read(p), own = heads(s);
  for (const m of s.matchAll(/第 (\d\d) 章(?:第 (\d+(?:\.\d+)*) 节)?/g)) {
    const t = chapters.find(q => q.includes(`/${m[1]}-`));
    expect(t, `${rel(p)} 引用不存在的第 ${m[1]} 章`, () => at(p, m.index));
    if (t && m[2]) expect(heads(read(t)).has(m[2]), `${rel(p)}：第 ${m[1]} 章没有第 ${m[2]} 节`, () => at(p, m.index));
  }
  for (const m of s.matchAll(/(.{0,12})第 (\d+(?:\.\d+)+) 节/g)) if (!/[章)》P\d]\s?(的)?\s?$/.test(m[1])) expect(own.has(m[2]), `${rel(p)} 没有第 ${m[2]} 节：${m[0]}`, () => at(p, m.index));
}

// 10. The same rule in text, tool and code
about('来源是第 07 章 4.0 节的决策矩阵。让 trust_risk_matrix.py 和 trust-risk-matrix.html 与它相同');
const word = { 放行: 'allow', 记录后放行: 'allow_log', 人工确认: 'needs_approval', 拒绝: 'deny' };
const GATE = src('security_policies/trust_risk_matrix.py'), PAGE = join(HB, 'interactive/trust-risk-matrix.html');
const matrix = [...ch('07').matchAll(/^\| \*\*(T\d)\*\* [^|]+\|(.+)\|$/gm)].map(m => m[2].split('|').map(c => word[c.replace(/\*/g, '').trim()]));
const inCode = read(GATE).match(/^MATRIX[\s\S]*?^[}\])]/m)?.[0] ?? '', words = s => [...s.matchAll(/\b(allow_log|allow|needs_approval|deny)\b/gi)].map(m => m[1].toLowerCase());
expect(matrix.length === 5 && matrix.flat().every(Boolean), '第 07 章的决策矩阵无法读取', () => near(pageOf('07'), '| **T0**', '### 4.0'), '矩阵要有 T0 至 T4 五行，每行写成 | **T0** 名称 | 四个结论 |');
// 28. The smallest configuration (section 6.1) opens fewer operations. It never decides less strictly than the matrix, and an open cell is the same
{
  const min = [...(ch('07').match(/^### 6\.1 [\s\S]*?(?=^### )/m)?.[0] ?? '').matchAll(/^\| (T[0-4]) \| ([^|]+) \| ([^|]+) \| ([^|]+) \| ([^|]+) \|$/gm)].map(m => m.slice(1).map(x => x.trim()));
  same(['T0', 'T1', 'T2', 'T3', 'T4'], min.map(r => r[0]), '第 07 章最小配置表的触发来源', () => near(pageOf('07'), '### 6.1 '));
  const CN = { allow: '放行', allow_log: '记录后放行', needs_approval: '人工确认', deny: '拒绝' }, full = (t, r) => CN[matrix[+t[1]]?.[r]];
  for (const [t, ...row] of min) row.forEach((x, r) => expect(x === '不开放' || x === full(t, r), `第 07 章 6.1 节的最小配置：${t} × R${r} 写"${x}"，4.0.2 节的矩阵是"${full(t, r)}"。只能与矩阵相同，或者写"不开放"`, () => near(pageOf('07'), `| ${t} | ${row.join(' | ')} |`)));
  for (const p of chapters) for (const m of read(p).matchAll(/两条硬规则/g)) expect(false, `${rel(p)} 写了"${m[0]}"：T2、T3 触发的 R2 和 T4 触发的 R1 也要人工确认。缩小开放的操作，不缩小规则（第 07 章 6.1 节）`, () => at(p, m.index));
}
expect(words(inCode).join() === matrix.flat().join(), `trust_risk_matrix.py 的矩阵与第 07 章不同：${words(inCode)}`, () => near(GATE, 'MATRIX'));
const tool = read(join(HB, 'interactive/trust-risk-matrix.html'));
const inTool = [...(tool.match(/var MATRIX = \[[\s\S]*?\];/)?.[0] ?? '').matchAll(/'([^']+)'/g)].map(m => word[m[1]]);
expect(inTool.join() === matrix.flat().join(), `决策矩阵工具与第 07 章不同：${inTool}`, () => near(PAGE, 'var MATRIX'));
// The page decides as chapter 07 says for every trust level, base risk, tainted session and amount over the limit: first raise R, then read the matrix.
// tools/packages/tool-gateway/tests/test_handoffs.py runs call_gateway.py over the same combinations
{
  const js = [/^  var DEC = .*$/m, /^  var MATRIX = \[[\s\S]*?\];/m, /^  function decide\([\s\S]*?^  \}/m].map(r => tool.match(r)?.[0]), name = a => Object.keys(word).find(k => word[k] === a);
  expect(js.every(Boolean), '决策矩阵工具的 decide() 无法读取', () => near(PAGE, 'function decide(', 'DEC ='));
  if (js.every(Boolean)) {
    const decide = runInNewContext(js.join('\n') + '\ndecide'), wrong = [];
    for (let t = 0; t < 5; t++) for (let r = 0; r < 4; r++) for (const taint of [false, true]) for (const over of [false, true]) {
      const want = matrix[taint ? 4 : t]?.[over ? 3 : r], got = word[decide(t, r, taint, over, false).fin], how = `T${t} × R${r}${taint ? '，会话已污染' : ''}${over ? '，单次参数超限' : ''}`;
      if (got !== want) wrong.push(`${how}：页面是 ${name(got)}，第 07 章是 ${name(want)}`);
      expect(decide(t, r, taint, over, true).fin === '拒绝', `决策矩阵工具在累计额度用完时没有拒绝：${how}`, () => near(PAGE, 'function decide('));
    }
    expect(!wrong.length, `决策矩阵工具与第 07 章 4.0 节不同，共 ${wrong.length} 种组合：${wrong.join('；')}`, () => near(PAGE, 'function decide('));
  }
}
const tiers = [...ch('01').matchAll(/^\| (T\d) \| ([^|]+) \| ([^|]+) \| [^|]+ \|$/gm)];
expect(tiers.length === 5, '第 01 章的信任等级表无法读取', () => near(pageOf('01'), '### 4.2 '));
for (const [, k, n, ex] of tiers) expect(tool.includes(`k: '${k}', n: '${n}', ex: '${ex}'`), `决策矩阵工具的 ${k} 与第 01 章不同`, () => near(PAGE, `k: '${k}'`));
about('改 handbook/interactive/financial-review.html 的 /* rules */ 部分；八个域来自 I01 的表，由 node sync.mjs 写入');
const FINANCE = join(HB, 'interactive/financial-review.html'), financial = read(FINANCE), inFinance = t => () => near(FINANCE, t);
const finance = runInNewContext(financial.split('/* rules */')[1] + '\n({assess, domains, scopeOf, current, decided, noted})');
expect(finance.domains.length === 8, '金融八域缺项', inFinance('/* sync:finance */'));
const verified = Array(8).fill('pass'), ready = {risk:true, kill:true, split:true, licensed:true};
const act = (f, s, k) => finance.assess(f, s).actions.find(a => a.key === k)?.decision;
expect(finance.assess({trade:true,auto:true,...ready}, verified).decision === '拒绝执行', '无人实盘不得放行', inFinance('assess'));
expect(finance.assess({pay:true,...ready}, []).decision === '仅隔离模拟', '缺证据不得放行', inFinance('assess'));
expect(finance.assess({pay:true}, verified).decision === '拒绝执行', '无风控、不能停用的付费不得放行', inFinance('assess'));
expect(finance.assess({trade:true,risk:true,kill:true,split:true}, verified).decision === '仅隔离模拟', '资格未确认不得提交执行评审', inFinance('assess'));
expect(finance.assess({}, verified).decision === '可提交只读评审', '只读评审错误', inFinance('assess'));
expect(finance.assess({trade:true,...ready}, verified).decision === '可提交执行评审', '实盘评审错误', inFinance('assess'));
const orderFail = verified.map((s, i) => i === 4 ? 'fail' : s);
expect(act({trade:true,...ready}, orderFail, 'trade') === '拒绝执行' && act({trade:true,...ready}, orderFail, 'query') === '可提交只读评审', '金融评估没有按动作分别判定', inFinance('assess'));
expect(act({trade:true,risk:true,kill:true,licensed:true}, verified, 'query') === '仅隔离模拟', '读写未隔离时查询不能单独申请', inFinance('assess'));
expect(act({wallet:true,...ready}, verified.map((s, i) => i === 5 ? 'pending' : s), 'wallet') === '仅隔离模拟', '签名域待验证时不得提交', inFinance('assess'));
expect(finance.assess({wallet:true,...ready}, verified).bans.some(b => b.includes('授权范围')), '钱包画像缺少禁止项', inFinance('assess'));
for (const c of need(finance.assess({trade:true,leverage:true,transfer:true,wallet:true,pay:true,payout:true,...ready}, verified).controls, 1, '金融评估列出的控制', inFinance('controls'))) expect(defs.has(c), `金融评估引用了不存在的控制 ${c}`, inFinance(c));
// A pass counts for the scope in which it was confirmed. Another version, environment or set of permissions asks again and keeps the old evidence
{
  const { scopeOf, current, decided, noted } = finance, base = {project:'FIN', version:'V1', env:'测试', perms:'账户 A', vendor:'企业自建', audience:'企业内部员工', trade:true}, v1 = scopeOf(base);
  const item = decided(noted({state:'pending', evidence:'', scope:''}, 'V1-E0', v1), 'pass', v1);
  expect(current(item, v1) === 'pass' && item.evidence === 'V1-E0', '金融评估：有证据的通过项没有计为通过', inFinance('scopeOf'));
  for (const [k, v] of Object.entries({project:'FIN2', version:'V2', env:'目标环境', perms:'账户 B', vendor:'交易所托管', audience:'公众个人用户', trade:false, pay:true, risk:true}))
    expect(current(item, scopeOf({...base, [k]: v})) === 'recheck', `金融评估：${k} 变化后，旧的通过项仍然计为通过`, inFinance('scopeOf'));
  const v2 = scopeOf({...base, version:'V2'});
  expect(scopeOf({...base, note:'改一个字'}) === v1, '金融评估：备注不应该改变验收范围', inFinance('scopeOf'));
  expect(current(decided(item, 'pass', v2), v2) === 'pass' && current(noted(item, 'V2-E0', v2), v2) === 'recheck' && current(noted(item, 'V2-E0', v2), v1) === 'recheck', '金融评估：只有人重新选择结论才算重新确认', inFinance('scopeOf'));
  expect(current({...item, evidence:' '}, v1) === 'pending' && current(decided(item, 'fail', v1), v2) === 'fail', '金融评估：没有证据的通过项或失败项的状态错误', inFinance('scopeOf'));
  const old = finance.assess({}, verified.map(() => 'recheck'));
  expect(old.decision === '仅隔离模拟' && old.gaps.filter(g => g.includes('验收范围已变化')).length === 4, '金融评估：待重新确认的项目仍然显示可提交', inFinance('assess'));
}
about('改 handbook/interactive/scenario-scoping.html 的 classify()、pickControls()、facts 或 rule()；控制清单由 node sync.mjs 写入');
const SCOPING = join(HB, 'interactive/scenario-scoping.html'), scoping = read(SCOPING), inScoping = (...t) => () => near(SCOPING, ...t);
for (const k of Object.keys(byPrefix)) expect(scoping.includes(`add('${k}'`) || new RegExp(`'\\d\\d': \\['${k}'`).test(scoping), `定级工具从不选出 ${k}`, inScoping('function pickControls('));
{
  // Every row of the three stages, so that a row in another form is not left out without a word
  const tasks = (ch('18').match(/^## 3[\s\S]*?(?=^## 4)/m)?.[0] ?? '').split('\n').filter(l => l.startsWith('|') && !/^\|[-| :]+\|$/.test(l) && !l.startsWith('| 任务 |')).map(l => [l, l.split('|').slice(1, -1).map(x => x.trim())]);
  for (const [l, cells] of need(tasks, 1, '第 18 章第 3 节的任务', () => near(pageOf('18'), '\n## 3', '## 3. '), '任务表的每一行写成 | 任务 | 产出物 | 主责 | 对应控制 |')) expect(cells.length === 4 && /[A-Z]{3}-\d\d|全部/.test(cells[3]), `第 18 章的任务没有写控制编号：${l.slice(0, 60)}`, () => near(pageOf('18'), l), '在最后一栏"对应控制"写控制编号');
}
const plan = ch('18'), baseline = [...plan.matchAll(/^\| ([A-Z]{3}-\d\d) \|[^|\n]*\|$/gm)].map(m => m[1]);
expect(baseline.length > 30 && new Set(baseline).size === baseline.length, '第 18 章的基线表无法读取，或者有重复', () => near(pageOf('18'), `| ${baseline.find((c, i) => baseline.indexOf(c) !== i)} |`, '### 2.2 '), '基线表的每一行写成 | XXX-NN | 文字 |，每个编号只写一次');
const probes = [...ch('17').matchAll(/^\| `([A-Z]{3}-\d\d)` \| .+ \| .+ \|$/gm)].map(m => m[1]);
expect(probes.length === baseline.length && baseline.every(id => probes.includes(id)), '基线验收样例与基线不一致', () => near(pageOf('17'), ...[...probes.filter(c => !baseline.includes(c)).map(c => `| \`${c}\` |`), '| `GOV-01` |']), `让第 17 章的验收样例与第 18 章 2.2 节的基线相同。不同的编号：${[...baseline.filter(c => !probes.includes(c)), ...probes.filter(c => !baseline.includes(c))].join('、') || '有重复的行'}`);
// Run the page's own selection rules without DOM or clipboard access.
const select = runInNewContext(scoping.slice(scoping.indexOf('var CH ='), scoping.indexOf('var form =')) +
  scoping.slice(scoping.indexOf('function classify('), scoping.indexOf('function steps(')) + `
  f => { const {lv} = classify(f); return listControls(f, lv, pickControls(f, lv)).map(c => c.id); }`);
// The same facts give the same level here, in K24 and in K01 (tools/tests/integration/test_handoffs.py reads the same samples)
{
  const classify = runInNewContext(scoping.slice(scoping.indexOf('function classify('), scoping.indexOf('function pickControls(')) + '\nclassify');
  const samples = JSON.parse(read(join(ROOT, 'tools/tests/scoping_samples.json')));
  same(['S1', 'S2', 'S3'], samples.map(s => s.level), '定级样本的等级', () => near(join(ROOT, 'tools/tests/scoping_samples.json'), '"level"'));
  // The page has no "unknown": the reader is told to take the riskier answer. `reasons` names the facts whose no has a reason
  for (const { name, level, facts: x, reasons } of samples) {
    const lv = 'S' + classify({ data: [+x.max_data_level[1]], risk: +x.risk[1], exp: { internal: 'emp', partner: 'partner' }[x.exposure] ?? 'public', use: x.affects_people_or_money ? 'impact' : x.in_business_process === 'no' ? 'personal' : 'flow', why: Object.fromEntries(reasons.map(k => [k, 'q'])) }).lv;
    expect(lv === level, `定级工具把样本"${name}"定为 ${lv}，K24 和 K01 是 ${level}`, () => near(join(ROOT, 'tools/tests/scoping_samples.json'), `"${name}"`));
  }
}
const why = { exposure: 'q', affects_people_or_money: 'q', in_business_process: 'q' };
function candidates(scen, d, t4 = false) {
  return select({scen, data:[d], maxD:d, risk:0, exp:'emp', use:'personal', t4, why});
}
for (const d of [2, 3, 4]) {
  const rag = candidates(['06'], d, true);
  expect(!rag.some(id => id.startsWith('AGT-')), '只读 RAG 混入 Agent 控制', inScoping('function pickControls('));
  expect(rag.includes('MDL-05') === (d >= 3), '模型版本评估范围错误', inScoping('function pickControls('));
  const combined = candidates(['05','06','07'], d);
  expect(['DEV-02','APP-05','AGT-07'].every(id => combined.includes(id)) && new Set(combined).size === combined.length, '组合场景漏选或重复', inScoping('function pickControls('));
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
  expect(rows.length === defs.size && new Set(rows.map(x=>x.id)).size === defs.size && rows.every(x=>x.reason && x.evidence), '全量台账缺项：'+key, inScoping('function ledger('));
  expect(rows.find(x=>x.id===yes).active && !rows.find(x=>x.id===no).active, '样板范围错误：'+key, inScoping('function ledger('));
}
for (const value of ['yes','no','unknown']) {
  const row = inspectScope('B',{tenant:value}).find(x=>x.id==='APP-13');
  expect(row.active === (value !== 'no') && row.reason.includes({yes:'是',no:'否',unknown:'待确认'}[value]), '多租户判断错误：'+value, inScoping('function ledger('));
}
// AGT-17 depends on the whole task, not on the number of Agents: one Agent with several tools is enough
for (const [name, combined, multi, want] of [['单工具的独立任务','no','no',false],['单 Agent 多工具的组合任务','yes','no',true],['多 Agent 协作','no','yes',true],['是否有组合任务待确认','unknown','no',true]]) {
  const row = inspectScope('C', { combined, multi }).find(x => x.id === 'AGT-17');
  expect(row.active === want, `定级工具：${name}${want ? '没有选出' : '误选了'} AGT-17（${row.reason}）`, inScoping('function ledger('));
}
// A technical fact makes its 必须 controls necessary in S1 too (chapter 01, section 5): the reason for them is not the business impact
{
  const s1 = { scen: ['07'], data: [2], maxD: 2, risk: 0, exp: 'emp', use: 'personal', t4: false, plug: false, ext: false, gateway: 'no', combined: 'no', pii: 'no', why };
  const active = changes => inspectScope('B', { ...s1, rag: 'no', ...changes }).filter(x => x.active);
  expect(active({}).length > 0 && active({}).every(x => x.base), '定级工具：没有特殊技术的 S1 场景，应该只有基线控制', inScoping('function ledger('));
  for (const [name, changes, id] of [['本地 stdio MCP', { local: 'yes' }, 'AGT-18'], ['本地 stdio MCP', { local: 'yes' }, 'AGT-04'], ['远程 MCP', { remote: 'yes' }, 'AGT-05'], ['读取 T4 的自建 Agent', { t4: true }, 'APP-07'],
    ['写入会话记忆', { scen: ['06'], memory: 'yes' }, 'APP-14'], ['第三方插件', { plug: true }, 'SCM-11'], ['执行代码', { code: 'yes' }, 'CLD-14'], ['是否使用本地 MCP 待确认', { local: 'unknown' }, 'AGT-18']])
    expect(active(changes).some(x => x.id === id), `定级工具：S1 + ${name}没有选出 ${id}`, inScoping('function ledger('));
  expect(!active({ scen: ['04'], t4: true }).some(x => x.id === 'APP-07'), '定级工具：员工用批准的助手读网页，误选了 APP-07', inScoping('function ledger('));
  const { facts, asked } = runInNewContext(scoping.slice(scoping.indexOf('const facts ='), scoping.indexOf('const answers =')) + '\n({ facts, asked: Object.values(facts).map(([label]) => label) })');
  for (const [label, ids] of Object.values(facts)) for (const id of ids.split(' ')) expect(defs.has(id), `定级工具的条件"${label}"引用了不存在的控制 ${id}`, inScoping(id));
  // T01 asks for the same facts, by the same names
  const form = templates.map(read).find(s => s.startsWith('# T01'))?.match(/\*\*技术事实触发的必须控制[\s\S]*?(?=\n\*\*)/)?.[0] ?? '';
  same([...asked, '使用第三方插件', '自建的应用或 Agent 读取 T4'], [...form.matchAll(/- \[ \] ([^\n　]+)/g)].map(m => m[1].trim()), '定级工具的控制适用条件与 T01 第 14 部分', v => v && scoping.includes(v) ? near(SCOPING, v) : near(pageOf('T01'), v, '技术事实触发的必须控制'), '让定级工具的 facts 与 T01 第 14 部分用相同的名称');
}
about('改第 18 章：基线只收"必须"的控制，每条在第 3 节的一个任务中写出编号');
for (const id of baseline) {
  expect(defs.get(id) === '必须', `基线控制 ${id} 不是"必须"`, () => near(pageOf('18'), `| ${id} |`));
  expect(plan.slice(plan.indexOf('\n## 3')).includes(id), `基线控制 ${id} 没有安排时间（第 18 章第 3 节）`, () => near(pageOf('18'), `| ${id} |`));
}
// Each root cause is removed by controls that are 必须, and at least one of them is in the baseline
about('改 handbook/tools/layers.mjs 的 ROOTS，或者把其中一条根本的办法放进第 18 章的基线');
for (const r of ROOTS) {
  for (const c of r.cuts) expect(defs.get(c) === '必须', `根因 ${r.n} 的根本办法 ${c} 不是"必须"`, () => near(join(HB, 'tools/layers.mjs'), r.name));
  expect(r.cuts.some(c => baseline.includes(c)), `根因 ${r.n} ${r.name} 的根本办法都不在第 18 章的基线中`, () => near(join(HB, 'tools/layers.mjs'), r.name));
}
// Sources age: a warning, so that an old commit still passes
for (const p of [...chapters, ...products]) for (const m of read(p).matchAll(/下次核对：(\d{4}) 年 (\d+) 月/g)) if (new Date(+m[1], +m[2]) < new Date()) console.warn(`提醒：${rel(p)} 的来源应在 ${m[1]} 年 ${m[2]} 月核对`);

// 11. Derived tables and link titles are up to date
about('不要改这个文件中派生的部分。先改来源（项目规则第 1 节的表），再运行 node sync.mjs');
{
  let old = []; try { old = stale(); } catch (e) { expect(false, `sync.mjs 不能派生：${e.message}`, '', '先改这里写出的来源，再运行 node sync.mjs'); }
  for (const { file, line } of old) expect(false, `${file} 的派生内容过期，请运行 node sync.mjs`, `${file}:${line}`);
}

// 12. Every picture is what figures.mjs draws, and a page shows it
about('不要手工改 SVG。改 handbook/tools/figures.mjs 或 objects.mjs，再运行 node figures.mjs；没有页面使用的图从 figures.mjs 中删除');
const inFigures = f => near(join(HB, 'tools/figures.mjs'), `'${f}'`, f.replace('.svg', ''), 'export ');
const drawn = draw(), pages = [join(HB, 'README.md'), ...chapters, ...products, ...templates].map(read).join('\n');
same(Object.keys(drawn), readdirSync(join(HB, 'figures')), 'figures.mjs 与 handbook/figures', inFigures);
for (const [f, svg] of Object.entries(drawn)) {
  expect(existsSync(join(HB, 'figures', f)) && read(join(HB, 'figures', f)) === svg, `figures/${f} 不是由 figures.mjs 画的，请运行 node figures.mjs`, () => inFigures(f));
  expect(pages.includes(`figures/${f})`), `figures/${f} 没有页面使用`, () => inFigures(f));
}

// A colour outside MMD_VAR would stay the same in the dark theme
const themed = new Set([...read(join(HB, 'tools/shell-tail.html')).match(/const MMD_VAR = \{[\s\S]*?\n\};/)[0].matchAll(/'(#[0-9a-f]{6})'/g)].map(m => m[1]));
for (const p of [join(HB, 'README.md'), ...chapters, ...products, ...templates]) for (const [block] of read(p).matchAll(/^```mermaid\n[\s\S]*?^```/gm))
  for (const [, c] of block.matchAll(/(?:fill|stroke|color):([^,;\s]+)/g)) expect(c === 'none' || themed.has(c.toLowerCase()), `${rel(p)} 的 Mermaid 图用了不跟随主题的颜色 ${c}`, () => near(p, `:${c}`), '改用 shell-tail.html 的 MMD_VAR 中的颜色，或者在那里增加这个颜色');

// 14. A reader can understand every number and code without a legend (WRITING-GUIDE section 5.1)
about('写法见 handbook/docs/WRITING-GUIDE.md 第 5.1 节');
{
  const T = readTerms(HB, f => f), pages = [...chapters, ...products, ...templates, join(HB, 'README.md')];
  for (const p of pages) {
    const s = read(p).replace(/```[\s\S]*?```/g, blank);
    for (const m of s.matchAll(/^\|.*$/gm)) for (const c of m[0].split('|').map(x => x.replace(/\*/g, '').trim()))
      expect(!/^\d+ ?\/ ?\d+ ?\/ ?\d+$/.test(c), `${rel(p)} 的表格写了"${c}"：几个数字放在一起，要看图例才懂。写成"9 条中 6 条有产品"这样的句子`, () => at(p, m.index));
    for (const m of s.matchAll(new RegExp(`(?<![A-Za-z-])(?:${prefixes})-\\d{2}、\\d{2}(?!\\d)`, 'g'))) expect(false, `${rel(p)} 写了"${m[0]}"：编号要写全，页面才能给每个编号加链接和说明`, () => at(p, m.index));
    for (const m of s.matchAll(/(?<![\w-])(?:[A-Z]{2,3}-)+R(?:S-)?\d{1,2}(?![\w-])/g)) expect(T[m[0]], `${rel(p)} 引用的风险 ${m[0]} 没有出现在任何风险表中`, () => at(p, m.index), '改成风险表中有的编号，或者先在主责章节的风险表中加一行');
  }
}

// 13. The committed pages are exactly what build.mjs makes from these sources: the same files, with the same content
about('不要手工改 handbook/dist。运行 node build.mjs，再运行 git add handbook/dist。源文件没有改却仍然不同时，node_modules 可能被改过：在 handbook/tools 运行 npm ci');
const deadLinks = [];  // for section 24, which needs the built pages
let linked = 0;
const navOf = new Map();  // path below handbook/ → group in the navigation of the published page
{
  const stamp = join(HB, 'dist/sources.sha256'), tmp = mkdtempSync(join(tmpdir(), 'handbook-pages-'));
  expect(existsSync(stamp) && read(stamp).trim() === sourcesHash(HB), 'dist 不是由当前源文件构建的，请运行 node build.mjs');
  try {
    const run = spawnSync(process.execPath, [join(HB, 'tools/build.mjs'), '--out', tmp], { encoding: 'utf8' });
    if (run.status !== 0) expect(false, `无法构建网页：${run.stderr?.match(/^\w*Error.*$/m)?.[0] || run.stderr?.trim() || run.error}`, '', '改这里写出的来源，再运行 node build.mjs');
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
        linked += found.length;
        for (const l of new Set(found)) {
          if (/^([a-z][a-z0-9+.-]*:|#|\/\/)/i.test(l)) continue;
          const [path, frag = ''] = l.split('#'), to = join(dirname(f), decodeURIComponent(path.replace(/\?.*$/, '')));
          if (path.endsWith('.md') ? !data.mdMap[path] : !built.includes(to) || to === 'index.html' && !places.has(frag.split('/')[0])) deadLinks.push([`handbook/dist/${f} 的链接 ${l} 没有目标：发布目录中没有这个${path.endsWith('.md') ? '章节' : '文件或位置'}`, f, l]);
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

  about('把路径改成 Git 中有的文件。它不是本仓库的路径时，加进 check.mjs 的 NOT_HERE');
  // 15.1 A repository path in backticks exists. ./ and ../ start at the page itself. A path that starts with a top-level directory starts at the root. Patterns and placeholders (* < > { } …) are not paths
  const known = new Set([...present, ...dirsOf(present)]), tops = new Set(tracked.filter(f => f.includes('/')).map(f => f.split('/')[0]));
  // Page → what it writes that is not a path of this repository. An exception is valid on that page only
  const NOT_HERE = [
    ['CLAUDE.md', 'handbook/products/P01'],                         // short for the pages P01 to P06
    ['docs/research/notes-products-pentest.md', 'docs/safety.md'],  // a file of another project
    ['docs/research/notes-gateway-and-accounts.md', './logs'],      // the default folder of another project
    ['docs/research/notes-company-alibaba.md', 'docs/architecture/network/egress.md'],  // a file of another project
    ['docs/research/notes-company-alibaba.md', 'docs/guides/credential-vault.md'],  // a file of another project
    ['docs/research/notes-company-alibaba.md', 'docs/guides/scan-detection.md'],  // a file of another project
    ['docs/research/notes-company-alibaba.md', 'docs/user-guide/zh/agent-sec-core/owasp-agentic-top10.md'],  // a file of another project
    ['docs/research/notes-company-bytedance.md', 'tools/builtin_tools/agentsentry_v3.py'],  // a file of another project
    ['docs/research/notes-open-source-gateways.md', 'docs/docs/using/plugins/index.md'],  // a file of another project
    ['docs/research/notes-open-source-gateways.md', 'tools/call'],  // a method of MCP
    ['docs/research/notes-open-source-gateways.md', 'docs/configure-rails/guardrail-catalog/tool-calling.mdx'],  // a file of another project
    ['docs/research/notes-open-source-gateways.md', 'tools/list'],  // a method of MCP
    ['handbook/products/P07-core-design.md', './tools'],            // argument of a command that runs in the root of the repository
  ].map(x => x.join('\n')), used = new Set();
  for (const f of docs) for (const raw of spans(lex(f)).flatMap(s => s.split(/\s+/))) {
    const t = raw.replace(/[#:].*$/, '').replace(/[/.,;，。；]+$/, ''), local = /^\.\.?\//.test(raw);
    if (!local && !(raw.includes('/') && tops.has(raw.split('/')[0])) || /[*<>{}…]/.test(raw)) continue;
    const key = `${f}\n${t}`, target = local ? resolve(ROOT, dirname(f), raw.replace(/[#:].*$/, '').replace(/[,;，。；]+$/, '')) : join(ROOT, t);
    if (target === ROOT || known.has(rel(target)) && target.startsWith(ROOT + '/')) continue;
    if (NOT_HERE.includes(key)) used.add(key); else expect(false, `${f} 写了不存在的路径 ${t}`, () => near(join(ROOT, f), raw));
  }
  for (const x of NOT_HERE) expect(used.has(x), `check.mjs 的路径例外没有用到，请删除：${x.replace('\n', ' 的 ')}`, () => near(join(HB, 'tools/check.mjs'), x.split('\n')[1]), '从 check.mjs 的 NOT_HERE 中删除这一行');

  about('改根目录 README.md 的"目录"表：每个一级和二级目录一行，写位置、内容和用途');
  const ROOTMAP = join(ROOT, 'README.md'), inMap = (...t) => () => near(ROOTMAP, ...t, '## 目录');
  // 15.2 The map in the root README: one table with three filled columns. It names every directory of the first and second level, and nothing that is not in Git
  const tables = section('README.md', t => t.depth === 2 && t.text === '目录').filter(t => t.type === 'table'), map = tables[0]?.rows ?? [];
  expect(tables.length === 1 && tables[0].header.length === 3, 'README.md 的"目录"要有一张三列的表，而且只有一张', inMap());
  const mapped = new Set(), dirs = dirsOf(tracked);
  for (const row of map) {
    const places = spans(row[0].tokens), name = places.join('、') || plain(row[0]);
    expect(places.length, `README.md 的"目录"有一行没有写位置：${name}`, inMap(`| ${name} |`));
    expect(row.every(c => /\p{L}/u.test(plain(c))), `README.md 的"目录"中 ${name} 这一行有空的单元格`, inMap(`\`${name}\``));
    for (const p of places) {
      expect(!mapped.has(p), `README.md 的"目录"重复写了 ${p}`, inMap(`\`${p}\``));
      mapped.add(p);
      expect(p.endsWith('/') ? dirs.has(p.slice(0, -1)) : tracked.includes(p), `README.md 的"目录"写了 ${p}，但 Git 中没有它（新文件要先 git add）`, inMap(`\`${p}\``));
    }
    for (const l of links('README.md', row[0].tokens)) expect(places.some(p => l === p || p.endsWith('/') && `${l}/`.startsWith(p)), `README.md 的"目录"中 ${name} 链接到了 ${l}`, inMap(row[0].raw ?? name, `\`${name}\``));
  }
  for (const d of dirs) if (d.split('/').length <= 2) expect(mapped.has(`${d}/`), `README.md 的"目录"没有说明 ${d}/`, inMap());

  about('改 handbook/README.md：第 2 节的结构图和第 3 节的目录表都要有这个编号，分组与 build.mjs 的 NAV 相同');
  const inHome = (...t) => () => near(join(HB, 'README.md'), ...t, '## 3. ');
  // 15.3 Chapters, product pages, templates and industry pages: number → file → link in the tables of handbook/README.md → group in the tables, in the structure diagram and in the navigation
  const HOME = 'handbook/README.md', listed = new Map(), drawn = new Map();
  let group = '';
  for (const t of section(HOME, t => t.depth === 2 && /^3\. /.test(t.text))) {
    if (t.type === 'heading') group = t.text;
    if (t.type === 'table') for (const row of t.rows) {
      const id = plain(row[0]);
      expect(!listed.has(id), `${HOME} 的目录表重复写了 ${id}`, inHome(`| ${id} |`));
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
        expect(!drawn.has(id), `${HOME} 的结构图重复画了 ${id}`, inHome(label));
        drawn.set(id, open.at(-1) ?? '');
      }
    }
  }
  for (const [id, file] of fileOf) {
    const row = listed.get(id), alone = id.startsWith('I');  // an industry page stands outside the groups
    expect(row, `${file} 不在 ${HOME} 的目录表中`, inHome());
    expect(drawn.has(id), `${file} 不在 ${HOME} 的结构图中`, inHome('## 2. '));
    if (row) expect(row.target === `handbook/${file}`, `${HOME} 目录表的 ${id} 应该链接到 ${file}，现在是 ${row.target ?? '没有链接'}`, inHome(`| ${id} |`));
    if (row && drawn.has(id)) expect(drawn.get(id) === (alone ? '' : row.group), `${id} 在结构图中属于"${drawn.get(id) || '没有分组'}"，应该是"${alone ? '没有分组' : row.group}"`, inHome(`["${id} `, `${id} · `, `["${id}`));
    if (row && navOf.size) expect(navOf.get(file) === row.group, `${id} 在网页导航中属于"${navOf.get(file)}"，在目录表中属于"${row.group}"`, inHome(`| ${id} |`));
  }
  for (const [what, ids] of [['目录表', listed], ['结构图', drawn]]) for (const id of ids.keys()) expect(fileOf.has(id), `${HOME} 的${what}写了 ${id}，但没有这个文件`, inHome(`| ${id} |`, `["${id} `));

  about('用 git rm --cached 移出 Git。已经提交过的密钥要立即撤销，因为历史中仍然有它');
  // 15.4 No tracked file is ignored, and the listed types of sensitive files are only in the samples. This looks at names only. It does not find a secret in another file
  const SENSITIVE = /\.env(\.[^/]*)?$|\.(pem|key|p12|pfx|jks|keystore|ppk)$|(^|\/)id_(rsa|dsa|ecdsa|ed25519)[^/]*$/i, PUBLIC = /\.env\.example$|(^|\/)id_[^/]*\.pub$/i;
  for (const f of git('-ci', ...RULES)) expect(false, `${f} 已提交，但被 .gitignore 忽略`);
  for (const f of tracked) if (!f.startsWith('tools/samples/')) expect(!SENSITIVE.test(f) || PUBLIC.test(f), `${f} 属于指定的敏感文件类型，只能放在 tools/samples/`);

  about('在这一层的 README.md 中加一个指向这个文件的链接');
  // 15.5 A reader who starts at the map finds every page in docs/: the map names the pages directly in docs/, and the README of a subdirectory links every page in it
  const listedIn = new Map();
  for (const f of docs) if (f.startsWith('docs/')) {
    const dir = f.split('/').slice(0, 2).join('/'), index = `${dir}/README.md`;
    if (f === dir) { expect(mapped.has(f), `README.md 的"目录"没有写 ${f}`, inMap()); continue; }
    if (f === index) continue;
    if (!listedIn.has(index)) listedIn.set(index, new Set(tracked.includes(index) ? links(index) : []));
    expect(listedIn.get(index).has(f), `${index} 没有列出 ${f}`, index);
  }
  about('在 docs/research/README.md 中把文件写进"目录（持续维护）"或"调研快照"之一；快照在标题下面写截止日期');
  // 31. A page in docs/research is either kept up to date or a snapshot of one day, never both. A snapshot says its date at the top, and the list repeats it
  {
    const dir = 'docs/research/', part = t => (read(join(ROOT, dir + 'README.md')).split(/^## /m).find(s => s.startsWith(t)) ?? '').replace(/<!--[\s\S]*?-->|^```[\s\S]*?^```/gm, '');
    const kept = new Set([...part('目录（持续维护）').matchAll(/^\| \[([^\]]+\.md)\]/gm)].map(m => m[1])), old = new Map([...part('调研快照').matchAll(/^\| \[([^\]]+\.md)\]\([^)]+\) \| ([^|]*?) \|/gm)].map(m => [m[1], m[2]]));
    for (const f of docs.filter(f => f.startsWith(dir) && f !== dir + 'README.md').map(f => f.slice(dir.length))) {
      const date = read(join(ROOT, dir + f)).match(/^# .+\n\n> 调研快照，截至 (\d{4}-\d\d-\d\d)，不再更新。$/m)?.[1];
      expect(kept.has(f) !== old.has(f), `${dir}README.md 要把 ${f} 写进"目录（持续维护）"或"调研快照"中的一个`, () => near(join(ROOT, dir + 'README.md'), `[${f}]`, '## 目录（持续维护）'));
      if (old.has(f)) expect(date && date === old.get(f), `${dir}${f} 是调研快照：标题下面要写"> 调研快照，截至 YYYY-MM-DD，不再更新。"，日期与 README.md 相同（文件写 ${date ?? '没有'}，README.md 写 ${old.get(f)}）`, () => near(join(ROOT, dir + f), '> 调研快照', '# '));
      if (kept.has(f)) expect(!date, `${dir}${f} 写了快照的截止日期，却列在"目录（持续维护）"中`, () => near(join(ROOT, dir + f), '> 调研快照'));
    }
  }
}

const inT03 = (...t) => () => near(pageOf('T03'), ...t), inT01 = (...t) => () => near(pageOf('T01'), ...t);
// 16. The decision table of T03 gives exactly one conclusion for every level, score and number of key questions with 0 points
about('改 T03 第 R 部分的决策表：每个等级、每个得分和每个 0 分数量只能得到一个结论');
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
    expect(false, `T03 的决策表有无法读取的条件：${s}`, inT03(s), '条件只能写"得分率 ≥ N%""得分率 < N%""得分率 A%–B%""关键问题有 N 个 0 分""关键问题无 0 分""其余情况"，用"，且"和"；或"连接');
    return () => false;
  };
  const cond = s => { const any = s.split('；或').map(p => p.split('，且').map(atom)); return (x, z) => any.some(all => all.every(f => f(x, z))); };
  expect(head.length === 4 && Object.keys(RANK).every(k => head.includes(k)), 'T03 第 R 部分的决策表无法读取', inT03('## R. '));
  same(['S1', 'S2', 'S3'], lines.slice(2).map(r => r[0]), 'T03 决策表的场景等级', () => near(pageOf('T03'), '## R. '));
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
      expect(!bad[k].length, `T03 决策表 ${row[0]}：${bad[k].length} 种组合${what}，例如 ${bad[k][0]}`, inT03(`| ${row.join(' | ')} |`, '## R. '));
  }
}

// 26. T03, exit terms: a vendor without notice of new sub-processors or without return of the data can still score 97%. The questions about them are conditional key questions, and step 3 of the decision looks at them
about('改 T03 第 Q.1 部分的条件性关键题和第 R 部分的第 3 步');
{
  const t03 = read(templates.find(p => p.includes('/T03-'))), part = t03.match(/^### Q\.1 [\s\S]*?(?=^##)/m)?.[0] ?? '', step = t03.match(/^3\. 接受：.*$/m)?.[0] ?? '';
  const asked = new Map([...t03.split(/^## Q\. /m)[0].matchAll(/^\| ([A-P]-\d\d)( ★)? \|/gm)].map(m => [m[1], !!m[2]])), listed = [...part.matchAll(/^\| ((?:[A-P]-\d\d、?)+) \|/gm)].flatMap(m => m[1].split('、').filter(Boolean));
  for (const [id, what] of [['D-02', '子处理者变更的提前通知'], ['P-06', '合同中的子处理者变更通知'], ['P-03', '数据的返还和删除'], ['P-08', '终止时的导出和过渡期'], ['P-10', '停止服务的提前通知']]) expect(listed.includes(id), `T03 第 Q.1 部分的条件性关键题缺少 ${id}（${what}）：它得 0 分时仍然可以直接"接受"`, inT03('### Q.1 '));
  for (const id of listed) expect(asked.has(id) && !asked.get(id), `T03 第 Q.1 部分的 ${id} ${asked.has(id) ? '已经是关键问题' : '不是问卷中的问题'}`, inT03('### Q.1 '));
  expect(/条件性关键题/.test(step), 'T03 第 R 部分的第 3 步没有检查条件性关键题', inT03('3. 接受：'));
}

// 30. The four conclusions that an assessor has to prove without the vendor (USE-03) are in T03, and "接受" depends on them
about('改 T03 第 Q.2 部分的表，以及第 R、S 部分对独立取证的要求');
{
  const t03 = read(templates.find(p => p.includes('/T03-'))), own = t03.match(/^### Q\.2 关键结论的独立取证\n[\s\S]*?(?=^## )/m)?.[0] ?? '', rows = [...own.matchAll(/^\| ([^|]+) \| ((?:[A-P]-\d\d(?:、|(?= )))+) \| ([^|]+) \|.*只有自报材料/gm)];
  same(['数据不用于训练', '数据驻留', '子处理者', '认证有效性'], rows.map(r => r[1]), 'T03 独立取证的关键结论', () => near(pageOf('T03'), '### Q.2 '));
  for (const [, name, ids, source] of rows) { expect(source.trim(), `T03 的"${name}"没有写独立来源`, inT03(`| ${name} | ${ids}`)); for (const q of ids.split('、')) expect(t03.includes(`\n| ${q} `), `T03 的"${name}"引用了不存在的问题 ${q}`, inT03(`| ${name} | ${ids}`)); }
  expect(/^3\. 接受：.*独立取证/m.test(t03.match(/^## R\. [\s\S]*?(?=^## )/m)?.[0] ?? ''), 'T03 第 R 部分的"接受"没有要求独立取证：只有自报材料时不能无条件接受', inT03('3. 接受：'));
  expect(/^\| 关键结论的独立取证/m.test(t03.match(/^## S\. [\s\S]*?(?=^## )/m)?.[0] ?? ''), 'T03 第 S 部分没有记录独立取证的结果', inT03('## S. '));
}

// 17. Interactive tools: the pages, the list in labs.mjs and the cards of index.html are the same. Only assets/chapter-links.js opens a chapter
about('每个工具在 handbook/tools/labs.mjs 中有一行，在 handbook/interactive/index.html 中有一张卡片，名称相同');
{
  const dir = 'handbook/interactive/', pages = present.filter(f => f.startsWith(dir) && f.endsWith('.html')).map(f => f.slice(dir.length, -5)), shown = cards(read(join(ROOT, dir, 'index.html'))), title = new Map(LABS);
  const CARDS = join(ROOT, dir, 'index.html'), inCards = name => near(CARDS, `href="${name}.html"`, '<section class="layer">');
  same(pages.filter(p => p !== 'index'), title.keys(), `${dir} 的页面与 labs.mjs`, v => near(join(HB, 'tools/labs.mjs'), `'${v}'`, 'export const LABS'));
  same(title.keys(), shown.map(c => c.name), `labs.mjs 与 ${dir}index.html 的卡片`, v => inCards(v));
  expect(shown.length === new Set(shown.map(c => c.name)).size, `${dir}index.html 有重复的卡片`, () => inCards(shown.map(c => c.name).find((c, i, a) => a.indexOf(c) !== i)));
  for (const c of shown) {
    for (const [k, what] of [['desc', '描述'], ['num', '对应的章节'], ['group', '分组']]) expect(c[k], `${dir}index.html 中 ${c.name} 的卡片没有${what}`, () => inCards(c.name));
    expect(!title.has(c.name) || c.title === title.get(c.name), `${c.name} 的名称不同：卡片写"${c.title}"，labs.mjs 写"${title.get(c.name)}"`, () => inCards(c.name));
  }
  const script = '<script src="assets/chapter-links.js"></script>';
  for (const p of pages) {
    const s = read(join(ROOT, dir, p + '.html')).replace(/<!--[\s\S]*?-->/g, '');
    expect(!/cexNav|\.postMessage\(/.test(s), `${dir}${p}.html 自己写了打开章节的代码，请改用 assets/chapter-links.js`, () => near(join(ROOT, dir, p + '.html'), 'cexNav', '.postMessage('));
    expect(!/\.\.\/(chapters|products|templates|industries|README\.md)/.test(s) || s.includes(script), `${dir}${p}.html 有章节链接，但没有 ${script}`, () => near(join(ROOT, dir, p + '.html'), '../chapters', '../products', '../templates', '../industries', '../README.md'), `在页面末尾加上 ${script}`);
  }
}

// 18. The code names a chapter and a section that exist. Only text on one line is read. "handbook 4.5" does not say which chapter, so it is refused
about('改成现在的章号和节号，写成 handbook chapter NN, section N.N 或 第 NN 章 N.N 节');
for (const f of present.filter(f => /^(tools\/(?!samples\/)|handbook\/tools\/|handbook\/interactive\/).*\.(py|ya?ml|sh|mjs|js|html)$/.test(f) && f !== 'handbook/tools/check.selftest.mjs')) {
  const s = read(join(ROOT, f)), refs = [];  // [text, chapter, section, position]
  for (const m of s.matchAll(/\bhandbook \d+(?:\.\d+)+/gi)) if (f !== 'handbook/tools/check.mjs') expect(false, `${f} 写了"${m[0]}"，没有说明是哪一章。写成 handbook chapter NN, section N.N`, () => at(join(ROOT, f), m.index));
  for (const m of s.matchAll(/第 ?(\d\d) ?章(?: ?(?:第 ?)?(\d+(?:\.\d+)*) ?节)?/g)) refs.push([m[0], m[1], m[2], m.index]);
  for (const m of s.matchAll(/\b(?:handbook|chapter) (\d\d)(?!\d|\.\d)(?:,? sections? (\d+(?:\.\d+)*))?/gi)) refs.push([m[0], m[1], m[2], m.index]);
  for (const m of s.matchAll(/\bsections? (\d+(?:\.\d+)*)(?:[–-][\d.]+)? of chapter (\d\d)/gi)) refs.push([m[0], m[2], m[1], m.index]);
  for (const [said, nn, sec, i] of refs) {
    const t = chapters.find(q => q.includes(`/${nn}-`));
    expect(t, `${f} 引用不存在的第 ${nn} 章：${said}`, () => at(join(ROOT, f), i));
    if (t && sec) expect(heads(read(t)).has(sec), `${f} 写了"${said}"，但第 ${nn} 章没有第 ${sec} 节`, () => at(join(ROOT, f), i));
  }
}

// 19. A line that names DET-10 together with use cases names every required one, or says that the list is only a stage
about('名单以第 15 章 5.3 节的"必选"为准。补上缺少的编号，或者写明只是一个阶段');
{
  const MARK = '（阶段性名单，不代表 DET-10 符合）', ch15 = read(chapters.find(p => p.includes('/15-')));
  const required = [...ch15.matchAll(/^\| (UC-\d{2}) \|.*\| (必选|可选) \|/gm)].filter(m => m[2] === '必选').map(m => m[1]);
  expect(required.length, '第 15 章 5.3 节的表中读不到必选用例', () => near(pageOf('15'), '### 5.3 '), '表的最后一栏写"必选"或"可选"');
  for (const f of present.filter(f => /^(README\.md|handbook\/(README\.md|(chapters|products|templates|industries)\/.*\.md))$/.test(f))) {
    for (const l of read(join(ROOT, f)).replace(/```[\s\S]*?```/g, '').split('\n')) {
      if (!l.includes('DET-10') || l.includes(MARK)) continue;
      const named = new Set(l.match(/UC-\d{2}/g) ?? []);
      for (const [, a, b] of l.matchAll(/UC-(\d{2}) ?(?:至|到|–|-|~) ?UC-(\d{2})/g)) for (let i = +a; i <= +b; i++) named.add(`UC-${String(i).padStart(2, '0')}`);
      if (!named.size) continue;
      const less = required.filter(u => !named.has(u)), more = [...named].filter(u => !required.includes(u));
      expect(!less.length && !more.length, `${f} 用一份用例名单说明 DET-10，但名单与 5.3 节的必选用例不同：${less.length ? `缺少 ${less.join('、')}` : ''}${more.length ? ` 多出 ${more.join('、')}` : ''}。只是其中一个阶段时，在同一行写"${MARK}"`, () => near(join(ROOT, f), l));
    }
  }
}

// 20. The table of instruction files in chapter 05 is the source. The scan, the merge check and the hook read the same list from one data file
about('第 05 章 1.2 节的表是来源，tools/frameworks/security-policies/src/security_policies/resources/instruction_files.json 要与它相同');
{
  const ch05 = read(chapters.find(p => p.includes('/05-'))), table = (ch05.split('\n### 1.2 ')[1] ?? '').split(/\n##+ /)[0];
  const LISTED = join(ROOT, 'tools/frameworks/security-policies/src/security_policies/resources/instruction_files.json'), list = JSON.parse(read(LISTED)), kinds = { rule: '规则文件', config: 'Agent 配置', context: '说明文件' };
  same(new Set(Object.keys(kinds)), new Set(Object.keys(list)), 'check.mjs 与 instruction_files.json 的类别', v => near(LISTED, `"${v}"`), '同时更新 instruction_files.json、第 05 章的表和 check.mjs 中的 kinds');
  for (const [k, name] of Object.entries(kinds)) {
    const cell = table.match(new RegExp(`^\\| ${name} \\|([^|]*)\\|`, 'm'))?.[1];
    expect(cell, `第 05 章 1.2 节的表没有"${name}"一行`, () => near(pageOf('05'), '### 1.2 '));
    if (cell) same(new Set([...cell.matchAll(/`([^`]+)`/g)].map(m => m[1])), new Set(list[k]), `第 05 章 1.2 节与 instruction_files.json 的${name}`, v => list[k].includes(v) ? near(LISTED, `"${v}"`) : near(pageOf('05'), `| ${name} |`));
  }
  for (const f of LIST_USERS) expect(/^\s*(from|import) .*\binstruction_files\b/m.test(read(join(ROOT, f))), `${f} 没有使用共用的识别清单 instruction_files`, () => near(join(ROOT, f), 'import '), '从 instruction_files 导入清单，不要自己写一份');
}

// 21. "第 N 部分" of a template exists, and a field that a text names there exists too: 第 N 部分的"字段", with a link to the template before it when it is another one.
// A field without quotes, such as 第 8 部分批准的等级, cannot be checked, so it is refused
about('改成模板中有的部分和字段名。引用别的模板时，先写它的链接');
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
      const id = m[1] ?? own, here = () => near(p, l), part = parts.get(id)?.get(m[2]), said = `${rel(p)} 写了"第 ${m[2]} 部分${m[3].slice(0, 40)}"`;
      if (!id) { expect(false, `${said}，没有链接到模板，不知道是哪一份`, here); continue; }
      expect(part, `${said}，但 ${id} 没有第 ${m[2]} 部分`, here);
      const fields = m[3].match(/^的((?:"[^"]+"(?:和|、)?)+)/)?.[1];
      for (const [, f] of (fields ?? '').matchAll(/"([^"]+)"/g)) expect(!part || part.has(strip(f)), `${said}，但 ${id} 第 ${m[2]} 部分没有字段"${f}"`, here);
      expect(fields || !/^[^，。；：、）)|\s"]*的/.test(m[3]), `${said}：引用字段时写成 第 ${m[2]} 部分的"字段名"，才能检查字段是否存在`, here);
    }
  }
}

// 22. No page says that a person confirms every R3 operation: the matrix refuses T3 × R3 and T4 × R3. Naming T0–T2, or adding 或拒绝, is correct
about('写成"R3 按矩阵人工确认或拒绝"，或者写明是 T0–T2 触发的');
{
  const ACT = '人工(?:确认|批准)(?!率|或(?:被|直接)?拒绝)', R3 = 'R3 ?(?:操作|调用|工具|动作)?';
  const every = new RegExp(`${R3}[^。；，|\\n]{0,8}(?:一律|全部|强制|都|均|必须|始终|仍然|总是)[^。；|\\n]{0,10}${ACT}|(?:所有|全部|任何|每个|凡是)(?:的)? ?R3[^。；|\\n]{0,12}${ACT}|R3 ?(?:操作|调用)${ACT}`, 'g');
  for (const f of present.filter(f => /^(README\.md|tools\/README\.md|docs\/.*\.md|handbook\/(?!dist\/|tools\/).*\.(md|html))$/.test(f)))
    for (const l of read(join(ROOT, f)).split('\n')) for (const m of l.matchAll(every))
      expect(/T0[^。；|]{0,12}$/.test(l.slice(0, m.index)), `${f} 写了"${m[0]}"。矩阵拒绝 T3、T4 触发的 R3，写成"R3 按矩阵人工确认或拒绝"`, () => near(join(ROOT, f), l));
}

// 23. The 理由 of a control explains. What it requires stands before 理由 or in 证据, because only those reach the checklist, the baseline table and the tool
about('只改主责章节的定义行，再运行 node sync.mjs');
for (const p of chapters) for (const l of read(p).split('\n')) {
  const m = l.match(/^(?:- )?\*\*([A-Z]{3}-\d\d)\*\*（(?:必须|应该)）.*?理由：(.*?)证据：/), words = m?.[2].match(/必须|不得|不能|只能|不计入|禁止|不允许|不应|不准|应当|应该|务必/g);
  expect(!words, `${m?.[1]} 的理由中有规范用语"${[...new Set(words)].join('、')}"：把要求移到"理由"之前或"证据"中，或者改成说明原因的句子`, () => defAt.get(m[1]));
}

// 27. The same as 23 for a requirement that uses none of those words: a limit, a list of what has to be in it, or a period. "至少有三起事件" and "一天内被利用" are facts and may stay
for (const p of chapters) for (const l of read(p).split('\n')) {
  const m = l.match(/^(?:- )?\*\*([A-Z]{3}-\d\d)\*\*（(?:必须|应该)）.*?理由：(.*?)证据：/);
  const hit = m?.[2].match(/[≤≥] ?\d[\d,.]*|（建议值）|至少(?:包括|包含|覆盖|记录|保留|检查|抽查|满足|写明|每)|(?:要求|规则|步骤)：|(?:内容|范围|字段|信号|事项)(?:包括|包含|覆盖)?：|方法(?:包括|包含|覆盖)：|每(?:天|周|月|季度|半年|年)[^，。；]{0,6}(?:演练|复核|比较|核对|检查|抽查|测试|更新|轮换)|\d+ (?:天|小时|分钟|个工作日)内(?:完成|补|报告|处理|修复|轮换|停用|通知)/g);
  expect(!hit, `${m?.[1]} 的理由中有具体要求"${[...new Set(hit)].join('、')}"：把它移到"理由"之前或"证据"中`, () => defAt.get(m[1]));
}

// 25. The level of a source follows the task (chapter 07, section 4.0.3) and S1 needs more than the baseline (chapter 01, section 5). These are the old sentences.
// The texts in the code count too: a user or a model reads them. Comments do not
about('改写这一句，按后面的说明');
{
  const OLD = [
    [/(新|干净的|未被污染的)会话[^。；\n]{0,14}重新发起/g, '换会话不提高来源等级。写成"用独立的可信来源核对后，作为新任务重新发起"'],
    [/结构化(结果|消息|输出)[^。；\n]{0,8}降为 T3|不跨会话传播|直到会话重置/g, '来源等级随派生的数据和业务任务保留'],
    [/S1 场景(只要求|只需要|只做)基线/g, 'S1 场景还要实施技术事实触发的必须控制']];
  // The strings of a Python file as [text, position of each character]. Strings that Python joins are one text
  const strings = s => {
    const out = []; let last = -1;
    for (const m of s.matchAll(/"""[\s\S]*?"""|'''[\s\S]*?'''|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|#[^\n]*/g)) {
      if (m[0][0] === '#') continue;
      const q = /^("""|''')/.test(m[0]) ? 3 : 1, text = m[0].slice(q, -q), where = Array.from({ length: text.length }, (_, i) => m.index + q + i);
      if (last >= 0 && /^(?:\s|#[^\n]*\n)*$/.test(s.slice(last, m.index).replace(/[rbfu]{1,2}$/i, ''))) { const p = out.at(-1); p[0] += text; p[1].push(...where); } else out.push([text, where]);
      last = m.index + m[0].length;
    }
    return out;
  };
  for (const p of [...chapters, ...products, ...templates, join(HB, 'README.md'), ...readdirSync(join(HB, 'interactive')).filter(f => f.endsWith('.html')).map(f => join(HB, 'interactive', f))])
    for (const [re, why] of OLD) for (const m of read(p).matchAll(re)) expect(false, `${rel(p)} 写了"${m[0]}"：${why}`, () => at(p, m.index));
  // Off until the text in design_review.py is corrected. Then write true here. Until that time a hit is only a warning. CHECK_CODE_WORDING=1 turns the rule on for one run
  const CODE_WORDING_IS_ON = true, enforce = CODE_WORDING_IS_ON || process.env.CHECK_CODE_WORDING === '1';
  for (const p of ['frameworks', 'packages'].flatMap(d => walk(join(TOOLS, d), /\.(py|ya?ml)$/)).filter(p => !p.includes('/tests/'))) {
    const s = read(p), parts = p.endsWith('.py') ? strings(s) : [[s.replace(/^[ \t]*#.*$/gm, blank), null]];
    for (const [text, where] of parts) for (const [re, why] of OLD) for (const m of text.matchAll(re)) {
      const said = `${rel(p)} 的提示文字写了"${m[0]}"：${why}`, place = at(p, where ? where[m.index] : m.index);
      if (!enforce) console.warn(`提醒（规则 25 对代码还没有启用）：${said}\n    位置：${place}`);
      expect(!enforce, said, place);
    }
  }
}

// 24. Every local link in a published tool leads to a page that is published too (collected in section 13, from the pages built there)
about('改交互工具源文件中的链接（handbook/interactive/），或者 build.mjs 的 inline()');
if (navOf.size) expect(linked > 0, '在发布的交互工具中没有读到任何链接，等于没有检查', () => near(join(HB, 'tools/build.mjs'), 'const inline ='));
for (const [e, name, l] of deadLinks) expect(false, e, () => near(join(HB, name), l));

// 32. Every worked case of chapter 19 has its own business acceptance with the columns of T01, and the decision follows it. The component matrix gives the cases what their facts need
about('改第 19 章：样板的业务验收附件、决定，或者第 10 节的组件矩阵。列名以 T01 第 1.1 部分为准，条件用定级工具中的名称');
const page = loadScoping(scoping), t01 = templates.map(read).find(s => s.startsWith('# T01')) ?? '';
const in19 = e => () => near(pageOf('19'), e.match(/[A-Z]-T\d+/)?.[0], ...[e.match(/第 10 节 (K\d\d)|需要 (K\d\d)/)].filter(Boolean).map(m => `| ${m[1] ?? m[2]} `), ...[e.match(/样板 ([A-Z])/)].filter(Boolean).map(m => `#### ${m[1]} · `), '## 10. ');
// The scoping page has one sample for each case, so a case that is gone from the chapter is found
same(Object.keys(page.samples).filter(k => /^[A-Z]$/.test(k)), readCases(ch('19')).map(c => c.key), '定级工具的样板与第 19 章的样板', v => near(pageOf('19'), `#### ${v} · `, '#### '));
for (const e of auditCases(ch('19'), t01)) expect(false, e, in19(e));
for (const e of auditMatrix(ch('19'), page)) expect(false, e, in19(e));

// 33. The five compliance questions have the same names in chapter 03, T01 and the scoping page. They work at every level, and an open answer never becomes 不适用
about('五个触发条件在第 03 章 6.1 节、T01 第 4.1 部分和定级工具的 duties 中用相同的名称和控制编号');
{
  const names = Object.values(page.duties).map(([l]) => l), asked = t01.match(/^### 4\.1 [\s\S]*?(?=^## )/m)?.[0] ?? '', rows = [...asked.matchAll(/^\| ([^|]+) \| [^|]+ \| ([^|]+) \|.*\| ([A-Z]{3}-\d\d) \|$/gm)];
  expect(names.length === 5, '定级工具的合规触发条件应该有五项', inScoping('duties ='));
  same(names, (ch('03').match(/回答五个触发条件：([^。]+)。/)?.[1] ?? '').split('、'), '定级工具的合规触发条件与第 03 章 6.1 节', v => names.includes(v) ? near(SCOPING, v) : near(pageOf('03'), '回答五个触发条件：', '### 6.1 '));
  same(Object.values(page.duties).map(([l, c]) => `${l} ${c}`), rows.map(m => `${m[1]} ${m[3]}`), '定级工具的合规触发条件与 T01 第 4.1 部分', v => near(pageOf('T01'), `| ${v.split(' ')[0]} |`, '### 4.1 '));
  for (const m of rows) expect(['是', '否', '待确认'].every(x => m[2].includes(`☐ ${x}`)), `T01 第 4.1 部分的"${m[1]}"没有是、否、待确认三个选项`, inT01(`| ${m[1]} |`));
  expect(/五项中任一为"是"或"待确认"/.test(t01.match(/^### 17\.1 [\s\S]*?(?=^###)/m)?.[0] ?? '') && /^### 17\.2 /m.test(t01), 'T01 第 17 部分没有分开"参与义务判定"和"最终准入签字"', inT01('## 17. '));
  const S1 = page.samples.S1, S2 = { ...S1, use: 'flow' }, at = (f, id) => page.run(f).rows.find(x => x.id === id);
  expect(page.run(S1).lv === 1 && page.run(S2).lv === 2, '定级工具的 S1 样本或内部 S2 样本等级不对', inScoping('S1:{', 'function classify('));
  for (const [what, f, id] of [['S2 内部使用 + 数据出境', { ...S2, crossBorder: 'yes' }, 'CMP-06'], ['S2 内部使用 + 欧盟市场', { ...S2, eu: 'yes' }, 'CMP-07'], ['S1 + 数据出境', { ...S1, crossBorder: 'yes' }, 'CMP-06']])
    expect(at(f, id).active && at(f, 'CMP-02').active, `定级工具：${what}没有选出 ${id} 和 CMP-02（${at(f, id).status}）`, inScoping('function ledger('));
  for (const f of [S1, S2]) for (const [k, [label, id]] of Object.entries(page.duties)) {
    const x = at({ ...f, [k]: 'unknown' }, id), empty = at({ ...f, [k]: undefined }, id), judge = at({ ...f, [k]: 'unknown' }, 'CMP-02');
    for (const y of [x, empty]) expect(y.active && y.status === '待确认' && y.reason.includes(label), `定级工具：${label}待确认时，${id} 显示"${y.status}"`, inScoping('function ledger('));
    expect(judge.active, `定级工具：${label}待确认时，没有要求义务判定（CMP-02）`, inScoping('function ledger('));
    expect(page.run({ ...f, [k]: 'unknown' }).tasks.some(t => t.kind === '待确认' && t.what.includes(label)), `任务单没有列出待确认的"${label}"`, inScoping('function taskSheet('));
  }
  for (const [, id] of Object.values(page.duties)) expect(!at(S1, id).active, `定级工具：五项都答"否"时，仍然要求 ${id}`, inScoping('function ledger('));
  expect(!at(S1, 'CMP-02').active && at(S1, 'CMP-02').reason.includes('保留答案和依据'), '定级工具：S1 五项都答"否"时，应该只保留判定记录，不要求专项证明', inScoping('function ledger('));
}

// 34. The applicant of an S1 scenario gets a short list, and the audit still holds every control
about('改 scenario-scoping.html 的 ledger()、taskSheet() 或 sharedBaseline()');
{
  const { rows, tasks, shared } = page.run(page.samples.S1), odd = /^(AGT|MDL|CLD|DEV|APP)-/;
  expect(rows.length === defs.size, `S1 的全量审计底稿有 ${rows.length} 条，应该是 ${defs.size} 条`, inScoping('function ledger('));
  expect(tasks.length > 0 && tasks.length <= 10, `S1 的任务单有 ${tasks.length} 行`, inScoping('function taskSheet('));
  for (const t of tasks) expect(!odd.test(t.id), `S1 的任务单出现无关的控制 ${t.id}`, inScoping('function taskSheet('));
  const seen = new Set([...tasks.map(t => t.id), ...shared.map(x => x.id)]);
  for (const x of rows.filter(x => x.active)) expect(seen.has(x.id), `S1 的候选控制 ${x.id} 既不在任务单中，也不在共用基线引用中`, inScoping('function sharedBaseline('));
  for (const x of shared) expect(baseline.includes(x.id), `共用基线引用中的 ${x.id} 不是基线控制`, inScoping('function sharedBaseline('));
  for (const g of ['', '甲']) {
    const more = loadScoping(scoping, [['MDL-99', 1, g === '甲' ? '乙' : '', '新增的无关控制', '证据']]).run(page.samples.S1);
    expect(more.rows.length === rows.length + 1 && more.tasks.length === tasks.length, '新增一条无关控制后，S1 的任务单行数变了', inScoping('function taskSheet('));
  }
}

// 35. A small team can do the first week without breaking another rule: every step has its condition and a way out
about('改第 18 章 2.3 节的表：每一步写前置条件，以及没有满足时怎么办');
{
  const table = plan.match(/^### 2\.3 [\s\S]*?((?:^\|.*\n)+)/m)?.[1].trim().split('\n').map(l => l.split('|').slice(1, -1).map(x => x.trim())) ?? [[]], [head, , ...days] = table;
  const col = n => head.indexOf(n), before = col('前置条件'), out = col('未满足时怎么办'), what = col('做什么');
  expect(before > 0 && out > 0, '第 18 章 2.3 节的表没有"前置条件"和"未满足时怎么办"两列', () => near(pageOf('18'), '### 2.3 '));
  if (before > 0 && out > 0) for (const d of days) {
    expect(d[before] && d[out], `第 18 章 2.3 节第 ${d[0]} 天的"${d[what].slice(0, 20)}"没有写前置条件或未满足时怎么办`, () => near(pageOf('18'), `| ${d[what]} |`, '### 2.3 '));
    if (/endpoint-inventory host|检测电脑/.test(d[what])) expect(/USE-17/.test(d[before]) && /告知/.test(d[before]) && /评估/.test(d[before]), '第 18 章 2.3 节让企业检测电脑，但前置条件没有写 USE-17 的告知和评估', () => near(pageOf('18'), `| ${d[what]} |`, '### 2.3 '));
  }
  expect(days.some(d => /业务责任人/.test(d[what]) && /技术责任人/.test(d[what])), '第 18 章 2.3 节没有分别登记业务责任人和技术责任人（GOV-02）', () => near(pageOf('18'), '### 2.3 '));
}

// 36. The milestones of chapter 18 use the measures of chapter 02, section 8. A denominator of registered scenarios would hide the unregistered ones
about('指标在第 02 章第 8 节定义，第 18 章第 5 节的里程碑只引用它们的名称');
{
  const goals = [...(plan.match(/^## 5[\s\S]*?(?=^## 6)/m)?.[0] ?? '').matchAll(/^\| (M\d) [^|]+ \| [^|]+ \| ([^|]+) \|/gm)].map(m => [m[1], m[2].trim()]), known = [...(ch('02').match(/^## 8[\s\S]*?(?=^## 9|(?![\s\S]))/m)?.[0] ?? '').matchAll(/^\| ([^|]+) \|/gm)].map(m => m[1].trim());
  const m1 = goals.filter(g => g[0] === 'M1').map(g => g[1]);
  same(['发现覆盖率', '登记覆盖率', '责任人完整率'], m1, '第 18 章 M1 应该分开报告的指标', () => near(pageOf('18'), '| M1 ', '## 5. '));
  for (const g of m1) expect(known.includes(g), `第 18 章 M1 的"${g}"在第 02 章第 8 节没有定义`, () => near(pageOf('18'), `| ${g} |`));
  expect(goals.some(g => g[0] === 'M2' && /业务验收与安全验收分别通过/.test(g[1])), '第 18 章 M2 没有要求业务验收与安全验收分别通过', () => near(pageOf('18'), '| M2 ', '## 5. '));
  for (const s of ['验证通过', '有条件批准', '例外未到期', '已签署，未验证', '未签署']) expect(plan.includes(`| ${s} |`), `第 18 章 M2 没有单独统计"${s}"`, () => near(pageOf('18'), '| 验证通过 |', '| M2 '));
}

// 37. What a measure against a root cause really changes, and how far a risk path is verified. Neither may claim more than its premise
about('改 handbook/tools/effects.mjs、paths.mjs 或 layers.mjs 的 ROOTS，再运行 node sync.mjs。没有验证的前提不能写成已验证');
{
  const products = readProducts(), full = new Set(products.flatMap(p => p.full)), part = new Set(products.flatMap(p => p.part));
  const there = t => { const [file, fn] = t.split('::'); return present.includes(file) && new RegExp(`^def ${fn}\\(`, 'm').test(read(join(ROOT, file))); };
  for (const e of auditEffects(ROOTS, there)) expect(false, e, () => near(join(HB, `tools/${/^根因 \d/.test(e) ? 'layers' : 'effects'}.mjs`), `'${e.match(/[A-Z]{3}-\d\d/)?.[0]}'`, e.match(/[A-Z]{3}-\d\d/)?.[0]));
  for (const e of auditPaths(PATHS, c => !defs.has(c) ? undefined : full.has(c) ? 0 : part.has(c) ? 1 : 2, there)) expect(false, e, () => near(join(HB, 'tools/paths.mjs'), e.match(/^风险路径"([^"]+)"/)?.[1]));
  about('改 P00 第 1.2 节的表：没有产品的每条控制归入一类，产品做到后从表中删除。改完运行 node sync.mjs');
  // Every control without a product stands in exactly one class of P00, section 1.2
  const classes = uncovered(overview), listed = classes.flatMap(x => x.controls);
  same(['由组织流程落实', '依赖企业已有基础设施', 'MVP 明确不实现', '有计划但未完成'], classes.map(x => x.kind), 'P00 第 1.2 节的四类', v => near(pageOf('P00'), `| ${v} |`, '### 1.2 '));
  expect(new Set(listed).size === listed.length, `P00 第 1.2 节重复归类：${listed.filter((c, i) => listed.indexOf(c) !== i).join('、')}`, () => near(pageOf('P00'), '### 1.2 '));
  same([...defs.keys()].filter(c => !full.has(c) && !part.has(c)), listed, '没有产品的控制与 P00 第 1.2 节', v => listed.includes(v) ? near(pageOf('P00'), v) : defAt.get(v));
}

// 38. A number in 一眼对比 says what was tested and who measured it, and a commercial product is not compared by the number of another object
about('写法见第 22 章 6.4 节：每个数字后面写〔被测对象，谁测的〕。没有同口径的数字时，写"未找到同口径测评"');
for (const n of ['23', '24', '25', '26', '27', '28', '29']) for (const e of auditEvidence(`第 ${n} 章`, ch(n))) expect(false, e, () => near(pageOf(n), /下次核对|结论核对/.test(e) ? '下次核对：' : e.match(/"([^"]{4,})"没有写明/)?.[1], `| ${e.match(/：(.+?) (?:的|是商业产品)/)?.[1]}`, ' 一眼对比'));

console.log(`控制 ${defs.size}，组件 ${K.length}，检测用例 ${UC.length}，自评项 ${items.length}，命令 ${cli.size}，文件 ${sources.length}`);
if (errors.length) stop();
console.log('一致性检查通过');
