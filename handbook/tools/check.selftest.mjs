// Proves that check.mjs and build.mjs fail when they should: puts one mistake at a time into a copy of the repository and reads the result.
// Usage: node check.selftest.mjs [text in the name of a case]   Exit code 1 when a mistake is not found, or when correct content is refused.
// The copy holds what a commit of the working tree would hold, so uncommitted changes are tested too. It is in the temporary folder of the system and is deleted at the end.
import { readFileSync, writeFileSync, appendFileSync, mkdirSync, mkdtempSync, rmSync, copyFileSync, symlinkSync, existsSync, readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { runInNewContext } from 'node:vm';
import { checkItems, loadChecks, saveChecks } from './checklist.mjs';

const TOOLS = dirname(fileURLToPath(import.meta.url)), ROOT = resolve(TOOLS, '../..');
const TOP = mkdtempSync(join(tmpdir(), 'handbook-selftest-')), REPO = join(TOP, 'repo'), PERSONAL = join(TOP, 'personal.gitconfig');
process.on('exit', () => rmSync(TOP, { recursive: true, force: true }));
for (const s of ['SIGINT', 'SIGTERM']) process.on(s, () => process.exit(130));

// The Git settings of the user and of the computer do not count. GIT_DIR and similar variables are set inside a Git hook and would point at the real repository
const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')));
Object.assign(env, { GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: PERSONAL, XDG_CONFIG_HOME: TOP, GIT_AUTHOR_NAME: 'selftest', GIT_AUTHOR_EMAIL: 'selftest@example.invalid', GIT_COMMITTER_NAME: 'selftest', GIT_COMMITTER_EMAIL: 'selftest@example.invalid' });
writeFileSync(PERSONAL, '');
const run = (cmd, args, cwd = REPO, more = {}) => spawnSync(cmd, args, { cwd, env: { ...env, ...more }, encoding: 'utf8', maxBuffer: 1 << 26 });
const must = r => { if (r.status !== 0) throw new Error(`${r.stderr || r.stdout || r.error}`); return r.stdout; };
const git = (...a) => must(run('git', a));

const at = f => join(REPO, f), text = f => readFileSync(at(f), 'utf8');
const put = (f, s) => { mkdirSync(dirname(at(f)), { recursive: true }); writeFileSync(at(f), s); };
const add = (f, s) => appendFileSync(at(f), s);
const swap = (f, a, b) => { const s = text(f), n = s.split(a).length - 1; if (n !== 1) throw new Error(`${f} 中应该有一处，实际有 ${n} 处：${a}`); writeFileSync(at(f), s.replace(a, () => b)); };
const drop = f => rmSync(at(f));
const line = (f, start) => { const l = text(f).split('\n').filter(x => x.startsWith(start)); if (l.length !== 1) throw new Error(`${f} 中应该有一行以 ${start} 开头，实际有 ${l.length} 行`); return l[0] + '\n'; };
const build = () => run(process.execPath, ['handbook/tools/build.mjs']);

const MAP = 'README.md', HOME = 'handbook/README.md', P00 = 'handbook/products/P00-overview.md', DIST = 'handbook/dist/interactive/', CLI = 'tools/src/adss/';
const LAB = 'handbook/interactive/', CARDS = LAB + 'index.html', LINKS = '<script src="assets/chapter-links.js"></script>', card = name => line(CARDS, `    <a class="card lab" href="${name}.html">`);
const row = (path, a = 'X', b = 'Y') => `| \`${path}\` | ${a} | ${b} |\n`, tests = () => line(MAP, '| `tools/tests/`');
const intoMap = s => swap(MAP, tests(), tests() + s);

const C15 = 'handbook/chapters/15-monitoring-detection-response.md', P06 = 'handbook/products/P06-detect-respond.md', C05 = 'handbook/chapters/05-ai-assisted-development.md', FILES = 'tools/src/adss/instruction_files.json';
const MATRIX = LAB + 'trust-risk-matrix.html', FINANCE = LAB + 'financial-review.html', SCOPING = LAB + 'scenario-scoping.html', T01 = 'handbook/templates/T01-ai-system-intake-review.md', T02 = 'handbook/templates/T02-ai-incident-runbook.md', T03 = 'handbook/templates/T03-ai-vendor-security-questionnaire.md';
const MATURITY = LAB + 'maturity-assessment.html';
const C07 = 'handbook/chapters/07-agent-automation.md', C12 = 'handbook/chapters/12-ai-output-security.md';
const C01 = 'handbook/chapters/01-landscape-threat-model.md', C02 = 'handbook/chapters/02-ai-governance.md', C03 = 'handbook/chapters/03-standards-compliance.md', C18 = 'handbook/chapters/18-implementation-roadmap.md', C19 = 'handbook/chapters/19-scenario-tooling.md', C26 = 'handbook/chapters/26-ai-for-data-security.md', H = 'handbook/tools/';
const OLD_LIMIT = () => { swap(MATRIX, 'var risk = limit ? 3 : r;', 'var risk = r;'); swap(MATRIX, "fin: spent ? '拒绝' : base", "fin: spent ? '拒绝' : limit ? DEC[Math.min(DEC.indexOf(base) + 1, 3)] : base"); };
const REQUIRED = () => [...text(C15).matchAll(/^\| (UC-\d{2}) \|.*\| 必选 \|/gm)].map(m => m[1]).join('、');

// [name, mistake, text that check.mjs must print; null = it must pass, options]. The pages are built again after the mistake, unless raw is set. New files are added to Git, unless untracked is set.
const CASES = [
  ['没有错误时通过', () => {}, null],

  ['01 发布目录少一个页面', () => drop(DIST + 'financial-review.html'), /缺少 interactive\/financial-review\.html/, { raw: true }],
  ['01 重建后没有把页面加入 Git', () => { git('rm', '-q', '--cached', DIST + 'financial-review.html'); git('commit', '-qm', 'x'); }, /financial-review\.html 还没有加入 Git/, { untracked: true }],
  ['01 发布目录留着旧页面', () => put(DIST + 'old.html', 'old'), /多出 interactive\/old\.html/, { raw: true }],
  ['01 重新构建会删除旧页面', () => put(DIST + 'old.html', 'old'), null],
  ['01 页面内容被改动', () => add(DIST + 'financial-review.html', '<p>x</p>'), /financial-review\.html 与构建的结果不同/, { raw: true }],

  ['02 <服务名>.env', () => put('tools/deploy/review.env', ''), /review\.env 属于指定的敏感文件类型/],
  ['02 <服务名>.env.local', () => put('tools/deploy/review.env.local', ''), /review\.env\.local 属于/],
  ...['demo.p12', 'demo.pfx', 'demo.jks', 'demo.keystore', 'demo.ppk', 'demo.pem', 'demo.key', 'id_rsa', 'id_ed25519', '.env'].map(f => [`02 ${f}`, () => put(`tools/deploy/${f}`, ''), `tools/deploy/${f} 属于指定的敏感文件类型`]),
  ['02 .gitignore 忽略同样的类型', () => {
    const names = ['a.env', 'a.env.local', '.env', 'a.p12', 'a.pfx', 'a.jks', 'a.keystore', 'a.ppk', 'a.pem', 'a.key', 'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519'], open = names.filter(f => run('git', ['check-ignore', '-q', '--no-index', `tools/${f}`]).status !== 0);
    if (open.length) throw new Error(`.gitignore 没有忽略 ${open}`);
  }, null],
  ['02 公开模板和公钥可以提交', () => { put('tools/deploy/review.env.example', ''); put('tools/deploy/id_rsa.pub', ''); }, null],
  ['02 已提交的文件被仓库的 .gitignore 忽略', () => add('.gitignore', '\ntools/examples/fleet.json\n'), /fleet\.json 已提交，但被 \.gitignore 忽略/],
  ['02 .git/info/exclude 不影响结果', () => put('.git/info/exclude', 'tools/examples/fleet.json\n'), null],
  ['02 个人的全局忽略文件不影响结果', () => { writeFileSync(join(TOP, 'ignore'), 'fleet.json\n'); writeFileSync(PERSONAL, `[core]\n\texcludesFile = ${join(TOP, 'ignore')}\n`); }, null],

  ['03 两个第 01 章', () => put('handbook/chapters/01-zzz.md', '# 01 备用方案\n'), /编号 01 有两个文件/, { build: /编号重复/ }],
  ['03 两个 P03', () => put('handbook/products/P03-zzz.md', '# P03 备用\n'), /编号 P03 有两个文件/, { build: /编号重复/ }],
  ['03 两个 T04', () => put('handbook/templates/T04-zzz.md', '# T04 备用\n'), /编号 T04 有两个文件/, { build: /编号重复/ }],
  ['03 两个 I01', () => put('handbook/industries/I01-zzz.md', '# I01 备用\n'), /编号 I01 有两个文件/, { build: /编号重复/ }],
  ['03 没有编号的章节', () => put('handbook/chapters/extra.md', '# 备用\n'), /没有以章节的编号开头/],
  ['03 新章节不在网页导航中', () => put('handbook/chapters/30-new.md', '# 30 新章节\n'), /30-new\.md 不在 NAV 中/, { build: /不在 NAV 中/ }],
  ['03 目录表的 T04 链接到 T01', () => swap(HOME, '](templates/T04-financial-review.md)', '](templates/T01-ai-system-intake-review.md)'), /目录表的 T04 应该链接到 templates\/T04/],
  ['03 目录表重复写 T04', () => { const l = line(HOME, '| T04 |'); swap(HOME, l, l + l); }, /目录表重复写了 T04/],
  ['03 T04 画在产品组', () => { const l = line(HOME, '        T04['); swap(HOME, l, ''); swap(HOME, '        D0[', l + '        D0['); }, /T04 在结构图中属于"第二部分 · 安全产品"/],
  ['03 第 04 章画在第一篇', () => { const l = line(HOME, '        C04['); swap(HOME, l, ''); swap(HOME, '        C01[', l + '        C01['); }, /04 在结构图中属于"第一篇 · 全景与治理"/],
  ['03 I01 画在分组中', () => { const l = line(HOME, '    P2 --> I01['); swap(HOME, l, '    P2 --> I01\n'); swap(HOME, '        C04[', '        I01["行业专项 I01 · 金融与交易 Agent 安全"]\n        C04['); }, /I01 在结构图中属于"第二篇 · 使用场景"/],
  ['03 第 17 章列在目录表的另一篇', () => { const l = line(HOME, '| 17 |'), k = line(HOME, '| 04 |'); swap(HOME, l, ''); swap(HOME, k, k + l); }, /17 在网页导航中属于"第四篇 · 落地与评估"，在目录表中属于"第二篇 · 使用场景"/],

  ['04 新目录只写在代码块中', () => { put('extras/x', ''); add(MAP, `\n\`\`\`\n${row('extras/')}\`\`\`\n`); }, /没有说明 extras\//],
  ['04 新目录只写在注释中', () => { put('extras/x', ''); intoMap(`<!-- ${row('extras/').trim()} -->\n`); }, /没有说明 extras\//],
  ['04 新目录写在另一张表中', () => { put('extras/x', ''); add(MAP, `\n| 位置 | 甲 | 乙 |\n|---|---|---|\n${row('extras/')}`); }, /要有一张三列的表/],
  ['04 说明是空的', () => { put('tools/new/x', ''); intoMap(row('tools/new/', '', '')); }, /tools\/new\/ 这一行有空的单元格/],
  ['04 说明只有注释', () => { put('tools/new/x', ''); intoMap(row('tools/new/', '<!-- 用途 -->')); }, /tools\/new\/ 这一行有空的单元格/],
  ['04 表中的目录不在仓库中', () => intoMap(row('tools/gone/')), /写了 tools\/gone\/，但 Git 中没有它/],
  ['04 表中的目录只在本机', () => { put('tools/local/x', ''); intoMap(row('tools/local/')); }, /写了 tools\/local\/，但 Git 中没有它/, { untracked: true }],
  ['04 重复的行', () => intoMap(tests()), /重复写了 tools\/tests\//],
  ['04 少一行', () => swap(MAP, tests(), ''), /没有说明 tools\/tests\//],
  ['04 没有空格的表格', () => { const l = tests(); swap(MAP, l, l.replace(/ *\| */g, '|')); }, null],

  ['05 别的页面的例外', () => add(MAP, '\n`docs/safety.md`\n'), /README\.md 写了不存在的路径 docs\/safety\.md/],
  ['05 不存在的 CI 文件', () => add(MAP, '\n`.github/workflows/wrong.yml`\n'), /不存在的路径 \.github\/workflows\/wrong\.yml/],
  ['05 新的一级目录中不存在的文件', () => { put('extras/x', ''); intoMap(row('extras/')); add(MAP, '\n`extras/y`\n'); }, /不存在的路径 extras\/y/],
  ['05 不存在的 ./ 路径', () => add(HOME, '\n`./docs/WRONG.md`\n'), /handbook\/README\.md 写了不存在的路径 \.\/docs\/WRONG\.md/],
  ['05 从根目录算才存在的 ./ 路径', () => add(HOME, '\n`./handbook/README.md`\n'), /handbook\/README\.md 写了不存在的路径 \.\/handbook\/README\.md/],
  ['05 正确的 ./ 和 ../ 路径', () => add(HOME, '\n`./docs/WRITING-GUIDE.md` `../tools/README.md` `../docs/`\n'), null],
  ['05 没有用到的例外', () => swap('docs/research/notes-products-pentest.md', '`docs/safety.md`', '那个文件'), /路径例外没有用到/],

  ['06 两篇文档只互相引用', () => { put('docs/a.md', '[B](b.md)\n'); put('docs/b.md', '[A](a.md)\n'); }, /没有写 docs\/a\.md[\s\S]*没有写 docs\/b\.md/],
  ['06 调研目录中只互相引用', () => { put('docs/research/a.md', '[B](b.md)\n'); put('docs/research/b.md', '[A](a.md)\n'); }, /没有列出 docs\/research\/a\.md[\s\S]*没有列出 docs\/research\/b\.md/],
  ['06 只在注释中引用', () => { put('docs/a.md', 'a\n'); add(MAP, '\n<!-- [A](docs/a.md) -->\n'); }, /没有写 docs\/a\.md/],
  ['06 调研目录只在注释和代码块中列出', () => { put('docs/research/a.md', 'a\n'); add('docs/research/README.md', '\n<!-- [A](a.md) -->\n\n```\n[A](a.md)\n```\n'); }, /没有列出 docs\/research\/a\.md/],
  ['06 只有未跟踪的文件引用', () => { put('docs/a.md', 'a\n'); git('add', 'docs/a.md'); put('scratch.md', '[A](docs/a.md)\n'); }, /没有写 docs\/a\.md/, { untracked: true }],
  ['06 子目录的 README 没有加入 Git', () => { put('docs/new/a.md', 'a\n'); git('add', 'docs/new/a.md'); put('docs/new/README.md', '[A](a.md)\n'); intoMap(row('docs/new/')); }, /docs\/new\/README\.md 没有列出 docs\/new\/a\.md/, { untracked: true }],
  ...['agent-payments.md', 'axivow.md'].map(f => [`06 调研目录漏了 ${f}`, () => swap('docs/research/README.md', line('docs/research/README.md', `| [${f}]`), ''), `没有列出 docs/research/${f}`]),

  ...[['mcphub', '`gate`、`mcphub`', '`gate`'], ['aiclient', '`baseline`、`aiclient`', '`baseline`']].map(([c, a, b]) => [`07 P00 漏了 ${c}`, () => swap(P00, a, b), `命令 ${c} 已在 ${c}.py 中注册，但 P00 第 3 节没有写`, { sync: true }]),
  ['07 P00 漏了公共入口 people', () => swap(P00, line(P00, '| `people` |'), ''), /命令 people 已在 people\.py 中注册/, { sync: true }],
  ['07 代码增加了命令', () => swap(CLI + 'people.py', 'def register(sub) -> None:\n', 'def register(sub) -> None:\n    sub.add_parser("newcmd")\n'), /命令 newcmd 已在 people\.py 中注册/],
  ['07 P00 写了没有的命令', () => swap(P00, '`gate`、`mcphub`', '`gate`、`mcphub`、`gone`'), /写了命令 gone，但代码没有注册/, { sync: true }],
  ['07 名称不是字面量的注册', () => swap(CLI + 'people.py', 'def register(sub) -> None:\n', 'def register(sub) -> None:\n    n = "newcmd"\n    sub.add_parser(n)\n'), /读不出注册的命令：people\.py/],
  ['07 tools/README.md 的命令表过期', () => swap(P00, '`gate`、`mcphub`', '`gate`'), /tools\/README\.md 的派生内容过期/],

  ['17 新工具没有写进 labs.mjs', () => put(LAB + 'new-tool.html', '<p>x</p>'), /new-tool 只在左侧/],
  ['17 labs.mjs 写了没有的工具', () => drop(LAB + 'trust-risk-matrix.html'), /trust-risk-matrix/, { build: /ENOENT/ }],
  ['17 工具没有卡片', () => swap(CARDS, card('financial-review'), ''), /卡片: financial-review 只在左侧/, { build: /没有 financial-review 的卡片/ }],
  ['17 卡片在注释中', () => { const c = card('financial-review'); swap(CARDS, c, `<!-- ${c.trim()} -->\n`); }, /卡片: financial-review 只在左侧/, { build: /没有 financial-review 的卡片/ }],
  ['17 卡片没有描述', () => { const c = card('financial-review'); swap(CARDS, c, c.replace(/<span class="d">.*?<\/span>/, '<span class="d"> </span>')); }, /financial-review 的卡片没有描述/, { build: /没有描述/ }],
  ['17 重复的卡片', () => { const c = card('financial-review'); swap(CARDS, c, c + c); }, /有重复的卡片/],
  ['17 卡片的名称不同', () => swap(CARDS, '<span class="t">成熟度自评</span>', '<span class="t">自评</span>'), /maturity-assessment 的名称不同/],
  ['17 工具数量过期', () => swap(HOME, '7 个交互工具', '6 个交互工具'), /handbook\/README\.md 的派生内容过期/],
  ['17 网页元数据的工具数量过期', () => swap('handbook/tools/shell-head.html', '7 个交互工具', '6 个交互工具'), /shell-head\.html 的派生内容过期/],
  ['17 工具自己写导航代码', () => swap(LAB + 'trust-risk-matrix.html', LINKS, `${LINKS}<script>window.parent.postMessage({cexNavMd:'x'},'*')</script>`), /trust-risk-matrix\.html 自己写了打开章节的代码/],
  ['17 工具有章节链接但没有共用代码', () => swap(LAB + 'trust-risk-matrix.html', LINKS, ''), /trust-risk-matrix\.html 有章节链接，但没有/],

  ['10 超限时把决策升一级，T1 × R0', OLD_LIMIT, /T1 × R0，单次参数超限：页面是 记录后放行，第 07 章是 人工确认/],
  ['10 超限时把决策升一级，T3 × R0', OLD_LIMIT, /T3 × R0，单次参数超限：页面是 人工确认，第 07 章是 拒绝/],
  ['10 累计额度用完后仍然问人', () => swap(MATRIX, "fin: spent ? '拒绝' : base", 'fin: base'), /累计额度用完时没有拒绝：T0 × R0/],
  ['10 会话污染后页面不降级', () => swap(MATRIX, 'var eff = taint ? 4 : tier;', 'var eff = tier;'), /T0 × R2，会话已污染：页面是/],
  ['15 换版本后旧证据仍然计为通过', () => swap(FINANCE, "version:'版本', ", ''), /金融评估：version 变化后，旧的通过项仍然计为通过/],
  ['15 换能力后旧证据仍然计为通过', () => swap(FINANCE, '`能力：${has(CAPS)}`, ', ''), /金融评估：trade 变化后，旧的通过项仍然计为通过/],
  ['15 备注改变验收范围', () => swap(FINANCE, "audience:'服务对象'}", "audience:'服务对象', note:'备注'}"), /备注不应该改变验收范围/],
  ['15 只改证据就算重新确认', () => swap(FINANCE, "state: current(item, scope) === 'recheck' ? 'recheck' : item.state}", 'state: item.state, scope}'), /只有人重新选择结论才算重新确认/],
  ['15 定级工具和 K24、K01 不同', () => put('tools/tests/scoping_samples.json', text('tools/tests/scoping_samples.json').replace('"name": "内部业务流程", "level": "S2"', '"name": "内部业务流程", "level": "S1"')), /样本"内部业务流程"定为 S2，K24 和 K01 是 S1/],

  ['18 没有写是哪一章', () => add(CLI + 'guard.py', '\n# follows handbook 4.5\n'), /guard\.py 写了"handbook 4\.5"，没有说明是哪一章/],
  ['18 没有的节', () => add(CLI + 'guard.py', '\n# handbook chapter 01, section 4.9\n'), /第 01 章没有第 4\.9 节/],
  ['18 没有的节（中文）', () => add('tools/examples/gateway.yaml', '\n# 见第 07 章 6.9 节\n'), /gateway\.yaml 写了"第 07 章 6\.9 节"，但第 07 章没有/],
  ['18 没有的节（倒写）', () => add('handbook/tools/terms.mjs', '\n// section 9.9 of chapter 15\n'), /第 15 章没有第 9\.9 节/],
  ['18 没有的章', () => add(CLI + 'guard.py', '\n# handbook 77\n'), /不存在的第 77 章/],
  ['18 正确的引用', () => add(CLI + 'guard.py', '\n# handbook chapter 01, section 4.2. 第 01 章第 5 节。handbook 14 (AUD-25)\n'), null],

  ['19 不完整的用例名单说明 DET-10', () => swap(C15, '（阶段性名单，不代表 DET-10 符合）', '（DET-10）'), /15-monitoring.*名单与 5\.3 节的必选用例不同：缺少 UC-02/],
  ['19 产品页写不完整的名单', () => add(P06, '\nUC-01 至 UC-17 满足 DET-10。\n'), /P06-.*缺少 UC-18、UC-19、UC-20、UC-21 多出 UC-08/],
  ['19 必选用例改变后，完整的名单也要改', () => { add(P06, `\n${REQUIRED()}满足 DET-10。\n`); swap(C15, line(C15, '| UC-20 |'), line(C15, '| UC-20 |').replace('| 必选 |', '| 可选 |')); }, /P06-.*多出 UC-20/],
  ['19 完整的名单和阶段性名单可以写', () => { add(P06, `\n${REQUIRED()}满足 DET-10。\n\n先上线 UC-01（阶段性名单，不代表 DET-10 符合）。\n`); }, null],

  ['20 代码的识别清单少一种文件', () => swap(FILES, '".cursorrules", ', ''), /规则文件: \.cursorrules 只在左侧/],
  ['20 第 05 章的识别清单少一种文件', () => swap(C05, '`.cursorrules`、', ''), /规则文件: \.cursorrules 只在右侧/, { sync: true }],
  ['20 文件归入了不同的类别', () => { swap(C05, '、`.mcp.json` |', ' |'); swap(C05, '| 说明文件 | `README`', '| 说明文件 | `.mcp.json`、`README`'); }, /Agent 配置: \.mcp\.json 只在右侧[\s\S]*说明文件: \.mcp\.json 只在左侧/],
  ['20 表中少一个类别', () => swap(C05, line(C05, '| 说明文件 |'), ''), /第 05 章 1\.2 节的表没有"说明文件"一行/],
  ...['scan', 'prgate', 'hook'].map(m => [`20 ${m} 不用共用的清单`, () => writeFileSync(at(`${CLI}${m}.py`), text(`${CLI}${m}.py`).replaceAll('instruction_files', 'own_files')), `${m}.py 没有使用共用的识别清单`]),
  ['21 引用的字段不存在', () => add(T01, '\n填写第 8 部分的"批准的等级"。\n'), /T01-.*第 8 部分没有字段"批准的等级"/],
  ['21 字段被删除后，引用它的模板也要改', () => swap(T01, line(T01, '| 批准的最高数据等级 |'), ''), /T01 第 8 部分没有字段"批准的最高数据等级"/],
  ['26 T03 退出条款不再是条件性关键题', () => { const l = line(T03, '| P-03、P-08 |'); swap(T03, l, ''); }, /条件性关键题缺少 P-03（数据的返还和删除）/],
  ['26 T03 接受时不看条件性关键题', () => swap(T03, '，并且适用的条件性关键题（第 Q.1 部分）没有 0 分', ''), /第 3 步没有检查条件性关键题/],
  ['26 T03 条件性关键题指向不存在的问题', () => swap(T03, '| P-10 | 供应商停止', '| P-11 | 供应商停止'), /第 Q\.1 部分的 P-10 不是问卷中的问题/],

  ['21 另一份模板的字段改名', () => swap(T03, '| 允许处理的最高数据分级 |', '| 数据分级 |'), /T01-.*T03 第 S 部分没有字段"允许处理的最高数据分级"/],
  ['21 两个字段中有一个不存在', () => add(T01, '\n见 [T03](T03-ai-vendor-security-questionnaire.md) 第 0 部分的"问卷编号"和"问卷日期"。\n'), /第 0 部分没有字段"问卷日期"/],
  ['21 引用的部分不存在', () => add(T02, '\n见第 9.9 部分。\n'), /T02 没有第 9\.9 部分/],
  ['21 引用字段时没有写引号', () => add(T01, '\n数据不超过第 8 部分批准的等级。\n'), /引用字段时写成 第 8 部分的"字段名"/],
  ['21 章节引用模板时没有链接', () => add(C15, '\n见 T02 第 8 部分。\n'), /没有链接到模板/],
  ['21 正确的引用', () => { add(T01, '\n第 8 部分的"批准的场景等级"来自 [T03](T03-ai-vendor-security-questionnaire.md) 第 S 部分的"允许的场景风险等级"。先完成第 5 部分，再填写。\n'); add(C15, '\n见 [T02](../templates/T02-ai-incident-runbook.md) 第 9.1 部分的"事件编号"。\n'); }, null],

  ['10 AGT-17 只看 Agent 之间的通信', () => swap(SCOPING, "combined:['多个工具或 Agent 共同完成的任务','AGT-17']", "combined:['多个工具或 Agent 共同完成的任务','AGT-06']"), /单 Agent 多工具的组合任务没有选出 AGT-17/],
  ['10 两个事实中后一个覆盖前一个', () => swap(SCOPING, 'if (!old || rank[value] > rank[old.value])', 'if (true)'), /单 Agent 多工具的组合任务没有选出 AGT-17/],
  ['10 单工具的独立任务也选出 AGT-17', () => swap(SCOPING, "if (p==='AGT' && !f.scen", "if (id==='AGT-17') status='条件命中';\n      else if (p==='AGT' && !f.scen"), /单工具的独立任务误选了 AGT-17/],

  ['10 S1 不要求技术事实触发的控制', () => swap(SCOPING, "base || (must && cond && cond.value!=='no') || (lv>=2", 'base || (lv>=2'), /S1 \+ 本地 stdio MCP没有选出 AGT-18/],
  ['10 条件中少了 AGT-18', () => swap(SCOPING, "'AGT-04 AGT-18'", "'AGT-04'"), /S1 \+ 本地 stdio MCP没有选出 AGT-18/],
  ['10 自建 Agent 读取 T4 不要求隔离', () => swap(SCOPING, "rule('APP-07'", "if (lv>1) rule('APP-07'"), /S1 \+ 读取 T4 的自建 Agent没有选出 APP-07/],
  ['10 条件引用不存在的控制', () => swap(SCOPING, "'MDL-04 SCM-07'", "'MDL-04 SCM-97'"), /引用了不存在的控制 SCM-97/],
  ['10 没有依据的否仍然算否', () => swap(SCOPING, "else if (noBasis('exposure'))", 'else if (false)'), /样本"开放范围没有依据"定为 S1/],
  ['10 T01 少问一个技术事实', () => swap(T01, '　- [ ] 写入会话记忆', ''), /定级工具的控制适用条件与 T01 第 14 部分/],

  ...[['由用户在新会话中重新发起。', '换会话不提高来源等级'], ['拆分后的结构化结果只能降为 T3。', '来源等级随派生的数据'], ['不可信标记在本会话保留，不跨会话传播。', '来源等级随派生的数据'], ['S1 场景只要求基线。', 'S1 场景还要实施']].map(([s, why]) => [`25 ${s}`, () => add(C15, `\n${s}\n`), why]),
  ['25 正确的写法', () => add(C15, '\n只换一个新会话不够。由用户核对后，作为新任务重新发起。结构化结果保留 T4。S1 场景要求基线和技术事实触发的必须控制。\n'), null],

  ...['R3 一律人工确认。', 'R3 操作全部人工确认。', 'R3 强制人工确认。', 'R3 操作执行前必须经过人工确认。', '所有 R3 调用都要人工批准。', '每个 R3 操作经过人工确认。'].map(s => [`22 ${s}`, () => add(C15, `\n${s}\n`), /15-monitoring.*矩阵拒绝 T3、T4 触发的 R3/]),
  ['22 交互工具中的简写', () => add(FINANCE, '<p>R3 操作人工确认</p>'), /financial-review\.html 写了"R3 操作人工确认"/],
  ['22 正确的写法', () => add(C15, '\nR3 一律按矩阵人工确认或拒绝。T0–T2 触发的 R3 必须人工确认，T3、T4 触发的 R3 直接拒绝。R3 操作始终需要人工确认或被拒绝。指标是 R3 人工确认率。\n'), null],

  ...['必须', '不得', '只能', '不计入', '应该'].map(w => [`23 理由中写"${w}"`, () => { const l = line(C12, '- **OUT-06**'); swap(C12, l, l.replace('理由：', `理由：地址${w}先检查。`)); }, new RegExp(`OUT-06 的理由中有规范用语"${w}"`), { sync: true }]),
  ['23 列表中的定义行', () => { const l = line(C05, '- **DEV-06**'); swap(C05, l, l.replace('理由：', '理由：不能跳过确认。')); }, /DEV-06 的理由中有规范用语"不能"/, { sync: true }],
  ...[['每年演练一次（建议值）。', '每年演练'], ['有效期 ≤ 90 天。', '≤ 90'], ['字段至少包括：时间、会话。', '至少包括'], ['要求：先检查。', '要求：'], ['每天比较一次。', '每天比较'], ['24 小时内完成。', '24 小时内完成']].map(([s, w]) => [`27 理由中写具体要求"${s}"`, () => { const l = line(C12, '- **OUT-06**'); swap(C12, l, l.replace('证据：', `${s}证据：`)); }, `OUT-06 的理由中有具体要求"${w}`, { sync: true }]),
  ['27 理由中的事实可以有数字', () => { const l = line(C12, '- **OUT-06**'); swap(C12, l, l.replace('证据：', '至少有三起公开事件与此有关。漏洞可能在公布后一天内被利用。2026 年有 3 个事件在 24 小时内被发现。证据：')); }, null, { sync: true }],
  ['27 要求中可以写数值', () => { const l = line(C12, '- **OUT-06**'); swap(C12, l, l.replace('理由：', '每年演练一次（建议值）。理由：')); }, null, { sync: true }],

  ['28 最小配置比矩阵宽', () => swap(C07, line(C07, '| T4 | 记录后放行 | 人工确认 |'), '| T4 | 记录后放行 | 记录后放行 | 不开放 | 不开放 |\n'), /最小配置：T4 × R1 写"记录后放行"，4\.0\.2 节的矩阵是"人工确认"/],
  ['28 最小配置开放了 R2 但不确认', () => swap(C07, line(C07, '| T3 | 记录后放行 | 记录后放行 |'), '| T3 | 记录后放行 | 记录后放行 | 放行 | 不开放 |\n'), /最小配置：T3 × R2 写"放行"/],
  ['28 最小配置少一行', () => swap(C07, line(C07, '| T2 | 放行 | 记录后放行 |'), ''), /第 07 章最小配置表的触发来源/],
  ['28 最小配置改回两条硬规则', () => add(C19, '\n先只实现两条硬规则。\n'), /写了"两条硬规则"/],
  ['28 最小配置开放一格并与矩阵相同', () => swap(C07, line(C07, '| T3 | 记录后放行 | 记录后放行 |'), '| T3 | 记录后放行 | 记录后放行 | 人工确认 | 不开放 |\n'), null],

  ['29 关键项缺失时不封顶', () => swap(MATURITY, 'level: missing.length ? 1 : level', 'level: level'), /缺少关键项 GOV-01（GC-01），其他全部已实施，得到 ML4/],
  ['29 关键项写"部分"也算做到', () => swap(MATURITY, "valueOf(ans, it) !== 1 && valueOf(ans, it) !== 'na'; }); }", "valueOf(ans, it) === 0; }); }"), /缺少关键项 GOV-01（GC-01），其他全部已实施，得到 ML4/],
  ['29 关键项的标记被取消', () => { const l = line(C18, '| GOV-01 | '); swap(C18, l, l.replace('**关键项**。', '')); }, /并且包括资产清单（GOV-01）/, { sync: true }],
  ['29 新的关键项没有检查项', () => { const l = line(C18, '| IAM-09 | '); swap(C18, l, l.replace('| IAM-09 | ', '| IAM-09 | **关键项**。')); }, /关键项 IAM-09 要有一个 ML2 的检查项/, { sync: true }],
  ['29 标记改变后没有运行 sync', () => { const l = line(C18, '| IAM-09 | '); swap(C18, l, l.replace('| IAM-09 | ', '| IAM-09 | **关键项**。')); }, /17-audit-checklist-maturity\.md/],
  ['29 甲组的关键项可以选不适用', () => swap(MATURITY, "return g !== '' && g !== '甲';", "return g !== '';"), /关键项 GOV-01 选"不适用"时得到 ML4/],
  ['29 没有 Agent 时关键项不能选不适用', () => swap(MATURITY, "return g !== '' && g !== '甲';", 'return false;'), /关键项 AGT-08 选"不适用"时得到 ML1/],

  ['30 T03 只有自报材料也能接受', () => swap(T03, '，并且四项关键结论的独立取证结果都是"已核实"或不适用，见第 Q.2 部分', ''), /"接受"没有要求独立取证/],
  ['30 T03 少一项独立取证', () => swap(T03, line(T03, '| 数据驻留 | C-01'), ''), /T03 独立取证的关键结论/],
  ['30 T03 独立取证引用没有的问题', () => swap(T03, '| 子处理者 | D-01、P-06 |', '| 子处理者 | D-01、P-60 |'), /引用了不存在的问题 P-60/],
  ['30 T03 结论不记录独立取证', () => swap(T03, line(T03, '| 关键结论的独立取证'), ''), /第 S 部分没有记录独立取证的结果/],

  ['31 调研快照没有写截止日期', () => swap('docs/research/axivow.md', '> 调研快照，截至 2026-12-15，不再更新。\n', ''), /axivow\.md 是调研快照：标题下面要写/],
  ['31 调研快照的日期与目录不同', () => swap('docs/research/axivow.md', '截至 2026-12-15，', '截至 2026-12-25，'), /文件写 2026-12-25，README\.md 写 2026-12-15/],
  ['31 持续维护的文件写成快照', () => swap('docs/research/components.md', '# 组件调研：K01 至 K33\n', '# 组件调研：K01 至 K33\n\n> 调研快照，截至 2026-12-07，不再更新。\n'), /components\.md 写了快照的截止日期，却列在/],
  ['31 新的调研文件不说明属于哪一类', () => { put('docs/research/a.md', '# A\n'); add('docs/research/README.md', '\n[A](a.md)\n'); }, /要把 a\.md 写进"目录（持续维护）"或"调研快照"中的一个/],

  ['23 要求和证据中可以写规范用语', () => { const l = line(C12, '- **OUT-06**'); swap(C12, l, l.replace('理由：', '不得跳过检查。理由：').replace('证据：', '证据：必须附日期；')); }, null, { sync: true }],

  ['24 发布的工具链接到没有发布的文件', () => swap('handbook/tools/build.mjs', `.replaceAll('href="index.html"', 'href="../index.html#labs"')`, ''), /interactive\/scenario-scoping\.html 的链接 index\.html 没有目标/],
  ['24 工具链接到没有的位置', () => swap('handbook/tools/build.mjs', '../index.html#labs"\')', '../index.html#tools"\')'), /的链接 \.\.\/index\.html#tools 没有目标/],
  ['24 工具链接到没有的章节', () => swap(SCOPING, '<a href="../chapters/02-ai-governance.md">', '<a href="../chapters/02-gone.md">'), /scenario-scoping\.html 的链接 \.\.\/chapters\/02-gone\.md 没有目标/],
  ['24 工具引用没有打包的文件', () => add(FINANCE, '<img src="assets/x.png">'), /financial-review\.html 的链接 assets\/x\.png 没有目标/],
  ['24 正确的链接', () => add(FINANCE, '<a href="scenario-scoping.html">a</a><a href="../index.html#c07/4">b</a><a href="https://example.com/x">c</a><a href="#x">d</a><!-- <a href="gone.html"> -->'), null],

  ['20 两边同时增加一种文件', () => { swap(C05, '`.cursorrules`、', '`.cursorrules`、`.newrules`、'); swap(FILES, '".cursorrules", ', '".cursorrules", ".newrules", '); }, null],

  ['32 样板 A 没有业务验收附件', () => swap(C19, line(C19, '| A-T5 '), ''), /样板 A：没有独立的业务验收附件/],
  ['32 只在正文提到业务验收', () => { swap(C19, line(C19, '| B-T5 '), ''); swap(C19, '**决定 B-D，D6**。', '业务验收已经完成。\n\n**决定 B-D，D6**。'); }, /样板 B：没有独立的业务验收附件/],
  ['32 业务验收的列与 T01 不同', () => swap(T01, '| 现有流程 | 预期改善 | 不可接受的损失 |', '| 现有流程 | 预期改善 | 最大损失 |'), /业务验收表的列与 T01 第 1\.1 部分不同/],
  ['32 业务验收不通过仍然批准', () => swap(C19, '委员会主席签署拒绝。', '委员会主席批准上线。'), /C-T4 不通过，决定却不是拒绝/],
  ['32 未验证写成没有期限的批准', () => swap(C19, '所以只批准到 D36，不批准推广', '仍然批准推广'), /A-T5 未验证，决定要写成有期限和退出条件的试点/],
  ['32 没有数字却写通过', () => swap(C19, '未验证：D6 时还没有试点数据 | 用时没有减少，或返工率高于试点前；最迟 D36 判定 | 研发主管 | 未验证 |', '安全测试全部通过 | 用时没有减少 | 研发主管 | 通过 |'), /A-T5 写了通过，但实测结果没有数字/],
  ['32 矩阵把 K07 写成无条件必需', () => swap(C19, '○ Agent 与自动化、R2 或更高操作', '●'), /样板 B（只读问答）不应该需要 K07/],
  ['32 矩阵把 K27 写成无条件必需', () => swap(C19, line(C19, '| K27 '), '| K27 工作流编排审计 | ○ 工作流编排平台 |  | ● | ○ 工作流编排平台 |  |\n'), /样板 B（只读问答）不应该需要 K27/],
  ['32 矩阵的条件不是工具中的名称', () => swap(C19, '○ Agent 与自动化、R2 或更高操作', '○ Agent 与自动化、比较重要时'), /条件"比较重要时"不是定级工具中的名称/],
  ['32 矩阵漏掉 Agent 需要的 K07', () => swap(C19, '○ Agent 与自动化、R2 或更高操作', ''), /样板 C（Agent 发信）应该需要 K07/],

  ['33 T01 少一个触发条件', () => swap(T01, line(T01, '| 欧盟市场 |'), ''), /T01 第 4\.1 部分: 欧盟市场 CMP-07 只在左侧/],
  ['33 T01 没有待确认', () => swap(T01, '| 数据出境 | 包括调用境外模型 API | ☐ 是　☐ 否　☐ 待确认 |', '| 数据出境 | 包括调用境外模型 API | ☐ 是　☐ 否 |'), /"数据出境"没有是、否、待确认三个选项/],
  ['33 数据出境没有选出 CMP-06', () => swap(SCOPING, "for (const [key,[label,ids]] of Object.entries(duties)) rule(ids,label,f[key] || 'unknown');", ''), /S1 \+ 数据出境没有选出 CMP-06 和 CMP-02/],
  ['33 待确认被当作否', () => swap(SCOPING, "Object.entries(duties)) rule(ids,label,f[key] || 'unknown');", "Object.entries(duties)) rule(ids,label,f[key]==='yes' ? 'yes' : 'no');"), /数据出境待确认时，CMP-06 显示/],
  ['33 义务判定只看 S 等级', () => swap(SCOPING, "open.length || lv>=2?'yes':'no'", "lv>=2?'yes':'no'"), /待确认时，没有要求义务判定（CMP-02）/],
  ['33 签字不区分判定和准入', () => swap(T01, '### 17.2 最终准入签字', '最终准入签字'), /没有分开"参与义务判定"和"最终准入签字"/],

  ['34 任务单列出全部控制', () => swap(SCOPING, "if (x.active && x.status!=='待确认'", "if (x.status!=='待确认'"), /S1 的任务单有 \d+ 行/],
  ['34 任务单丢掉待确认的事实', () => swap(SCOPING, "if ((f[k] || 'unknown')==='unknown') out.push({kind:'待确认'", "if (false) out.push({kind:'待确认'"), /任务单没有列出待确认的/],
  ['34 企业共用基线不再列出', () => swap(SCOPING, "rows.filter(x => x.group==='甲' && !PER_SCENARIO[x.id])", "rows.filter(x => x.group==='甲' && x.id==='GOV-05')"), /S1 的(候选控制|任务单)/],

  ['35 首周的表没有前置条件', () => swap(C18, '| 天 | 谁 | 前置条件 | 做什么 |', '| 天 | 谁 | 说明 | 做什么 |'), /没有"前置条件"和"未满足时怎么办"两列/],
  ['35 不告知就检测电脑', () => swap(C18, '企业检测电脑之前，USE-17 的告知和个人信息保护影响评估已经完成，日期早于启用日期', '没有'), /前置条件没有写 USE-17 的告知和评估/],
  ['35 只写一名负责人', () => swap(C18, '每一项分别写业务责任人和技术责任人，本人确认', '每一项写一名负责人'), /没有分别登记业务责任人和技术责任人/],

  ['36 M1 只报已登记场景的比例', () => swap(C18, '| 登记覆盖率 | ≥ 95% |', '| 已登记场景中有负责人的比例 | 100% |'), /M1 应该分开报告的指标/],
  ['36 第 02 章没有定义发现覆盖率', () => swap(C02, '| 发现覆盖率 |', '| 来源覆盖率 |'), /"发现覆盖率"在第 02 章第 8 节没有定义/],
  ['36 已签署和验证通过混在一起', () => swap(C18, '| 已签署，未验证 |', '| 已签署 |'), /没有单独统计"已签署，未验证"/],

  ['37 只降低概率的措施写成根本的办法', () => swap(H + 'layers.mjs', "'AGT-07 AGT-08 AGT-09 APP-08 APP-11'", "'AGT-07 AGT-08 AGT-09 APP-07 APP-08 APP-11'"), /把 APP-07 写成"根本的办法"，但它只降低概率/, { sync: true }],
  ['37 消除条件没有写前提', () => swap(H + 'effects.mjs', "'每个资源都校验受众；网关不透传令牌'", "''"), /IAM-06 写了"消除条件"，但没有写前提/, { sync: true }],
  ['37 消除条件的反例测试不存在', () => swap(H + 'effects.mjs', 'test_governance.py::test_token_exchange', 'test_governance.py::test_nothing'), /IAM-06 的反例测试不存在/, { sync: true }],
  ['37 消除条件的措施写成只能减轻', () => { swap(H + 'layers.mjs', "'PPL-04 PPL-05 AGT-13'", "'PPL-04 PPL-05'"); swap(H + 'layers.mjs', "'BIZ-09 AGT-12 CMP-05 PPL-01", "'AGT-13 BIZ-09 AGT-12 CMP-05 PPL-01"); }, /把 AGT-13 写成"只能减轻"，但它消除条件/, { sync: true }],
  ['37 部署前提没有验证却写已验证', () => swap(H + 'paths.mjs', "normal: '脱敏后仍能调用；没有测量回答质量', verdict: '只验证了机制'", "normal: '脱敏后仍能调用；没有测量回答质量', verdict: '已验证'"), /部署前提"全部模型调用经过网关"没有验证，结论不能写"已验证"/, { sync: true }],
  ['37 没有产品的控制漏了归类', () => swap(P00, 'GOV-05、GOV-09、', 'GOV-09、'), /没有产品的控制与 P00 第 1\.2 节: GOV-05 只在左侧/, { sync: true }],
  ['37 有产品的控制写成没有产品', () => swap(P00, 'GOV-05、GOV-09、', 'GOV-01、GOV-05、GOV-09、'), /没有产品的控制与 P00 第 1\.2 节: GOV-01 只在右侧/, { sync: true }],
  ['37 手工改四类的数量', () => swap(P00, '由组织流程落实 51 条', '由组织流程落实 60 条'), /P00-overview\.md 的派生内容过期/],

  ['正例 32 样板 A 补上实测数字后写通过', () => { swap(C19, '未验证：D6 时还没有试点数据', 'D36 测得中位用时 4 小时，返工率没有上升'); swap(C19, '研发主管 | 未验证 |', '研发主管 | 通过 |'); }, null, { sync: true }],
  ['正例 32 一种能力只加一个工具中的条件', () => swap(C19, '○ Agent 与自动化、R2 或更高操作', '○ Agent 与自动化、R2 或更高操作、远程 MCP 服务'), null, { sync: true }],
  ['正例 33 改写触发条件的说明', () => swap(T01, '| 数据出境 | 包括调用境外模型 API |', '| 数据出境 | 包括使用境外的模型 API |'), null],
  ['正例 34 改写任务单的证据说明', () => swap(SCOPING, "'资产登记号'", "'资产清单中的编号'"), null],
  ['正例 35 改写未满足时的做法', () => swap(C18, '不启用。继续用采购、报销、SSO 和自报补充清单。', '不启用。先用采购和自报补充清单。'), null],
  ['正例 36 企业调整登记覆盖率的目标', () => swap(C18, '| 登记覆盖率 | ≥ 95% |', '| 登记覆盖率 | ≥ 90% |'), null],
  ['正例 37 改写消除条件的前提', () => swap(H + 'effects.mjs', "'每个资源都校验受众；网关不透传令牌'", "'每个资源都校验受众；任何一层都不透传令牌'"), null, { sync: true }],
  ['38 商业产品配内部系统的指标', () => swap(C26, '商业产品：未找到同口径测评。厂商内部系统另有自报结果，见 4.2 节，不用于产品效果比较 |', '精确率最高 92%〔内部系统，自报〕 |'), /Databricks 数据分类 是商业产品，但数字测的是内部系统/],
  ['38 数字没有写明谁测的', () => swap(C26, '准确率 98%，没有方法〔商业产品，自报〕', '准确率 98%'), /Varonis 的"准确率 98%"没有写明被测对象和谁测的/],
  ['38 只改下次核对的日期', () => swap(C26, '下次核对：2027 年 3 月', '下次核对：2027 年 6 月'), /第 26 章：下次核对是 2027 年 6 月，但结论最后核对于 2026 年 12 月/],
  ['38 重新核对结论后可以改日期', () => { swap(C26, '下次核对：2027 年 3 月', '下次核对：2027 年 6 月'); swap(C26, '> 结论核对：2026 年 12 月', '> 结论核对：2027 年 3 月'); }, null],
];

/** Every local module that Node really loads for a build changes the fingerprint. V8 lists the modules, so this does not repeat the search in sources.mjs. */
function fingerprint() {
  const cover = join(TOP, 'cover');
  must(run(process.execPath, ['handbook/tools/build.mjs', '--out', join(TOP, 'pages')], REPO, { NODE_V8_COVERAGE: cover }));
  // On macOS the temporary folder is a link, and V8 gives the real path. So look at the end of the path
  const loaded = [...new Set(readdirSync(cover).flatMap(f => JSON.parse(readFileSync(join(cover, f), 'utf8')).result.map(r => decodeURIComponent(r.url).match(/\/repo\/(handbook\/tools\/[^/]+\.mjs)$/)?.[1]).filter(Boolean)))];
  const hash = () => must(run(process.execPath, ['--input-type=module', '-e', `import { sourcesHash } from ${JSON.stringify(pathToFileURL(at('handbook/tools/sources.mjs')).href)}; console.log(sourcesHash(process.argv[1]))`, at('handbook')]));
  const before = hash(), missed = loaded.filter(f => { const s = text(f); add(f, '\n// changed\n'); const same = hash() === before; writeFileSync(at(f), s); return same; });
  if (loaded.length < 3 || !loaded.includes('handbook/tools/build.mjs')) return `没有读到构建加载的模块：${loaded}`;
  return missed.length ? `改了这些模块，指纹没有变：${missed.join('、')}` : '';
}

/** The text of every checkbox in chapter 17 of the built page, as the browser gives it. */
const checklist17 = () => {
  const { docs } = runInNewContext(`(${text('handbook/dist/index.html').match(/const DATA = (.*);$/m)[1]})`);
  return [...docs.c17.html.matchAll(/<li><input [^>]*type="checkbox"[^>]*>([\s\S]*?)<\/li>/g)].map(m => m[1].replace(/<[^>]+>/g, ''));
};

/** Ticks stay with their control when the list changes. The texts come from pages that are really built. */
function ticks() {
  const F = 'handbook/chapters/17-audit-checklist-maturity.md', row = id => line(F, `- [ ] **${id}**`), at = (items, k) => items.findIndex(i => i.key === k);
  must(build());
  const before = checkItems(checklist17()), n = text(F).match(/^- \[ \] \*\*[A-Z]{3}-\d\d\*\*/gm).length;
  if (before.length !== n || !before.every(i => /^[A-Z]{3}-\d\d$/.test(i.key))) return `第 17 章有 ${n} 条控制，网页中读到 ${before.length} 条，其中有编号的 ${before.filter(i => /^[A-Z]{3}-\d\d$/.test(i.key)).length} 条`;
  const stored = saveChecks(Object.fromEntries(before.filter(i => ['SCM-11', 'SCM-12', 'DEV-02'].includes(i.key)).map(i => [i.key, i.print])));
  const scm = row('SCM-11'), gone = row('SCM-12'), dev = row('DEV-02');
  swap(F, scm, scm.replace('SCM-11', 'SCM-98') + scm); swap(F, gone, ''); swap(F, dev, dev.replace('证据：', '证据：另加一项；'));
  must(build());
  const after = checkItems(checklist17()), got = loadChecks(stored, after), state = k => got.states[at(after, k)], old = loadChecks(JSON.stringify({ 0: true, 158: true, 159: false }), after);
  return [
    [at(after, 'SCM-98') === at(before, 'SCM-11') && at(after, 'SCM-11') === at(before, 'SCM-11') + 1, '样例没有在 SCM-11 前面插入一条'],
    [state('SCM-11') === 'checked', 'SCM-11 应该仍然勾选'], [state('SCM-98') === '', '新插入的条目不应该勾选'], [state('DEV-02') === 'review', '内容变化的 DEV-02 应该待复核'],
    [got.states.filter(Boolean).length === 2, '其他条目不应该有状态'], [got.gone.join() === 'SCM-12' && !('SCM-12' in got.marks), '应该报告已删除的 SCM-12'],
    [old.lost === 2 && old.states.every(s => s === '') && !Object.keys(old.marks).length, '旧的位置记录应该只提示，不套用'],
    [['x', '[]', '3', 'null', null, '{"v":2}', '{"v":2,"items":{"SCM-11":1}}'].every(r => loadChecks(r, after).states.every(s => s === '')), '无法读取的记录应该当作没有'],
    [new Set(checkItems(['是', '是', 'DEV-02 甲', 'DEV-02 乙']).map(i => i.key)).size === 4, '相同的文字或编号应该有不同的键'],
  ].filter(([ok]) => !ok).map(([, why]) => why).join('；');
}

/** The checklist of the built page as people use it: the real initChecks() with small stand-ins for the elements of the page. Two pages share one storage, as two tabs do. */
function tabs() {
  must(build());
  const html = text('handbook/dist/index.html'), KEY = 'adss-ck:c17', wrong = [];
  const functions = html.match(/^const (?:checkItems|fingerprint|loadChecks|mergeChecks|openChecks|saveChecks) = /gm)?.length, from = html.search(/^const \w+ = function /m);
  if (functions !== 6) return `网页中应该有 6 个清单函数，读到 ${functions} 个`;
  const script = html.slice(from, html.indexOf('// Single delegated listener on #view (avoids'));
  const browser = () => {
    const data = new Map(), open = [], b = { data, broken: '', tab(names) {
      const el = () => ({ hidden: false, textContent: '', innerHTML: '', on: {}, set: new Set(), attr: {}, before(p) { notes.push(p); },
        get classList() { const s = this.set; return { add: c => s.add(c), contains: c => s.has(c), toggle: (c, v) => v ? s.add(c) : s.delete(c) }; },
        setAttribute(k, v) { this.attr[k] = v; }, addEventListener(k, f) { this.on[k] = f; }, dispatchEvent(e) { this.on[e.type](e); } });
      const notes = [], ul = el(), boxes = names.map(n => { const li = Object.assign(el(), { textContent: n }); return Object.assign(el(), { checked: false, disabled: true, parentElement: li, closest: () => ul }); });
      ul.querySelectorAll = q => q.includes('review') ? boxes.filter(x => x.parentElement.set.has('review')) : boxes;
      const heard = [], at = { getItem: k => { if (b.broken === 'all') throw new Error('SecurityError'); return data.get(k) ?? null; },
        setItem: (k, v) => { if (b.broken) throw new Error('QuotaExceededError'); data.set(k, v); for (const t of open) if (t !== page) t.heard.forEach(f => f({ key: k })); } };
      const context = { view: { querySelectorAll: () => boxes }, document: { createElement: el }, Event: class { constructor(type) { this.type = type; } }, addEventListener: (k, f) => { if (k === 'storage') heard.push(f); } };
      Object.defineProperty(context, 'localStorage', { get() { if (b.broken === 'all') throw new Error('SecurityError'); return at; } });
      const page = { heard, says: () => notes.filter(p => !p.hidden).map(p => p.textContent + p.innerHTML).join(' '), ticks: () => boxes.map(x => +x.checked).join(''), locked: () => boxes.every(x => x.disabled),
        click: n => { const li = boxes[n].parentElement; li.on.click({ target: { closest: () => null } }); } };
      open.push(page);
      runInNewContext(`${script}\ninitChecks('c17')`, context);
      return page;
    } };
    return b;
  };
  const want = (what, got, exp) => { if (JSON.stringify(got) !== JSON.stringify(exp)) wrong.push(`${what}：应该是 ${JSON.stringify(exp)}，实际是 ${JSON.stringify(got)}`); };
  const L = ['GOV-01 甲', 'GOV-02 乙', 'GOV-03 丙'];
  {
    const b = browser(), x = b.tab(L), y = b.tab(L);
    x.click(0); want('另一个标签页看到新的勾选', y.ticks(), '100');
    y.heard.length = 0; x.click(1);  // y did not hear of this one
    y.click(2); want('两个标签页各勾选一项后重新打开', b.tab(L).ticks(), '111');
    x.click(0); want('取消的项目不会回来', [y.click(1), b.tab(L).ticks()][1], '001');
    b.data.clear(); x.heard.forEach(f => f({ key: null })); want('另一个标签页清空存储', x.ticks(), '000');
  }
  {
    const b = browser(), x = b.tab(L), y = b.tab([...L, 'GOV-04 丁']);  // x is an older copy of the page
    y.click(3); x.click(0); want('旧页面不认识的勾选', b.tab([...L, 'GOV-04 丁']).ticks(), '1001');
    want('已删除的条目只提示一次', [/GOV-04/.test(b.tab(L).says()), (b.tab(L).click(1), /GOV-04/.test(b.tab(L).says()))], [true, false]);
  }
  {
    const b = browser(), x = b.tab(L);
    x.click(0); want('保存成功时没有提示', /没有保存/.test(x.says()), false);
    b.broken = 'write'; x.click(1);
    want('存储已满', [x.ticks(), /勾选没有保存/.test(x.says()), /已勾选 2 \/ 3，没有保存/.test(x.says()), b.tab(L).ticks()], ['110', true, true, '100']);
    b.broken = ''; x.click(2); want('存储恢复后补存', [/没有保存/.test(x.says()), b.tab(L).ticks()], [false, '111']);
    b.broken = 'all'; const z = b.tab(L); want('存储被禁用', [z.ticks(), /勾选没有保存/.test(z.says())], ['000', true]);
    z.click(0); want('存储被禁用时仍能在本页勾选', [z.ticks(), /没有保存/.test(z.says())], ['100', true]);
  }
  {
    const b = browser(), later = '{"v":3,"marks":[1]}', y = b.tab(L); b.data.set(KEY, later);
    const x = b.tab(L); x.click(0); y.click(0);  // y was open before the newer page wrote
    want('更高版本的记录', [x.ticks(), x.locked(), /更新版本/.test(x.says()), y.locked(), y.ticks(), b.data.get(KEY)], ['000', true, true, true, '000', later]);
  }
  return wrong.join('；');
}

/** The published tools: inside the handbook a chapter link goes to the page around it, alone it leads to a page that exists. */
function links() {
  must(build());
  const click = (html, href, { alone, protocol = 'https:' }) => {
    const sent = [], a = { href, getAttribute: () => a.href }, handlers = [], window = { location: { protocol } };
    window.parent = alone ? window : { postMessage: m => sent.push(m.cexNavMd ?? m.cexNav) };
    let stopped = 0;
    for (const [, js] of html.matchAll(/<script>([\s\S]*?)<\/script>/g)) if (js.includes('cexNavMd')) runInNewContext(js, { window, document: { addEventListener: (_, f) => handlers.push(f) } });
    for (const f of handlers) f({ target: { closest: () => a }, preventDefault: () => stopped++ });
    return `${handlers.length} 个处理程序，阻止 ${stopped} 次，发送"${sent}"，打开 ${a.href}`;
  };
  const md = '../chapters/01-landscape-threat-model.md#5', web = 'https://example.com/a.md', wrong = [], says = (stopped, sent, href) => `1 个处理程序，阻止 ${stopped} 次，发送"${sent}"，打开 ${href}`;
  for (const f of ['attack-path-simulator', 'defense-architecture', 'governance-map', 'maturity-assessment', 'scenario-scoping', 'trust-risk-matrix']) {
    const html = text(`${DIST}${f}.html`);
    for (const [what, href, how, want] of [
      ['在总页面中', md, { alone: false }, says(1, md, md)], ['在服务器上独立打开', md, { alone: true }, says(0, '', `../index.html#md:${md}`)],
      ['从磁盘独立打开', md, { alone: true, protocol: 'file:' }, says(0, '', `https://ocean-8848.github.io/AI-Development-Security-Solution/index.html#md:${md}`)],
      ['外部链接', web, { alone: false }, says(0, '', web)], ['页内链接', '#x', { alone: true }, says(0, '', '#x')],
      ['返回工具目录，在总页面中', '../index.html#labs', { alone: false }, says(1, 'labs', '../index.html#labs')], ['返回工具目录，独立打开', '../index.html#labs', { alone: true }, says(0, '', '../index.html#labs')]]) {
      const got = click(html, href, how);
      if (got !== want) wrong.push(`${f} ${what}：应该是 ${want}；实际是 ${got}`);
    }
    if (!/<a class="back" href="\.\.\/index\.html#labs">/.test(html)) wrong.push(`${f} 的"返回工具目录"没有指向总页面的工具目录`);
    if (!/<a class="back" href="index\.html">/.test(text(`${LAB}${f}.html`))) wrong.push(`${f} 的源文件应该仍然返回 interactive/index.html`);
    if (/(src|href)="assets\//.test(html)) wrong.push(`${f} 还需要 assets/ 中的文件`);
  }
  return wrong.join('\n      ');
}

/** The page of the financial review as a person uses it: pass all domains for one version, then look at another version. */
function versions() {
  const els = new Map(), el = id => els.get(id) ?? els.set(id, { value: /^s\d$/.test(id) ? 'pending' : '', checked: false, style: {}, textContent: '', innerHTML: '' }).get(id);
  const set = (id, more, event) => { Object.assign(el(id), more); (el(id)[event] ?? (/^[se]\d$/.test(id) ? el('checks')[event] : ['trade', 'risk'].includes(id) ? el(id === 'risk' ? 'guards' : 'caps').onchange : undefined))?.(); };
  Object.assign(el('vendor'), { value: '企业自建' }); Object.assign(el('audience'), { value: '企业内部员工' }); Object.assign(el('env'), { value: '测试' });
  let file = '';
  class Blob { constructor(parts) { file = parts.join(''); } }
  const html = text(FINANCE), js = html.slice(html.lastIndexOf('<script>') + 8, html.lastIndexOf('</script>'));
  runInNewContext(js, { document: { getElementById: el, createElement: () => ({ click() {} }) }, Blob, URL: { createObjectURL: () => '', revokeObjectURL() {} }, setTimeout() {} });
  const report = () => { el('save').onclick(); return file; }, passed = () => (report().match(/ \| 通过 · /g) ?? []).length, again = () => (report().match(/ \| 待重新确认 · V1-E/g) ?? []).length;
  set('project', { value: 'FIN' }, 'oninput'); set('version', { value: 'V1' }, 'oninput');
  for (const i of [0, 1, 2, 7]) { set(`s${i}`, { value: 'pass' }, 'onchange'); set(`e${i}`, { value: `V1-E${i}` }, 'oninput'); }
  const wrong = [], want = (what, p, a) => { if (passed() !== p || again() !== a) wrong.push(`${what}：应该有 ${p} 项通过、${a} 项待重新确认，实际是 ${passed()} 和 ${again()}`); };
  want('V1 填写后', 4, 0);
  set('note', { value: '无关的备注' }, 'oninput'); want('改备注后', 4, 0);
  set('version', { value: 'V2' }, 'oninput'); want('换成 V2 后', 0, 4);
  if (!report().includes('总体：仅隔离模拟')) wrong.push('V2 的总体结论应该是"仅隔离模拟"');
  set('s0', { value: 'pass' }, 'onchange'); want('在 V2 重新确认一项后', 1, 3);
  set('version', { value: 'V1' }, 'oninput'); want('回到 V1 后', 3, 1);
  set('trade', { checked: true }, 'onchange'); want('增加实盘委托后', 0, 4);
  return wrong.join('；');
}

function reset() {
  git('reset', '-q', '--hard', 'base'); git('clean', '-qfdx');
  put('.git/info/exclude', ''); writeFileSync(PERSONAL, '');
}

function trial([, mistake, want, { raw, untracked, sync, build: buildWant } = {}]) {
  mistake();
  if (sync) must(run(process.execPath, ['handbook/tools/sync.mjs']));
  if (!raw) {
    const b = build();
    if (buildWant && (b.status === 0 || !buildWant.test(b.stderr))) return `build.mjs 应该失败并写出 ${buildWant}，退出码是 ${b.status}`;
    if (!want && b.status !== 0) return `build.mjs 失败：${b.stderr}`;
  }
  if (!untracked) git('add', '-A', '-f');
  const c = run(process.execPath, ['handbook/tools/check.mjs']), out = c.stdout + c.stderr;
  if (!want) return c.status === 0 ? '' : `应该通过，实际输出：${c.stderr.trim()}`;
  if (c.status === 0) return `应该失败，实际通过`;
  return (want instanceof RegExp ? want.test(out) : out.includes(want)) ? '' : `失败的原因不对，应该写出 ${want}，实际输出：${c.stderr.trim().slice(0, 600)}`;
}

// Copy the working tree: tracked files and new files that the repository does not ignore
const real = (...a) => must(run('git', ['ls-files', '-z', ...a], ROOT)).split('\0').filter(f => f && existsSync(join(ROOT, f)));
for (const f of [...real(), ...real('-o', '--exclude-per-directory=.gitignore')]) { mkdirSync(dirname(at(f)), { recursive: true }); copyFileSync(join(ROOT, f), at(f)); }
symlinkSync(join(TOOLS, 'node_modules'), join(TOP, 'node_modules'));  // above the copy, so that Git does not see it
must(run('git', ['init', '-q', '--template=']));
git('add', '-A', '-f'); git('commit', '-qm', 'base'); git('tag', 'base');

// These return what is wrong, and do not run check.mjs
const OWN = [['指纹包括构建加载的全部模块', fingerprint], ['勾选状态跟随控制编号', ticks], ['清单在多个标签页、存储失败和新版本记录下', tabs], ['工具中的章节链接', links], ['金融评估换版本后重新确认', versions]];
let failed = 0, ran = 0;
const only = process.argv[2] ?? '';
for (const c of [...CASES, ...OWN].filter(c => c[0].includes(only))) {
  reset(); ran++;
  let why;
  try { why = OWN.includes(c) ? c[1]() : trial(c); } catch (e) { why = `用例无法运行：${e.message}`; }
  if (why) { failed++; console.error(`失败  ${c[0]}\n      ${why}`); } else console.log(`通过  ${c[0]}`);
}
if (!ran) { console.error(`没有名称包含"${only}"的用例`); process.exit(1); }
console.log(`自测 ${ran} 项，失败 ${failed} 项`);
process.exit(failed ? 1 : 0);
