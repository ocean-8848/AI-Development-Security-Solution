// Proves that check.mjs and build.mjs fail when they should: puts one mistake at a time into a copy of the repository and reads the result.
// Usage: node handbook/site/checks/check.selftest.mjs [text in the name of a case]   Exit code 1 when a mistake is not found, or when correct content is refused.
// The cases run in several processes, each with a copy of its own. SELFTEST_WORKERS=1 runs them one after another.
// The copy holds what a commit of the working tree would hold, so uncommitted changes are tested too. It is in the temporary folder of the system and is deleted at the end.
import { readFileSync, writeFileSync, appendFileSync, mkdirSync, mkdtempSync, rmSync, copyFileSync, cpSync, realpathSync, symlinkSync, lstatSync, readlinkSync, existsSync, readdirSync } from 'node:fs';
import { fork, spawnSync } from 'node:child_process';
import { availableParallelism, tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { runInNewContext } from 'node:vm';
import { checkItems, loadChecks, saveChecks } from '../render/checklist.mjs';

const SITE = resolve(dirname(fileURLToPath(import.meta.url)), '..'), ROOT = resolve(SITE, '../..');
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
const build = () => { rmSync(join(REPO, 'handbook/dist'), { recursive: true, force: true }); return run(process.execPath, ['handbook/site/build/build.mjs']); };

const MAP = 'README.md', HOME = 'handbook/README.md', P00 = 'handbook/content/products/P00-overview.md', DIST = 'handbook/dist/interactive/', GUARD = 'products/packages/content-protection/src/content_protection/content_guard.py', TR = 'products/README.md', PACKAGE = 'products/packages/content-labeling/src/content_labeling/', PYPROJECT = 'products/packages/content-labeling/pyproject.toml', ALL = 'products/pyproject.toml', CODE = f => { const d = f.split('/')[0].replaceAll('_', '-'); return `products/${['security-policies', 'inspection-runtime'].includes(d) ? 'frameworks' : 'packages'}/${d}/src/${f}`; };
const LABEL_PAGE = 'products/packages/content-labeling/README.md';
const PEOPLE = 'reviewer-directory', PHISH = 'phishing-response', REVIEW = 'development-review', CONFIG = 'configuration-checks', GATE = 'tool-gateway';
const LAB = 'handbook/interactive/', CARDS = LAB + 'index.html', LINKS = '<script src="assets/chapter-links.js"></script>', card = name => line(CARDS, `    <a class="card lab" href="${name}.html">`);
const row = (path, a = 'X', b = 'Y') => `| \`${path}\` | ${a} | ${b} |\n`, tests = () => line(MAP, '| `products/tests/`');
const intoMap = s => swap(MAP, tests(), tests() + s);
const belowMap = s => swap(MAP, '\n修改后运行 [CLAUDE.md]', `${s}\n修改后运行 [CLAUDE.md]`);  // in the same section, behind the table

const C15 = 'handbook/content/solution/security-domains/15-monitoring-detection-response.md', P06 = 'handbook/content/products/P06-detect-respond.md', C05 = 'handbook/content/solution/scenarios/05-ai-assisted-development.md', FILES = 'products/frameworks/security-policies/src/security_policies/resources/instruction_files.json';
const MATRIX = LAB + 'trust-risk-matrix.html', FINANCE = LAB + 'financial-review.html', SCOPING = LAB + 'scenario-scoping.html', T01 = 'handbook/content/templates/T01-ai-system-intake-review.md', T02 = 'handbook/content/templates/T02-ai-incident-runbook.md', T03 = 'handbook/content/templates/T03-ai-vendor-security-questionnaire.md';
const MATURITY = LAB + 'maturity-assessment.html';
const C07 = 'handbook/content/solution/scenarios/07-agent-automation.md', C12 = 'handbook/content/solution/security-domains/12-ai-output-security.md';
const C01 = 'handbook/content/solution/governance/01-landscape-threat-model.md', C02 = 'handbook/content/solution/governance/02-ai-governance.md', C03 = 'handbook/content/solution/governance/03-standards-compliance.md', C18 = 'handbook/content/solution/delivery/18-implementation-roadmap.md', C19 = 'handbook/content/solution/delivery/19-scenario-tooling.md', C26 = 'handbook/content/solution/ai-for-security/26-ai-for-data-security.md', H = 'handbook/site/';
const OLD_LIMIT = () => { swap(MATRIX, 'var risk = limit ? 3 : r;', 'var risk = r;'); swap(MATRIX, "fin: spent ? '拒绝' : base", "fin: spent ? '拒绝' : limit ? DEC[Math.min(DEC.indexOf(base) + 1, 3)] : base"); };
const C11 = 'handbook/content/solution/security-domains/11-ai-supply-chain.md', RADAR = 'handbook/data/radar/items.json', DESIGN = CODE('development_review/design_review.py'), WORDING = { env: { CHECK_CODE_WORDING: '1' }, raw: true };
const everyPage = (re, to) => { for (const f of git('ls-files', '-z', '--', '*.md').split('\0').filter(f => /^(README\.md|products\/README\.md|handbook\/)/.test(f))) writeFileSync(at(f), text(f).replace(re, to)); };
const C06 = 'handbook/content/solution/scenarios/06-ai-applications-rag.md', C08 = 'handbook/content/solution/scenarios/08-ai-business-decisions.md', C17 = 'handbook/content/solution/delivery/17-audit-checklist-maturity.md';
const P01 = 'handbook/content/products/P01-governance-people.md', GUARDS = 'products/tests/claims.json', SAME_LEVEL = 'products/tests/scoping_samples.json';
const DEFINE = id => `\n**${id}**（必须）做一件事。理由：样例。证据：样例。\n`;
// Replace inside the only line that starts with `start`
const edit = (f, start, a, b) => { const l = line(f, start); if (!l.includes(a)) throw new Error(`${f} 的 ${start} 一行中没有：${a}`); swap(f, l, l.replace(a, () => b)); };
const REQUIRED = () => [...text(C15).matchAll(/^\| (UC-\d{2}) \|.*\| 必选 \|/gm)].map(m => m[1]).join('、');

// [name, mistake, text that check.mjs must print, or a list of texts; null = it must pass, options]. The pages are built again after the mistake, unless raw is set. New files are added to Git, unless untracked is set.
const CASES = [
  ['没有错误时通过', () => {}, null],

  ['02 <服务名>.env', () => put('products/deploy/review.env', ''), /review\.env 属于指定的敏感文件类型/],
  ['02 <服务名>.env.local', () => put('products/deploy/review.env.local', ''), /review\.env\.local 属于/],
  ...['demo.p12', 'demo.pfx', 'demo.jks', 'demo.keystore', 'demo.ppk', 'demo.pem', 'demo.key', 'id_rsa', 'id_ed25519', '.env'].map(f => [`02 ${f}`, () => put(`products/deploy/${f}`, ''), `products/deploy/${f} 属于指定的敏感文件类型`]),
  ['02 .gitignore 忽略同样的类型', () => {
    const names = ['a.env', 'a.env.local', '.env', 'a.p12', 'a.pfx', 'a.jks', 'a.keystore', 'a.ppk', 'a.pem', 'a.key', 'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519'], open = names.filter(f => run('git', ['check-ignore', '-q', '--no-index', `products/${f}`]).status !== 0);
    if (open.length) throw new Error(`.gitignore 没有忽略 ${open}`);
  }, null],
  ['02 公开模板和公钥可以提交', () => { put('products/deploy/review.env.example', ''); put('products/deploy/id_rsa.pub', ''); }, null],
  ['02 已提交的文件被仓库的 .gitignore 忽略', () => add('.gitignore', '\nproducts/examples/fleet.json\n'), /fleet\.json 已提交，但被 \.gitignore 忽略/],
  ['02 .git/info/exclude 不影响结果', () => put('.git/info/exclude', 'products/examples/fleet.json\n'), null],
  ['02 个人的全局忽略文件不影响结果', () => { writeFileSync(join(TOP, 'ignore'), 'fleet.json\n'); writeFileSync(PERSONAL, `[core]\n\texcludesFile = ${join(TOP, 'ignore')}\n`); }, null],

  ['03 两个第 01 章', () => put('handbook/content/solution/governance/01-zzz.md', '# 01 备用方案\n'), /编号 01 有两个文件/, { build: /编号重复/ }],
  ['03 两个 P03', () => put('handbook/content/products/P03-zzz.md', '# P03 备用\n'), /编号 P03 有两个文件/, { build: /编号重复/ }],
  ['03 两个 T04', () => put('handbook/content/templates/T04-zzz.md', '# T04 备用\n'), /编号 T04 有两个文件/, { build: /编号重复/ }],
  ['03 两个 I01', () => put('handbook/content/industries/I01-zzz.md', '# I01 备用\n'), /编号 I01 有两个文件/, { build: /编号重复/ }],
  ['03 没有编号的章节', () => put('handbook/content/solution/extra.md', '# 备用\n'), /没有以章节的编号开头/],
  ['03 新章节不在网页导航中', () => put('handbook/content/solution/30-new.md', '# 30 新章节\n'), /30-new\.md 不在 NAV 中/, { build: /不在 NAV 中/ }],
  ['03 目录表的 T04 链接到 T01', () => swap(HOME, '](content/templates/T04-financial-review.md)', '](content/templates/T01-ai-system-intake-review.md)'), /目录表的 T04 应该链接到 content\/templates\/T04/],
  ['03 目录表重复写 T04', () => { const l = line(HOME, '| T04 |'); swap(HOME, l, l + l); }, /目录表重复写了 T04/],
  ['03 T04 画在产品组', () => { const l = line(HOME, '        T04['); swap(HOME, l, ''); swap(HOME, '        D0[', l + '        D0['); }, /T04 在结构图中属于"第二部分 · 安全产品"/],
  ['03 第 04 章画在第一篇', () => { const l = line(HOME, '        C04['); swap(HOME, l, ''); swap(HOME, '        C01[', l + '        C01['); }, /04 在结构图中属于"第一篇 · 全景与治理"/],
  ['03 I01 画在分组中', () => { const l = line(HOME, '    P2 --> I01['); swap(HOME, l, '    P2 --> I01\n'); swap(HOME, '        C04[', '        I01["行业专项 I01 · 金融与交易 Agent 安全"]\n        C04['); }, /I01 在结构图中属于"第二篇 · 使用场景"/],
  ['03 第 17 章列在目录表的另一篇', () => { const l = line(HOME, '| 17 |'), k = line(HOME, '| 04 |'); swap(HOME, l, ''); swap(HOME, k, k + l); }, /17 在网页导航中属于"第四篇 · 落地与评估"，在目录表中属于"第二篇 · 使用场景"/],

  ['04 新目录只写在代码块中', () => { put('extras/x', ''); belowMap(`\n\`\`\`\n${row('extras/')}\`\`\`\n`); }, /没有说明 extras\//],
  ['04 新目录只写在注释中', () => { put('extras/x', ''); intoMap(`<!-- ${row('extras/').trim()} -->\n`); }, /没有说明 extras\//],
  ['04 新目录写在另一张表中', () => { put('extras/x', ''); belowMap(`\n| 位置 | 甲 | 乙 |\n|---|---|---|\n${row('extras/')}`); }, /要有一张三列的表/],
  ['04 说明是空的', () => { put('products/new/x', ''); intoMap(row('products/new/', '', '')); }, /products\/new\/ 这一行有空的单元格/],
  ['04 说明只有注释', () => { put('products/new/x', ''); intoMap(row('products/new/', '<!-- 用途 -->')); }, /products\/new\/ 这一行有空的单元格/],
  ['04 表中的目录不在仓库中', () => intoMap(row('products/gone/')), /写了 products\/gone\/，但 Git 中没有它/],
  ['04 表中的目录只在本机', () => { put('products/local/x', ''); intoMap(row('products/local/')); }, /写了 products\/local\/，但 Git 中没有它/, { untracked: true }],
  ['04 重复的行', () => intoMap(tests()), /重复写了 products\/tests\//],
  ['04 少一行', () => swap(MAP, tests(), ''), /没有说明 products\/tests\//],
  ['04 没有空格的表格', () => { const l = tests(); swap(MAP, l, l.replace(/ *\| */g, '|')); }, null],

  ['05 别的页面的例外', () => add(MAP, '\n`docs/safety.md`\n'), /README\.md 写了不存在的路径 docs\/safety\.md/],
  ['05 不存在的 CI 文件', () => add(MAP, '\n`.github/workflows/wrong.yml`\n'), /不存在的路径 \.github\/workflows\/wrong\.yml/],
  ['05 新的一级目录中不存在的文件', () => { put('extras/x', ''); intoMap(row('extras/')); add(MAP, '\n`extras/y`\n'); }, /不存在的路径 extras\/y/],
  ['05 不存在的 ./ 路径', () => add(HOME, '\n`./docs/WRONG.md`\n'), /handbook\/README\.md 写了不存在的路径 \.\/docs\/WRONG\.md/],
  ['05 从根目录算才存在的 ./ 路径', () => add(HOME, '\n`./handbook/README.md`\n'), /handbook\/README\.md 写了不存在的路径 \.\/handbook\/README\.md/],
  ['05 正确的 ./ 和 ../ 路径', () => add(HOME, '\n`./docs/WRITING-GUIDE.md` `../products/README.md` `../docs/`\n'), null],
  ['05 没有用到的例外', () => swap('docs/research/notes-company-alibaba.md', 'docs/guides/scan-detection.md', '那个文件'), /路径例外没有用到/],

  ['06 两篇文档只互相引用', () => { put('docs/a.md', '[B](b.md)\n'); put('docs/b.md', '[A](a.md)\n'); }, /没有写 docs\/a\.md[\s\S]*没有写 docs\/b\.md/],
  ['06 调研目录中只互相引用', () => { put('docs/research/a.md', '[B](b.md)\n'); put('docs/research/b.md', '[A](a.md)\n'); }, /没有列出 docs\/research\/a\.md[\s\S]*没有列出 docs\/research\/b\.md/],
  ['06 只在注释中引用', () => { put('docs/a.md', 'a\n'); add(MAP, '\n<!-- [A](docs/a.md) -->\n'); }, /没有写 docs\/a\.md/],
  ['06 调研目录只在注释和代码块中列出', () => { put('docs/research/a.md', 'a\n'); add('docs/research/README.md', '\n<!-- [A](a.md) -->\n\n```\n[A](a.md)\n```\n'); }, /没有列出 docs\/research\/a\.md/],
  ['06 只有未跟踪的文件引用', () => { put('docs/a.md', 'a\n'); git('add', 'docs/a.md'); put('scratch.md', '[A](docs/a.md)\n'); }, /没有写 docs\/a\.md/, { untracked: true }],
  ['06 子目录的 README 没有加入 Git', () => { put('docs/new/a.md', 'a\n'); git('add', 'docs/new/a.md'); put('docs/new/README.md', '[A](a.md)\n'); intoMap(row('docs/new/')); }, /docs\/new\/README\.md 没有列出 docs\/new\/a\.md/, { untracked: true }],
  ...['agent-payments.md', 'axivow.md'].map(f => [`06 调研目录漏了 ${f}`, () => swap('docs/research/README.md', line('docs/research/README.md', `| [${f}]`), ''), `没有列出 docs/research/${f}`]),

  ...[[`${GATE} shared-mcp`, 'tool_gateway/cli.py'], [`${CONFIG} client-access`, 'configuration_checks/cli.py']].map(([c, f]) => [`07 P00 漏了 ${c}`, () => swap(P00, `、\`${c}\``, ''), `命令 ${c} 已在 ${f} 中登记，但 P00 第 3 节没有写`, { sync: true }]),
  ['07 P00 漏了公共入口', () => swap(P00, line(P00, `| \`${PEOPLE}\` |`), ''), `命令 ${PEOPLE} 已在 reviewer_directory/cli.py 中登记`, { sync: true }],
  ['07 代码增加了命令', () => swap(PACKAGE + 'cli.py', 'COMMANDS = {\n', 'COMMANDS = {\n    "newcmd": ("labels", "K19 样例"),\n'), '命令 content-labeling newcmd 已在 content_labeling/cli.py 中登记'],
  ['07 P00 写了没有的命令', () => swap(P00, `、\`${GATE} shared-mcp\``, `、\`${GATE} shared-mcp\`、\`${GATE} gone\``), `写了命令 ${GATE} gone，但没有工具登记它`, { sync: true }],
  ['07 命令表有读不出的一行', () => swap(PACKAGE + 'cli.py', '"": ("labels", "K19 AI 生成内容标识"),', '"": LABEL,'), '读不出命令表：content_labeling/cli.py 的 COMMANDS："": LABEL,'],
  ['07 命令表写错了模块', () => swap(PACKAGE + 'cli.py', '("labels"', '("api"'), '命令表与代码不一致：content_labeling/cli.py 的 COMMANDS 写明 content-labeling 在 content_labeling/api.py 中，但那里没有 arguments()'],
  ['07 有命令的模块没有写进命令表', () => put(PACKAGE + 'orphan.py', '"""K99 样例"""\n\n\ndef arguments(p) -> None:\n    pass\n'), /命令表与代码不一致：content_labeling\/orphan\.py 有 arguments\(\)，但没有 cli\.py 的 COMMANDS 写它/],
  ['07 从别处导入 arguments 的模块没有写进命令表', () => put(PACKAGE + 'orphan.py', '"""K99 样例"""\nfrom .labels import arguments  # noqa: F401\n'), /命令表与代码不一致：content_labeling\/orphan\.py 有 arguments\(\)/],
  ['07 命令表把一个命令写了两次', () => swap(PACKAGE + 'cli.py', 'COMMANDS = {\n', 'COMMANDS = {\n    "": ("api", "K19 重复"),\n'), '命令表与代码不一致：content_labeling/cli.py 的 COMMANDS 把 content-labeling 写了两次'],
  ['07 工具没有写进 pyproject.toml 的入口', () => swap(PYPROJECT, 'content-labeling = "content_labeling.cli:main"\n', ''), 'content_labeling/cli.py 没有对应的入口'],
  ['07 入口指向不存在的模块', () => swap(PYPROJECT, 'content-labeling = "content_labeling.cli:main"\n', 'content-labeling = "content_labeling.cli:main"\ngone-tool = "gone_tool.cli:main"\n'), '入口 gone-tool 指向不存在的 gone_tool.cli'],
  ['07 工具的包没有装进发行包', () => swap(PYPROJECT, 'packages = ["src/content_labeling"]', 'packages = ["src/content_label"]'), 'content_labeling 没有写进 packages/content-labeling/pyproject.toml 的 packages'],
  ['07 一次装齐时漏了一个工具', () => swap(ALL, '"content-labeling"', '"content-protection"'), 'content-labeling 没有写进 products/pyproject.toml 的 dependencies'],
  ['07 工具没有命令表', () => drop(PACKAGE + 'cli.py'), 'content-labeling 没有 content_labeling/cli.py，它没有命令'],
  // The two sets of commands stay equal in these cases: only the comparison row by row finds them
  ['07 两个组件共用的命令，P00 的一行漏了它', () => swap(P00, `| \`${CONFIG} baseline\`、\`${REVIEW} coding-standard\` |`, `| \`${REVIEW} coding-standard\` |`), `命令 ${CONFIG} baseline 在 P00 中属于 K30，在 configuration_checks/cli.py 中属于 K13、K30`, { sync: true }],
  ['07 命令写到了 P00 的另一个组件', () => { swap(P00, '| `content-labeling` |', `| \`${PHISH}\` |`); swap(P00, line(P00, '| K21 |'), line(P00, '| K21 |').replace(`\`${PHISH}\``, '`content-labeling`')); }, '命令 content-labeling 在 P00 中属于 K21，在 content_labeling/cli.py 中属于 K19', { sync: true }],
  ['07 命令的说明和模块的第一行写了不同的组件', () => swap(PACKAGE + 'labels.py', '"""K19 ', '"""K18 '), 'content_labeling/cli.py 写明 content-labeling 属于 K19，但 content_labeling/labels.py 的第一行没有写 K19', { raw: true }],
  ['07 products/README.md 的命令表过期', () => swap(P00, `、\`${GATE} shared-mcp\``, ''), /products\/README\.md 的派生内容过期/],

  ['07 工具表过期', () => swap(PYPROJECT, 'core-task = "', 'core-task = "先'), /products\/README\.md 的派生内容过期/],
  ['07 工具说明中的命令表过期', () => swap(LABEL_PAGE, '| `content-labeling` | ', '| `content-labeling` | 改'), /content-labeling\/README\.md 的派生内容过期/],
  ['07 工具说明中的命令表过期时 sync 重新生成', () => swap(LABEL_PAGE, '| `content-labeling` | ', '| `content-labeling` | 改'), null, { sync: true }],
  ['07 缺少一个工具的说明', () => drop(LABEL_PAGE), /缺少 products\/packages\/content-labeling\/README\.md，每个工具要有一页说明/],
  ['07 工具的说明没有派生内容的标记', () => swap(LABEL_PAGE, '<!-- sync:tool -->\n', ''), /找不到要更新的位置：content-labeling 的说明/],
  ['07 catalog 工具用途过期', () => swap('catalog/tools.yaml', '关键操作执行前的带外核验', '改过的工具用途'), [/products\/README\.md 的派生内容过期/, /cli_catalog\.json 的派生内容过期/]],
  ['11 缺少 CLI 目录时提示派生过期', () => drop(CODE('inspection_runtime/cli_catalog.json')), /cli_catalog\.json 的派生内容过期/, { raw: true }],
  ['11 缺少 CLI 目录时 sync 重新生成', () => drop(CODE('inspection_runtime/cli_catalog.json')), null, { raw: true, sync: true }],
  ['07 组件小节的标题与 catalog 不同', () => swap(P06, '</a>K17 Agent 事件止损编排', '</a>K17 止损编排'), /P06-detect-respond\.md 的派生内容过期/],
  ['07 catalog 组件名称过期', () => swap('catalog/components.yaml', 'Agent 工具策略网关', '改过的组件名称'), /products\/README\.md 的派生内容过期/],

  ['17 新工具没有写进 labs.mjs', () => put(LAB + 'new-tool.html', '<p>x</p>'), /new-tool 只在左侧/],
  ['17 labs.mjs 写了没有的工具', () => drop(LAB + 'trust-risk-matrix.html'), /trust-risk-matrix/, { build: /ENOENT/ }],
  ['17 工具没有卡片', () => swap(CARDS, card('financial-review'), ''), /卡片: financial-review 只在左侧/, { build: /没有 financial-review 的卡片/ }],
  ['17 卡片在注释中', () => { const c = card('financial-review'); swap(CARDS, c, `<!-- ${c.trim()} -->\n`); }, /卡片: financial-review 只在左侧/, { build: /没有 financial-review 的卡片/ }],
  ['17 卡片没有描述', () => { const c = card('financial-review'); swap(CARDS, c, c.replace(/<span class="d">.*?<\/span>/, '<span class="d"> </span>')); }, /financial-review 的卡片没有描述/, { build: /没有描述/ }],
  ['17 重复的卡片', () => { const c = card('financial-review'); swap(CARDS, c, c + c); }, /有重复的卡片/],
  ['17 卡片的名称不同', () => swap(CARDS, '<span class="t">成熟度自评</span>', '<span class="t">自评</span>'), /maturity-assessment 的名称不同/],
  ['17 工具数量过期', () => swap(HOME, '7 个交互工具', '6 个交互工具'), /handbook\/README\.md 的派生内容过期/],
  ['17 网页元数据的工具数量过期', () => swap('handbook/site/render/shell-head.html', '7 个交互工具', '6 个交互工具'), /shell-head\.html 的派生内容过期/],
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
  ['15 定级工具和 K24、K01 不同', () => put('products/tests/scoping_samples.json', text('products/tests/scoping_samples.json').replace('"name": "内部业务流程", "level": "S2"', '"name": "内部业务流程", "level": "S1"')), /样本"内部业务流程"定为 S2，K24 和 K01 是 S1/],

  ['18 没有写是哪一章', () => add(GUARD, '\n# follows handbook 4.5\n'), /guard\.py 写了"handbook 4\.5"，没有说明是哪一章/],
  ['18 没有的节', () => add(GUARD, '\n# handbook chapter 01, section 4.9\n'), /第 01 章没有第 4\.9 节/],
  ['18 没有的节（中文）', () => add('products/examples/tool-call-policy.yaml', '\n# 见第 07 章 6.9 节\n'), /tool-call-policy\.yaml 写了"第 07 章 6\.9 节"，但第 07 章没有/],
  ['18 没有的节（倒写）', () => add('handbook/site/render/terms.mjs', '\n// section 9.9 of chapter 15\n'), /第 15 章没有第 9\.9 节/],
  ['18 没有的章', () => add(GUARD, '\n# handbook 77\n'), /不存在的第 77 章/],
  ['18 正确的引用', () => add(GUARD, '\n# handbook chapter 01, section 4.2. 第 01 章第 5 节。handbook 14 (AUD-25)\n'), null],

  ['19 不完整的用例名单说明 DET-10', () => swap(C15, '（阶段性名单，不代表 DET-10 符合）', '（DET-10）'), /15-monitoring.*名单与 5\.3 节的必选用例不同：缺少 UC-02/],
  ['19 产品页写不完整的名单', () => add(P06, '\nUC-01 至 UC-17 满足 DET-10。\n'), /P06-.*缺少 UC-18、UC-19、UC-20、UC-21 多出 UC-08/],
  ['19 必选用例改变后，完整的名单也要改', () => { add(P06, `\n${REQUIRED()}满足 DET-10。\n`); swap(C15, line(C15, '| UC-20 |'), line(C15, '| UC-20 |').replace('| 必选 |', '| 可选 |')); }, /P06-.*多出 UC-20/],
  ['19 完整的名单和阶段性名单可以写', () => { add(P06, `\n${REQUIRED()}满足 DET-10。\n\n先上线 UC-01（阶段性名单，不代表 DET-10 符合）。\n`); }, null],

  ['20 代码的识别清单少一种文件', () => swap(FILES, '".cursorrules", ', ''), /规则文件: \.cursorrules 只在左侧/],
  ['20 第 05 章的识别清单少一种文件', () => swap(C05, '`.cursorrules`、', ''), /规则文件: \.cursorrules 只在右侧/, { sync: true }],
  ['20 文件归入了不同的类别', () => { swap(C05, '、`.mcp.json` |', ' |'); swap(C05, '| 说明文件 | `README`', '| 说明文件 | `.mcp.json`、`README`'); }, /Agent 配置: \.mcp\.json 只在右侧[\s\S]*说明文件: \.mcp\.json 只在左侧/],
  ['20 表中少一个类别', () => swap(C05, line(C05, '| 说明文件 |'), ''), /第 05 章 1\.2 节的表没有"说明文件"一行/],
  ...['component_trust/component_scan', 'development_review/change_checks', 'coding_agent_hooks/client_events'].map(m => [`20 ${m} 不用共用的清单`, () => writeFileSync(at(CODE(`${m}.py`)), text(CODE(`${m}.py`)).replaceAll('instruction_files', 'own_files')), `${m}.py 没有使用共用的识别清单`]),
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
  ['21 正确的引用', () => { add(T01, '\n第 8 部分的"批准的场景等级"来自 [T03](T03-ai-vendor-security-questionnaire.md) 第 S 部分的"允许的场景风险等级"。先完成第 5 部分，再填写。\n'); add(C15, '\n见 [T02](../../templates/T02-ai-incident-runbook.md) 第 9.1 部分的"事件编号"。\n'); }, null],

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
  ['22 工具说明中的简写', () => add('products/packages/endpoint-inventory/README.md', '\nR3 操作人工确认。\n'), 'products/packages/endpoint-inventory/README.md 写了"R3 操作人工确认"', { raw: true }],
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
  ['29 新的关键项没有检查项', () => { const l = line(C18, '| IAM-09 | '); swap(C18, l, l.replace('| IAM-09 | ', '| IAM-09 | **关键项**。')); }, /关键项 IAM-09 要有 ML2 的检查项/, { sync: true }],
  ['29 标记改变后没有运行 sync', () => { const l = line(C18, '| IAM-09 | '); swap(C18, l, l.replace('| IAM-09 | ', '| IAM-09 | **关键项**。')); }, /17-audit-checklist-maturity\.md/],
  ['29 甲组的关键项可以选不适用', () => swap(MATURITY, "return g !== '' && g !== '甲';", "return g !== '';"), /关键项 GOV-01 选"不适用"时得到 ML4/],
  ['29 没有 Agent 时关键项不能选不适用', () => swap(MATURITY, "return g !== '' && g !== '甲';", 'return false;'), /关键项 AGT-08 选"不适用"时得到 ML1/],
  ['29 T4 × R2 只是普通项', () => swap(MATURITY, "['AA-04', 'AA', 2, 'AGT-08',", "['AA-04', 'AA', 3, 'AGT',"), /AA-04 问的是 T × R 矩阵的一部分/],
  ['29 关键项的一个条件没有问', () => swap(MATURITY, '上下文含 T4 内容时，Agent 不能触发 R2 及以上操作，测试过。', '不可信内容不能触发写操作，测试过。'), /关键项 AGT-08 没有问"T4 内容不能触发 R2"/],
  ['29 关键项的一个条件排在 ML3', () => swap(MATURITY, "['AA-02', 'AA', 2, 'AGT-08',", "['AA-02', 'AA', 3, 'AGT-08',"), /关键项 AGT-08 要有 ML2 的检查项/],
  ['29 同一类对象的适用性互相矛盾', () => swap(MATURITY, "(skipped(ans, it) ? 'na' : 0)", "(canSkip(it) ? 'na' : 0)"), /AA-07（AGT-23）与同类的关键项适用性不一致（只有它选"不适用"）/],
  ['29 达标比例高于全部项数', () => swap(MATURITY, 'var THRESHOLD = 0.8;', 'var THRESHOLD = 1.1;'), '全部已实施时应该是 ML4', { raw: true }],
  ['29 缺一个普通项就降级', () => swap(MATURITY, 'var THRESHOLD = 0.8;', 'var THRESHOLD = 1;'), /普通项 \S+ 没有做到时，不应该封顶/, { raw: true }],
  ['29 优先缺口不先列关键项', () => swap(MATURITY, 'return b.key - a.key || a.it.lv', 'return a.it.lv'), /没有做到的关键项 \S+ 没有排在优先缺口的第一位/, { raw: true }],
  ['29 示例企业不是 ML2', () => swap(MATURITY, 'a[it.id] = it.sample;', 'a[it.id] = 1;'), '但算出的等级不是 ML2', { raw: true }],

  ['30 T03 只有自报材料也能接受', () => swap(T03, '，并且四项关键结论的独立取证结果都是"已核实"或不适用，见第 Q.2 部分', ''), /"接受"没有要求独立取证/],
  ['30 T03 少一项独立取证', () => swap(T03, line(T03, '| 数据驻留 | C-01'), ''), /T03 独立取证的关键结论/],
  ['30 T03 独立取证引用没有的问题', () => swap(T03, '| 子处理者 | D-01、P-06 |', '| 子处理者 | D-01、P-60 |'), /引用了不存在的问题 P-60/],
  ['30 T03 结论不记录独立取证', () => swap(T03, line(T03, '| 关键结论的独立取证'), ''), /第 S 部分没有记录独立取证的结果/],
  ['30 T03 独立取证没有写来源', () => edit(T03, '| 数据驻留 | C-01', '| 已签署的合同条款；从测试租户实测接口的解析地址和所在区域 |', '|   |'), 'T03 的"数据驻留"没有写独立来源', { raw: true }],

  ['31 调研快照没有写截止日期', () => swap('docs/research/axivow.md', '> 调研快照，截至 2026-12-15，不再更新。\n', ''), /axivow\.md 是调研快照：标题下面要写/],
  ['31 调研快照的日期与目录不同', () => swap('docs/research/axivow.md', '截至 2026-12-15，', '截至 2026-12-25，'), /文件写 2026-12-25，README\.md 写 2026-12-15/],
  ['31 持续维护的文件写成快照', () => swap('docs/research/components.md', '# 组件调研：K01 至 K34\n', '# 组件调研：K01 至 K34\n\n> 调研快照，截至 2026-12-07，不再更新。\n'), /components\.md 写了快照的截止日期，却列在/],
  ['31 新的调研文件不说明属于哪一类', () => { put('docs/research/a.md', '# A\n'); add('docs/research/README.md', '\n[A](a.md)\n'); }, /要把 a\.md 写进"目录（持续维护）"或"调研快照"中的一个/],

  ['23 要求和证据中可以写规范用语', () => { const l = line(C12, '- **OUT-06**'); swap(C12, l, l.replace('理由：', '不得跳过检查。理由：').replace('证据：', '证据：必须附日期；')); }, null, { sync: true }],

  // One mistake may break several rules. Every text in the list is a rule that this case needs
  ['01 同一条控制定义两次', () => add(C06, DEFINE('DEV-01')), 'DEV-01 重复定义：handbook/content/solution/scenarios/06-ai-applications-rag.md', { raw: true }],
  ['01 停用的编号重新使用', () => add(C05, DEFINE('DEV-18')), 'DEV-18 已经停用，不能再定义', { raw: true }],
  ['01 停用的编号由不存在的控制代替', () => swap(C08, '（由 PDL-22 代替）', '（由 PDL-99 代替）'), 'BIZ-16 由不存在的 PDL-99 代替', { raw: true }],
  ['01 新控制没有写进清单和分层', () => add(C08, DEFINE('BIZ-99')), ['BIZ 编号不连续', '控制定义与第 17 章清单: BIZ-99 只在左侧', '控制 BIZ-99 没有归入任何主题', 'BIZ 总数 15，实际 16', '第 01 章写 324 条控制，实际 325'], { raw: true }],
  ['01 同一个风险编号有两种含义', () => { const row = text(C06).match(/^\| ((?:[A-Z]{2,3}-)+R?\d{1,2}) \|/m)[0]; add(C08, `\n${row} 另一种风险 | x |\n`); }, /在 handbook\/content\/solution\/scenarios\/08-ai-business-decisions\.md 和 handbook\/content\/solution\/scenarios\/06-ai-applications-rag\.md 中含义不同/, { raw: true }],
  ['02 第 17 章的强度和统计不同', () => { edit(C17, '- [ ] **DEV-02**', '（必须）', '（应该）'); swap(C17, line(C17, '| [16 人员与意识]'), ''); edit(C17, '| [02 AI 安全治理]', '| 4 | 4 | 3 | 2 | 12 |', '| 5 | 4 | 3 | 2 | 11 |'); },
    ['DEV-02 强度不一致：必须 / 应该', '第 17 章统计表有 16 行，前缀有 17 个', 'GOV 四类之和不等于总数', 'GOV "必须"数量不一致', '与各行之和'], { raw: true }],

  ['04 引用不存在的控制、组件和用例', () => add(C15, '\n见 DEV-99、K99 和 UC-99。\n'), ['引用不存在的控制 DEV-99', '引用不存在的组件 K99', '引用不存在的检测用例 UC-99'], { raw: true }],
  ['04 引用已停用的控制', () => add(C15, '\n见 DEV-18。\n'), '引用已停用的 DEV-18，请改为 PDL-09', { raw: true }],
  ['04 研究动态的分类不存在', () => { const F = 'handbook/data/radar/items.json', items = JSON.parse(text(F)); items[0].line = '其他'; put(F, JSON.stringify(items)); }, /radar\/items\.json .*line 只能是/, { raw: true }],
  ['05 P00 的产品没有写进其他页面', () => { put(PACKAGE + 'extra.py', '\"\"\"K99 a component\"\"\"\n'); const l = line(P00, '| K32 |'); swap(P00, l, `${l}| K99 | [样例](P01-governance-people.md#k01) | 样例 | 治理 | 没有 |\n| K98 | 样例 | 样例 | 治理 | 没有 |\n`); },
    ['产品目录与产品页: K99 只在左侧', '产品目录与第 19 章矩阵: K99 只在左侧', '产品目录与 P09: K99 只在左侧', 'P09 第 5 节没有说明 K99', '产品目录与调研报告: K99 只在左侧', '写 34 个组件，实际 36', 'P00 的产品目录有读不出命令的行', 'P00 没有写 K99 的命令'], { raw: true }],
  ['05 同一个产品写了两次', () => { const l = line(P00, '| K01 |'), s = text(P01), at = s.indexOf('### <a id="k01">'); swap(P00, l, l + l); add(P01, '\n' + s.slice(at, s.indexOf('\n### <a id=', at + 1) + 1)); }, ['产品目录有重复的编号', '有产品被介绍了两次'], { raw: true }],
  ['05 公共入口又写了组件的命令', () => { const l = line(P00, `| \`${PEOPLE}\` |`); swap(P00, l, `${l}${l}| \`content-labeling\` | 样例 |\n`); }, ['命令 content-labeling 既是组件的命令，又是公共入口', 'P00 的公共入口有重复的命令'], { raw: true }],
  ['05 产品页的声明没有写进章节', () => swap(P01, '| 部分做到的控制 | [GOV-', '| 部分做到的控制 | [GOV-13](../../solution/governance/02-ai-governance.md)：样例<br>[GOV-'), /产品页与方案章节的"落实控制的产品": K\d\d GOV-13 只在左侧/, { raw: true }],
  ['05 完全做到的控制没有登记守卫测试', () => { const f = GUARDS, all = JSON.parse(text(f)); delete all.K01['GOV-01']; put(f, JSON.stringify(all)); }, /守卫测试的登记（products\/tests\/claims\.json）: K01 GOV-01 只在左侧/],
  ['05 登记了产品页没有声明的控制', () => { const f = GUARDS, all = JSON.parse(text(f)); all.K01['GOV-99'] = all.K01['GOV-01']; put(f, JSON.stringify(all)); }, /守卫测试的登记（products\/tests\/claims\.json）: K01 GOV-99 只在右侧/],
  ['05 登记了控制，但没有点名测试', () => { const f = GUARDS, all = JSON.parse(text(f)); all.K01['GOV-01'] = []; put(f, JSON.stringify(all)); }, /K01 GOV-01 没有点名守卫测试/],
  ['05 守卫测试改了名字', () => swap('products/packages/ai-asset-registry/tests/test_claim_guards.py', 'def test_gov01_every_kind_of_asset_is_in_the_inventory(', 'def test_next_review('), /K01 GOV-01 的守卫测试不存在：packages\/ai-asset-registry\/tests\/test_claim_guards\.py::test_gov01/],
  ['06 检测规则少一个用例', () => swap('products/packages/incident-response/src/incident_response/resources/event_detection_rules.yaml', 'id: UC-01,', 'id: UC-00,'), '第 15 章与检测规则: UC-01 只在左侧', { raw: true }],
  ['07 自评工具的数量过期', () => { swap(LAB + 'maturity-assessment.html', '用 53 个可验证的检查项', '用 52 个可验证的检查项'); swap(LAB + 'maturity-assessment.html', '在 9 个域的实施程度', '在 8 个域的实施程度'); }, ['自评工具写 52 项，实际 53', '自评工具的域数量不一致'], { raw: true }],

  ['08 链接到不存在的页面', () => add(MAP, '\n[样例](handbook/gone.md)\n'), 'README.md 链接失效：handbook/gone.md', { raw: true }],
  ['08 同名文件不能掩盖错误目录', () => add(C15, '\n[样例](missing/02-ai-governance.md)\n'), /链接失效：missing\/02-ai-governance\.md/, { raw: true }],
  ['08 链接到不存在的产品', () => add(C15, '\n[样例](../../products/P01-governance-people.md#k99)\n'), /15-monitoring.* 的产品链接失效/, { raw: true }],
  ['09 引用不存在的章和节', () => add(C15, '\n见第 99 章。见第 07 章第 9.9 节。\n\n见第 9.8 节。\n'), ['引用不存在的第 99 章', '第 07 章没有第 9.9 节', '没有第 9.8 节'], { raw: true }],
  ['14 写法要看图例才懂', () => add(C15, '\n| 甲 | 乙 |\n|---|---|\n| 样例 | 3 / 2 / 1 |\n\n见 DEV-02、03。见 LLM-R99。\n'), ['的表格写了"3 / 2 / 1"', '写了"DEV-02、03"：编号要写全', '引用的风险 LLM-R99 没有出现在任何风险表中'], { raw: true }],
  ['12 图片和 Mermaid 颜色', () => { put('handbook/generated/figures/old.svg', '<svg/>'); add('handbook/generated/figures/ambush.svg', '<!-- x -->'); put(C06, text(C06).replaceAll('figures/ambush.svg)', 'figures/gone.svg)')); add(C15, '\n```mermaid\ngraph TD\n  A --> B\n  style A fill:#123456\n```\n'); },
    ['figures.mjs 与 handbook/generated/figures: old.svg 只在右侧', 'figures/ambush.svg 不是由 figures.mjs 画的', 'figures/ambush.svg 没有页面使用', '的 Mermaid 图用了不跟随主题的颜色 #123456'], { raw: true }],

  ['10 第 07 章的矩阵少一行', () => edit(C07, '| **T0** 系统策略 |', '**T0**', 'T0'), '第 07 章的决策矩阵无法读取', { raw: true }],
  ['10 代码和页面的矩阵改了一格', () => { swap(CODE('security_policies/trust_risk_matrix.py'), '"R1": "needs_approval", "R2": "deny"', '"R1": "needs_approval", "R2": "allow"'); swap(MATRIX, "['记录后放行', '人工确认', '拒绝', '拒绝']", "['记录后放行', '人工确认', '放行', '拒绝']"); }, ['trust_risk_matrix.py 的矩阵与第 07 章不同', '决策矩阵工具与第 07 章不同'], { raw: true }],
  ['10 决策函数读不出', () => swap(MATRIX, '  var DEC = ', '  var  DEC = '), '决策矩阵工具的 decide() 无法读取', { raw: true }],
  ['10 信任等级的说明不同', () => { edit(C01, '| T0 | 系统策略', '| T0 |', '| 零 |'); edit(C01, '| T1 | 已认证用户', '已认证用户的直接指令', '员工的指令'); }, ['第 01 章的信任等级表无法读取', '决策矩阵工具的 T1 与第 01 章不同'], { raw: true }],
  ['15 金融评估放行全部方案', () => swap(FINANCE, 'const noted = ', "const kept = assess, YES = '可提交执行评审'; assess = (f, s) => { const r = kept(f, s); return {...r, decision: YES, bans: [], actions: r.actions.map(a => ({...a, decision: YES}))}; };\nconst noted = "),
    ['无人实盘不得放行', '缺证据不得放行', '无风控、不能停用的付费不得放行', '资格未确认不得提交执行评审', '只读评审错误', '金融评估没有按动作分别判定', '读写未隔离时查询不能单独申请', '签名域待验证时不得提交', '钱包画像缺少禁止项', '待重新确认的项目仍然显示可提交'], { raw: true }],
  ['15 金融评估拒绝全部方案', () => swap(FINANCE, 'const noted = ', "const kept = assess; assess = (f, s) => ({...kept(f, s), decision: '拒绝执行'}); domains.push(domains[0]); domains[0][3] += '、IAM-99';\nconst noted = "), ['实盘评审错误', '金融八域缺项', '金融评估引用了不存在的控制 IAM-99'], { raw: true }],
  ['15 有证据的通过项不计为通过', () => swap(FINANCE, "item.scope === scope ? 'pass' : 'recheck'", "'recheck'"), '有证据的通过项没有计为通过', { raw: true }],
  ['15 没有证据的通过项计为通过', () => swap(FINANCE, "!item.evidence.trim() ? 'pending' : ", ''), '没有证据的通过项或失败项的状态错误', { raw: true }],
  ['10 定级工具选得太多', () => { swap(SCOPING, "if (p==='AGT' && !f.scen", 'if (false && !f.scen'); swap(SCOPING, "    add('DET', '全部场景", "    add('AGT', '样例');\n    add('DET', '全部场景"); swap(SCOPING, "status='条件不符待核'", "status='待确认'"); },
    ['只读 RAG 混入 Agent 控制', '样板范围错误：A', '多租户判断错误：no'], { raw: true }],
  ['10 定级工具漏选、重复和台账缺项', () => { swap(SCOPING, "'S2 或 S3',lv>=2?'yes':'no')", "'S2 或 S3','no')"); swap(SCOPING, 'return rows.filter(x=>x.active)', 'return rows.concat(rows).filter(x=>x.active)'); swap(SCOPING, 'return CONTROLS.map(', 'return CONTROLS.slice(1).map('); swap(SCOPING, "add('GOV',", 'add("GOV",'); }, ['模型版本评估范围错误', '组合场景漏选或重复', '全量台账缺项：A', 'S1 的全量审计底稿有 323 条，应该是 324 条', '定级工具从不选出 GOV'], { raw: true }],
  ['10 定级样本少一个等级', () => put(SAME_LEVEL, text(SAME_LEVEL).replaceAll('"level": "S3"', '"level": "S2"')), '定级样本的等级: S3 只在左侧', { raw: true }],
  ['10 第 18 章的任务和基线', () => { edit(C18, '| 完成分角色培训和一次 AI 钓鱼演练 |', 'PPL-01、PPL-02、PPL-08、PPL-09', '培训'); const l = line(C18, '| GOV-01 |'); swap(C18, l, `${l}${l}| PDL-18 | 样例 |\n`); },
    ['第 18 章的任务没有写控制编号', '第 18 章的基线表无法读取，或者有重复', '基线验收样例与基线不一致', '基线控制 PDL-18 不是"必须"', '基线控制 PDL-18 没有安排时间'], { raw: true }],
  ['10 根因的根本办法不在基线中', () => add('handbook/site/build/layers.mjs', "\nROOTS[0].cuts = ['PDL-18'];\n"), ['根因 1 的根本办法 PDL-18 不是"必须"', '的根本办法都不在第 18 章的基线中'], { raw: true }],

  ['15 目录表的位置和链接', () => { put('extras/x', ''); intoMap('| 样例 | 甲 | 乙 |\n| [`extras/`](docs/README.md) | 甲 | 乙 |\n'); }, ['有一行没有写位置：样例', '中 extras/ 链接到了 docs/README.md'], { raw: true }],
  ['15 目录表和结构图少了页面，多了编号', () => { const c = line(HOME, '        C04['); swap(HOME, c, c + c); swap(HOME, line(HOME, '        T04['), ''); const l = line(HOME, '| T04 |'); swap(HOME, l, l.replace('| T04 |', '| T09 |')); },
    ['的结构图重复画了 04', 'content/templates/T04-financial-review.md 不在 handbook/README.md 的目录表中', 'content/templates/T04-financial-review.md 不在 handbook/README.md 的结构图中', '的目录表写了 T09，但没有这个文件'], { raw: true }],
  ['16 决策表的条件和等级', () => { edit(T03, '| S1 | 得分率 < 40%', '得分率 < 40%', '得分率 < 70%'); edit(T03, '| S2 | 得分率 < 60%', '得分率 ≥ 75%', '得分率大约 75%'); edit(T03, '| S3 | 得分率 < 75%', '| S3 |', '| S4 |'); }, [/T03 决策表 S1：\d+ 种组合有多个结论/, 'T03 的决策表有无法读取的条件：得分率大约 75%', 'T03 决策表的场景等级: S3 只在左侧'], { raw: true }],
  ['16 决策表的列名', () => swap(T03, '| 接受（第 3 步） |', '| 通过（第 3 步） |'), 'T03 第 R 部分的决策表无法读取', { raw: true }],
  ['19 读不到必选用例', () => put(C15, text(C15).replaceAll('| 必选 |', '| 一定要 |')), '第 15 章 5.3 节的表中读不到必选用例', { raw: true }],
  ['20 共用的清单多一个类别', () => put(FILES, JSON.stringify({ ...JSON.parse(text(FILES)), other: ['x.md'] })), 'check.mjs 与 instruction_files.json 的类别: other 只在右侧', { raw: true }],
  ['10 S1 场景选出基线以外的控制', () => swap(SCOPING, '(lv>=2 && (must || lv===3))', '(must || lv===3)'), '没有特殊技术的 S1 场景，应该只有基线控制', { raw: true }],
  ['10 员工用助手读网页时选出 APP-07', () => swap(SCOPING, "f.t4 && f.scen.some(id=>id!=='04')?'yes':'no'", "f.t4?'yes':'no'"), '员工用批准的助手读网页，误选了 APP-07', { raw: true }],

  ['24 发布的工具链接到没有发布的文件', () => swap('handbook/site/build/build.mjs', `.replaceAll('href="index.html"', 'href="../index.html#labs"')`, ''), /interactive\/scenario-scoping\.html 的链接 index\.html 没有目标/],
  ['24 工具链接到没有的位置', () => swap('handbook/site/build/build.mjs', '../index.html#labs"\')', '../index.html#tools"\')'), /的链接 \.\.\/index\.html#tools 没有目标/],
  ['24 工具链接到没有的章节', () => swap(SCOPING, '<a href="../content/solution/governance/02-ai-governance.md">', '<a href="../content/solution/governance/02-gone.md">'), /scenario-scoping\.html 的链接 \.\.\/content\/solution\/governance\/02-gone\.md 没有目标/],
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
  ['33 定级工具少一个触发条件', () => { const l = line(SCOPING, '    eu:'); swap(SCOPING, l, ''); }, ['定级工具的合规触发条件应该有五项', '定级工具的合规触发条件与第 03 章 6.1 节: 欧盟市场 只在右侧'], { raw: true }],
  ['33 S1 样本不再是 S1', () => swap(SCOPING, "S1:{...common, scen:['04'], data:[2], maxD:2}", "S1:{...common, scen:['04'], data:[3], maxD:3}"), '定级工具的 S1 样本或内部 S2 样本等级不对', { raw: true }],
  ['33 答"否"的触发条件仍然选出控制', () => swap(SCOPING, "Object.entries(duties)) rule(ids,label,f[key] || 'unknown');", "Object.entries(duties)) rule(ids,label,f[key]==='no' ? 'yes' : 'unknown');"), /五项都答"否"时，仍然要求 CMP-06/, { raw: true }],
  ['33 五项都答"否"时仍然要求专项证明', () => swap(SCOPING, "open.length || lv>=2?'yes':'no'", "'yes'"), '应该只保留判定记录，不要求专项证明', { raw: true }],

  ['34 任务单列出全部控制', () => swap(SCOPING, "if (x.active && x.status!=='待确认'", "if (x.status!=='待确认'"), [/S1 的任务单有 \d+ 行/, 'S1 的任务单出现无关的控制 AGT-', '新增一条无关控制后，S1 的任务单行数变了']],
  ['34 任务单丢掉待确认的事实', () => swap(SCOPING, "if ((f[k] || 'unknown')==='unknown') out.push({kind:'待确认'", "if (false) out.push({kind:'待确认'"), /任务单没有列出待确认的/],
  ['34 企业共用基线不再列出', () => swap(SCOPING, "rows.filter(x => x.group==='甲' && !PER_SCENARIO[x.id])", "rows.filter(x => x.group==='甲' && x.id==='GOV-05')"), /S1 的(候选控制|任务单)/],
  ['34 任务单和共用基线都不列本场景的登记', () => swap(SCOPING, "&& !shared.includes(x))", "&& x.group!=='甲')"), 'S1 的候选控制 GOV-01 既不在任务单中，也不在共用基线引用中', { raw: true }],
  ['34 共用基线引用列出其他控制', () => swap(SCOPING, "rows.filter(x => x.group==='甲' && !PER_SCENARIO[x.id])", "rows.filter(x => !PER_SCENARIO[x.id])"), /共用基线引用中的 \S+ 不是基线控制/, { raw: true }],

  ['35 首周的表没有前置条件', () => swap(C18, '| 天 | 谁 | 前置条件 | 做什么 |', '| 天 | 谁 | 说明 | 做什么 |'), /没有"前置条件"和"未满足时怎么办"两列/],
  ['35 不告知就检测电脑', () => swap(C18, '企业检测电脑之前，USE-17 的告知和个人信息保护影响评估已经完成，日期早于启用日期', '没有'), /前置条件没有写 USE-17 的告知和评估/],
  ['35 只写一名负责人', () => swap(C18, '每一项分别写业务责任人和技术责任人，本人确认', '每一项写一名负责人'), /没有分别登记业务责任人和技术责任人/],
  ['35 一个步骤没有写前置条件', () => swap(C18, '| 有事先登记的回拨电话 |', '|  |'), /第 3 天的.*没有写前置条件或未满足时怎么办/, { raw: true }],

  ['36 M1 只报已登记场景的比例', () => swap(C18, '| 登记覆盖率 | ≥ 95% |', '| 已登记场景中有负责人的比例 | 100% |'), /M1 应该分开报告的指标/],
  ['36 第 02 章没有定义发现覆盖率', () => swap(C02, '| 发现覆盖率 |', '| 来源覆盖率 |'), /"发现覆盖率"在第 02 章第 8 节没有定义/],
  ['36 已签署和验证通过混在一起', () => swap(C18, '| 已签署，未验证 |', '| 已签署 |'), /没有单独统计"已签署，未验证"/],
  ['36 M2 不分开业务验收和安全验收', () => swap(C18, '业务验收与安全验收分别通过', '全部验收通过'), 'M2 没有要求业务验收与安全验收分别通过', { raw: true }],

  ['37 只降低概率的措施写成根本的办法', () => swap(H + 'build/layers.mjs', "'AGT-07 AGT-08 AGT-09 APP-08 APP-11'", "'AGT-07 AGT-08 AGT-09 APP-07 APP-08 APP-11'"), /把 APP-07 写成"根本的办法"，但它只降低概率/, { sync: true }],
  ['37 消除条件没有写前提', () => swap(H + 'build/effects.mjs', "'每个资源都校验受众；网关不透传令牌'", "''"), /IAM-06 写了"消除条件"，但没有写前提/, { sync: true }],
  ['37 消除条件的反例测试不存在', () => swap(H + 'build/effects.mjs', 'packages/nonhuman-identity/tests/test_governance.py::test_token_exchange', 'test_governance.py::test_nothing'), /IAM-06 的反例测试不存在/, { sync: true }],
  ['37 消除条件的措施写成只能减轻', () => { swap(H + 'build/layers.mjs', "'PPL-04 PPL-05 AGT-13'", "'PPL-04 PPL-05'"); swap(H + 'build/layers.mjs', "'BIZ-09 AGT-12 CMP-05 PPL-01", "'AGT-13 BIZ-09 AGT-12 CMP-05 PPL-01"); }, /把 AGT-13 写成"只能减轻"，但它消除条件/, { sync: true }],
  ['37 部署前提没有验证却写已验证', () => swap(H + 'build/paths.mjs', "normal: '脱敏后仍能调用；没有测量回答质量', verdict: '只验证了机制'", "normal: '脱敏后仍能调用；没有测量回答质量', verdict: '已验证'"), /部署前提"全部模型调用经过网关"没有验证，结论不能写"已验证"/, { sync: true }],
  ['37 没有产品的控制漏了归类', () => swap(P00, 'GOV-05、GOV-09、', 'GOV-09、'), /没有产品的控制与 P00 第 1\.2 节: GOV-05 只在左侧/, { sync: true }],
  ['37 有产品的控制写成没有产品', () => swap(P00, 'GOV-05、GOV-09、', 'GOV-01、GOV-05、GOV-09、'), /没有产品的控制与 P00 第 1\.2 节: GOV-01 只在右侧/, { sync: true }],
  ['37 手工改四类的数量', () => swap(P00, text(P00).match(/由组织流程落实 \d+ 条/)[0], '由组织流程落实 600 条'), /P00-overview\.md 的派生内容过期/],
  ['37 没有产品的控制少一类', () => edit(P00, '| 有计划但未完成 |', '有计划但未完成', '以后再做'), 'P00 第 1.2 节的四类: 有计划但未完成 只在左侧', { raw: true }],
  ['37 没有产品的控制归类两次', () => swap(P00, 'GOV-05、GOV-09、', 'GOV-05、GOV-05、GOV-09、'), 'P00 第 1.2 节重复归类：GOV-05', { raw: true }],

  // The number of a control has to be right in every part, also in its prefix
  ['04 拼错前缀的控制编号', () => add(C02, '\n见 ZZZ-01、GV-01 和 DEX-02。\n'), ['引用 ZZZ-01，但前缀 ZZZ 不是控制，也没有在 codes.mjs 中登记', '引用 GV-01，但前缀 GV 不是控制', '引用 DEX-02，但前缀 DEX 不是控制，也没有在 codes.mjs 中登记。是不是 DEV-02', /位置：handbook\/content\/solution\/governance\/02-ai-governance\.md:\d+/], { raw: true }],
  ['04 代码和根目录 README 中拼错的前缀', () => { add(GUARD, '\n# ZZZ-01\n'); add(MAP, '\n见 ZZZ-02。\n'); }, ['products/packages/content-protection/src/content_protection/content_guard.py 引用 ZZZ-01', 'README.md 引用 ZZZ-02'], { raw: true }],
  ['04 已登记的编号体系中没有的编号', () => add(C02, '\n见 MR-99、TH-99、GC-99、ML9 和 SEV9。\n'), ['引用不存在的风险 MR-99', '引用不存在的威胁 TH-99', '引用不存在的成熟度自评的检查项 GC-99', '引用不存在的成熟度等级 ML9', '引用不存在的事件等级 SEV9'], { raw: true }],
  ['04 登记的编号体系读不出来源', () => put(C01, text(C01).replace(/^\| (TH-\d\d) \|/gm, '| **$1** |')), '威胁的编号（第 01 章的威胁表）：只读到 0 项', { raw: true }],
  ['04 控制的前缀又登记为别的编号', () => swap(H + 'checks/codes.mjs', "['CWE', 'EIP', 'ISA', 'UTF']", "['CWE', 'ISA', 'UTF', 'DEV']"), '前缀 DEV 既是控制，又登记为外部标准', { raw: true }],
  ['04 已登记的编号可以写', () => add(C02, '\nTH-03、MR-01、UC-00、ML2、SEV1、CWE-89、UTF-16、GPT-5.2、SHA-256、CVE-2026-12345、GHSA-64mg-x7c3-hgj7。\n'), null],
  ['04 编号速查的范围过期', () => swap(HOME, '| UC-01–UC-54 |', '| UC-01–UC-50 |'), '编号速查中没有 UC-01–UC-54', { raw: true }],
  ['04 公告编号要写完整', () => add(C02, '\nGHSA-64。\n'), 'GHSA-64'],

  ['01 定义行先写证据后写理由', () => { const l = line(C11, '- **SCM-01**'), [, a, why, proof] = l.match(/^(.*?)理由：(.*?)证据：(.*)\n$/); swap(C11, l, `${a}证据：${proof}理由：${why}\n`); }, [/SCM-01 的定义行不合格式："证据："写在了"理由："之前\n    位置：handbook\/content\/solution\/security-domains\/11-ai-supply-chain\.md:\d+/, 'sync.mjs 不能派生：'], { raw: true }],
  ['01 定义行没有理由', () => { const l = line(C12, '- **OUT-06**'); swap(C12, l, l.replace(/理由：.*?(?=证据：)/, '')); }, 'OUT-06 的定义行不合格式：没有写"理由："', { raw: true }],
  ['01 定义行写了两次证据', () => { const l = line(C12, '- **OUT-06**'); swap(C12, l, l.replace('理由：', '证据：记录。理由：')); }, 'OUT-06 的定义行不合格式："证据："写了 2 次', { raw: true }],
  ['01 定义行没有要求', () => { const l = line(C12, '- **OUT-06**'); swap(C12, l, l.replace(/）.*?理由：/, '）理由：')); }, 'OUT-06 的定义行不合格式：要求是空的', { raw: true }],
  ['01 定义行的强度和编号', () => { edit(C12, '- **OUT-06**', '（必须）', '（建议）'); add(C12, '\n**OUTX-07**（必须）做一件事。理由：样例。证据：样例。\n'); }, ['OUT-06 的定义行不合格式：编号后面要紧接（必须）或（应该）', 'OUTX-07 的定义行不合格式：编号要写成三个大写字母'], { raw: true }],
  ['01 停用编号的写法', () => swap(C08, '> 停用的编号：BIZ-16（由 PDL-22 代替）。', '> 停用的编号：BIZ-16，由 PDL-22 代替。'), '08-ai-business-decisions.md 的停用编号读不出来', { raw: true }],

  // A list that is empty or too short
  ['07 自评工具没有检查项', () => { const s = text(MATURITY), i = s.indexOf('var ITEMS = ['), j = s.indexOf('].map(function (r)', i); put(MATURITY, (s.slice(0, i) + 'var ITEMS = [' + s.slice(j)).replace(/\d+ 个可验证的检查项/g, '0 个可验证的检查项').replace(/在 \d+ 个域/g, '在 0 个域')); }, ['成熟度自评：能读出的检查项与页面的 ITEMS：两边都没有读到内容', '成熟度自评的域与检查项所在的域: GC 只在左侧'], { raw: true }],
  ['07 自评工具少了一个控制前缀', () => { swap(MATURITY, line(MATURITY, "  ['GC-05'"), ''); put(MATURITY, text(MATURITY).replace(/53 个可验证的检查项/g, '52 个可验证的检查项')); }, '控制前缀与成熟度自评的检查项: GC CMP 只在左侧', { raw: true }],
  ['07 自评工具有读不出的检查项', () => edit(MATURITY, "  ['GC-06'", "'GC', 4", "'GC', 5"), '能读出的检查项与页面的 ITEMS: GC-06 只在右侧', { raw: true }],
  ['07 自评工具的编号重复', () => edit(MATURITY, "  ['GC-06'", 'GC-06', 'GC-05'), '成熟度自评有重复的检查项编号', { raw: true }],
  ['07 自评工具不再写数量', () => put(MATURITY, text(MATURITY).replace(/\d+ 个可验证的检查项/g, '许多检查项').replace(/在 \d+ 个域/g, '在各个域')), ['自评工具写"N 个可验证的检查项"的位置：只读到 0 项', '自评工具写"在 N 个域"的位置：只读到 0 项'], { raw: true }],
  ['03 第 01 章不再写控制总数', () => put(C01, text(C01).replace(/\d{3} 条控制/g, '全部控制')), '中"NNN 条控制"的总数：只读到 0 项', { raw: true }],
  ['05 网页的说明写旧的组件总数', () => swap(H + 'render/shell-head.html', `${text(P00).match(/^\| K\d\d \|/gm).length} 个组件`, '32 个组件'), /shell-head\.html 写 32 个组件，实际/],
  ['05 没有页面写组件总数', () => { everyPage(/\d\d 个(组件|产品)/g, '全部$1'); put(H + 'render/shell-head.html', text(H + 'render/shell-head.html').replace(/\d\d 个组件/, '全部组件')); }, '写"NN 个组件"或"NN 个产品"的位置：只读到 0 项', { raw: true }],
  ['04 研究动态被清空', () => put(RADAR, '[]'), '研究动态的条目：只读到 0 项', { raw: true }],
  ['15 金融评估不列出控制', () => swap(FINANCE, 'const noted = ', 'const kept = assess; assess = (f, s) => ({...kept(f, s), controls: []});\nconst noted = '), '金融评估列出的控制：只读到 0 项', { raw: true }],
  ['10 第 18 章第 3 节读不出任务', () => swap(C18, '\n## 3. ', '\n### 3. '), '第 18 章第 3 节的任务：只读到 0 项', { raw: true }],
  ['24 发布的工具没有任何链接', () => swap(H + 'build/build.mjs', 'const inline = html => html.', "const inline = html => html.replaceAll('href=', 'data-href=')."), '在发布的交互工具中没有读到任何链接'],
  ['32 第 19 章少一个样板', () => swap(C19, '\n#### C · ', '\n#### 丙 · '), '定级工具的样板与第 19 章的样板: C 只在左侧', { raw: true }],
  ['38 一眼对比没有一行产品', () => put(C26, text(C26).replace(/(^### 4\.\d+ 一眼对比\n[\s\S]*?^\|.*\n\|[-| :]+\|\n)(?:\|.*\n)+/m, '$1')), '第 26 章："一眼对比"表没有一行产品', { raw: true }],

  ['00 删除章节、产品页和数据文件', () => { drop(C15); drop(P06); drop(RADAR); drop(H + 'build/layers.mjs'); }, ['缺少 handbook/content/solution/security-domains/15-monitoring-detection-response.md。需要它的是：检测用例和事件等级、handbook/README.md 的目录表', '缺少 handbook/content/products/P06-detect-respond.md', '缺少 handbook/data/radar/items.json', '缺少 handbook/site/build/layers.mjs。需要它的是：handbook/site/'], { raw: true }],
  ['00 删除一个交互工具', () => drop(MATRIX), '缺少 handbook/interactive/trust-risk-matrix.html。需要它的是：labs.mjs 中的"信任 × 风险决策矩阵"', { raw: true }],
  ['00 没有安装依赖', () => put('node_modules/marked/package.json', '{"name":"marked","main":"gone.js"}'), /没有安装 marked\n    怎么改：在 handbook\/site 运行 npm ci/, { raw: true }],
  ['00 数据文件不是 JSON', () => put(RADAR, '{'), /检查没有做完，停在 \w+\.mjs:\d+：/, { raw: true }],

  ...[['文字', '\nHINT = "请在新会话中重新发起"\n'], ['分成两行的文字', '\nHINT = ("请由用户在新会话"\n        f"中重新发起")\n'], ['文档字符串', '\ndef hint():\n    """在新会话中重新发起"""\n']].map(([what, code]) => [`25 代码中的旧说法：${what}`, () => add(GUARD, code), /products\/packages\/content-protection\/src\/content_protection\/content_guard\.py 的提示文字写了"新会话中重新发起"[^\n]*\n    位置：products\/packages\/content-protection\/src\/content_protection\/content_guard\.py:\d+/, WORDING]),
  ['25 数据文件中的旧说法', () => add(CODE('security_policies/resources/text_security_rules.yaml'), '\nhint: S1 场景只要求基线\n'), /rules\.yaml 的提示文字写了"S1 场景只要求基线"/, WORDING],
  ['25 代码中的注释和正确的说法', () => { put(DESIGN, text(DESIGN).replaceAll('由用户在新会话中重新发起', '由用户用独立的可信来源核对后，作为新任务重新发起')); add(GUARD, '\n# 旧说法：在新会话中重新发起\nHINT = "核对后作为新任务重新发起"\n'); add(CODE('security_policies/resources/text_security_rules.yaml'), '\n# 在新会话中重新发起\n'); }, null, { env: { CHECK_CODE_WORDING: '1' } }],

  ['正例 32 样板 A 补上实测数字后写通过', () => { swap(C19, '未验证：D6 时还没有试点数据', 'D36 测得中位用时 4 小时，返工率没有上升'); swap(C19, '研发主管 | 未验证 |', '研发主管 | 通过 |'); }, null, { sync: true }],
  ['正例 32 一种能力只加一个工具中的条件', () => swap(C19, '○ Agent 与自动化、R2 或更高操作', '○ Agent 与自动化、R2 或更高操作、远程 MCP 服务'), null, { sync: true }],
  ['正例 33 改写触发条件的说明', () => swap(T01, '| 数据出境 | 包括调用境外模型 API |', '| 数据出境 | 包括使用境外的模型 API |'), null],
  ['正例 34 改写任务单的证据说明', () => swap(SCOPING, "'资产登记号'", "'资产清单中的编号'"), null],
  ['正例 35 改写未满足时的做法', () => swap(C18, '不启用。继续用采购、报销、SSO 和自报补充清单。', '不启用。先用采购和自报补充清单。'), null],
  ['正例 36 企业调整登记覆盖率的目标', () => swap(C18, '| 登记覆盖率 | ≥ 95% |', '| 登记覆盖率 | ≥ 90% |'), null],
  ['正例 37 改写消除条件的前提', () => swap(H + 'build/effects.mjs', "'每个资源都校验受众；网关不透传令牌'", "'每个资源都校验受众；任何一层都不透传令牌'"), null, { sync: true }],
  ['38 商业产品配内部系统的指标', () => swap(C26, '商业产品：未找到同口径测评。厂商内部系统另有自报结果，见 4.2 节，不用于产品效果比较 |', '精确率最高 92%〔内部系统，自报〕 |'), /Databricks 数据分类 是商业产品，但数字测的是内部系统/],
  ['38 数字没有写明谁测的', () => swap(C26, '准确率 98%，没有方法〔商业产品，自报〕', '准确率 98%'), /Varonis 的"准确率 98%"没有写明被测对象和谁测的/],
  ['38 只改下次核对的日期', () => swap(C26, '下次核对：2027 年 3 月', '下次核对：2027 年 6 月'), /第 26 章：下次核对是 2027 年 6 月，但结论最后核对于 2026 年 12 月/],
  ['38 重新核对结论后可以改日期', () => { swap(C26, '下次核对：2027 年 3 月', '下次核对：2027 年 6 月'); swap(C26, '> 结论核对：2026 年 12 月', '> 结论核对：2027 年 3 月'); }, null],
];

/** Every local module that Node really loads for a build changes the fingerprint. V8 lists the modules, so this does not repeat the search in sources.mjs. */
function fingerprint() {
  const cover = join(TOP, 'cover');
  must(run(process.execPath, ['handbook/site/build/build.mjs', '--out', join(TOP, 'pages')], REPO, { NODE_V8_COVERAGE: cover }));
  // On macOS the temporary folder is a link, and V8 gives the real path. So look at the end of the path
  const loaded = [...new Set(readdirSync(cover).flatMap(f => JSON.parse(readFileSync(join(cover, f), 'utf8')).result.map(r => decodeURIComponent(r.url).match(/\/repo\/(handbook\/site\/(?!node_modules\/).+\.mjs)$/)?.[1]).filter(Boolean)))];
  const hash = () => must(run(process.execPath, ['--input-type=module', '-e', `import { sourcesHash } from ${JSON.stringify(pathToFileURL(at('handbook/site/build/sources.mjs')).href)}; console.log(sourcesHash(process.argv[1]))`, at('handbook')]));
  const before = hash(), missed = loaded.filter(f => { const s = text(f); add(f, '\n// changed\n'); const same = hash() === before; writeFileSync(at(f), s); return same; });
  if (loaded.length < 3 || !loaded.includes('handbook/site/build/build.mjs')) return `没有读到构建加载的模块：${loaded}`;
  for (const f of ['handbook/site/package.json', 'handbook/site/package-lock.json']) { const s = text(f); writeFileSync(at(f), s.replace('12.0.2', '12.0.1')); if (hash() === before) missed.push(f); writeFileSync(at(f), s); }
  // The parser itself: a changed copy in this temporary folder changes the pages, so it has to change the fingerprint
  const parser = join(TOP, 'node_modules/marked/lib/marked.esm.js'), s = readFileSync(parser, 'utf8');
  writeFileSync(parser, s + '\n'); if (hash() === before) missed.push('node_modules/marked'); writeFileSync(parser, s);
  return missed.length ? `改了这些文件，指纹没有变：${missed.join('、')}` : '';
}

const MISSING_PARTS = 6;  // the slowest case, so it is several cases that can run at the same time
/** Delete one needed file at a time: the message names the file, and no stack of Node is shown. The list comes from the folders, so a new page or script is tried too. */
function missingFiles(part) {
  const wrong = [], files = git('ls-files', '-z').split('\0').filter(f => /^handbook\/(content|docs|data\/radar)\/|^handbook\/interactive\/.*\.(html|css|js)$|^handbook\/site\/(?!checks\/check\.)|^handbook\/README\.md$|^(README|products\/README)\.md$|^products\/tests\/(claims|scoping_samples)\.json$|^products\/packages\/[\w-]+\/src\/(component_trust\/component_scan|development_review\/change_checks|coding_agent_hooks\/client_events)\.py$|^products\/packages\/[\w-]+\/src\/incident_response\/resources\/event_detection_rules\.yaml$|^products\/frameworks\/[\w-]+\/src\/security_policies\/(trust_risk_matrix\.py|resources\/instruction_files\.json)$/.test(f));
  if (files.length < 80) return `只找到 ${files.length} 个要试的文件`;
  for (const f of files.filter((_, i) => i % MISSING_PARTS === part)) {
    const s = readFileSync(at(f)); drop(f);
    const c = run(process.execPath, ['handbook/site/checks/check.mjs']); writeFileSync(at(f), s);
    if (c.status !== 1 || !c.stderr.includes(`缺少 ${f}。需要它的是：`) || !c.stderr.includes('怎么改：') || /^\s+at |node:internal/m.test(c.stderr)) wrong.push(`${f}：退出码 ${c.status}，${c.stderr.trim().slice(0, 200)}`);
  }
  return wrong.join('\n      ');
}

/** sync.mjs derives nothing from a definition line in another form: no file changes, and the message names the line. */
function refuses() {
  const l = line(C11, '- **SCM-01**') , [, a, why, proof] = l.match(/^(.*?)理由：(.*?)证据：(.*)\n$/);
  swap(C11, l, `${a}证据：${proof}理由：${why}\n`); git('add', '-A'); git('commit', '-qm', 'x');
  const r = run(process.execPath, ['handbook/site/build/sync.mjs']), changed = git('status', '--porcelain').trim();
  return [[r.status === 1, `退出码是 ${r.status}`], [!changed, `改了文件：${changed}`], [/11-ai-supply-chain\.md:\d+ SCM-01 的定义行不合格式："证据："写在了"理由："之前/.test(r.stderr), `输出是 ${r.stderr.trim()}`]].filter(([ok]) => !ok).map(x => x[1]).join('；');
}

/** This self test also runs when node_modules is a link to another folder. */
function linkedModules() {
  symlinkSync(join(TOP, 'node_modules'), at('handbook/site/node_modules'));
  const r = run(process.execPath, ['handbook/site/checks/check.selftest.mjs', '没有错误时通过']);
  return r.status === 0 && /自测 1 项，失败 0 项/.test(r.stdout) ? '' : `退出码 ${r.status}：${(r.stderr || r.stdout).trim().slice(0, 300)}`;
}

/** The text of every checkbox in chapter 17 of the built page, as the browser gives it. */
const checklist17 = () => {
  const { docs } = runInNewContext(`(${text('handbook/dist/index.html').match(/const DATA = (.*);$/m)[1]})`);
  return [...docs.c17.html.matchAll(/<li><input [^>]*type="checkbox"[^>]*>([\s\S]*?)<\/li>/g)].map(m => m[1].replace(/<[^>]+>/g, ''));
};

/** Ticks stay with their control when the list changes. The texts come from pages that are really built. */
function ticks() {
  const F = 'handbook/content/solution/delivery/17-audit-checklist-maturity.md', row = id => line(F, `- [ ] **${id}**`), at = (items, k) => items.findIndex(i => i.key === k);
  rmSync(join(REPO, 'handbook/dist'), { recursive: true, force: true });
  must(run(process.execPath, ['handbook/site/build/build.mjs', '--out', join(REPO, 'handbook/dist')], REPO));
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
  const md = '../content/solution/governance/01-landscape-threat-model.md#5', web = 'https://example.com/a.md', wrong = [], says = (stopped, sent, href) => `1 个处理程序，阻止 ${stopped} 次，发送"${sent}"，打开 ${href}`;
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

const stageFixtures = () => git('add', '-A', '-f', '--', '.', ':(exclude)handbook/dist');

function reset() {
  git('reset', '-q', '--hard', 'base'); git('clean', '-qfdx');
  put('.git/info/exclude', ''); writeFileSync(PERSONAL, '');
}

const needed = new Set();  // rules of check.mjs that at least one case needs

const located = new Set();  // rules that gave path:line at least once
// These are about a whole file, so there is no line to give
const WHOLE_FILE = /^缺少 |的文件名没有以|有两个文件|属于指定的敏感文件类型|被 \.gitignore 忽略|还没有加入 Git|不能派生|^无法构建网页|^检查没有做完|^handbook\/dist\//;
/** Every message says how to repair the mistake, and gives a position when it names a page or a source file. */
function unclear(said) {
  for (const [s, msg] of said) {
    const [first, ...more] = msg.split('\n'), place = more.find(l => l.startsWith('    位置：'));
    if (!/\n    怎么改：\S/.test(msg)) return `没有写怎么改：${first}`;
    if (!place && !WHOLE_FILE.test(first) && /(?:handbook|products|docs)\/[\w./-]+\.(?:md|html|py|ya?ml|json|mjs)|README\.md/.test(first)) return `没有写位置：${first}`;
    if (place && !/^    位置：(?:handbook|products|docs|README\.md)\S*/.test(place)) return `位置不是仓库中的路径：${place}`;
    if (/^    位置：\S+:\d+/.test(place ?? '')) located.add(s);
  }
  return '';
}

function trial([, mistake, want, { raw, untracked, sync, build: buildWant, env: more = {} } = {}]) {
  mistake();
  if (sync) must(run(process.execPath, ['handbook/site/build/sync.mjs']));
  if (!raw) {
    const b = build();
    if (buildWant && (b.status === 0 || !buildWant.test(b.stderr))) return `build.mjs 应该失败并写出 ${buildWant}，退出码是 ${b.status}`;
    if (!want && b.status !== 0) return `build.mjs 失败：${b.stderr}`;
  }
  if (!untracked) stageFixtures();
  const trace = join(TOP, 'sites.json'); rmSync(trace, { force: true });
  const c = run(process.execPath, ['handbook/site/checks/check.mjs'], REPO, { CHECK_SITES: trace, ...more }), out = c.stdout + c.stderr;
  if (!want) return c.status === 0 ? '' : `应该通过，实际输出：${c.stderr.trim()}`;
  if (c.status === 0) return `应该失败，实际通过`;
  const wants = [want].flat(), missing = text => wants.filter(w => !(w instanceof RegExp ? w.test(text) : text.includes(w)));
  if (missing(out).length) return `失败的原因不对，应该写出 ${missing(out)}，实际输出：${c.stderr.trim().slice(0, 600)}`;
  // A rule is needed here when the case could not succeed without the messages of that rule
  const said = existsSync(trace) ? JSON.parse(readFileSync(trace, 'utf8')) : [];
  if (unclear(said)) return unclear(said);
  for (const s of new Set(said.map(x => x[0]))) if (missing(said.filter(x => x[0] !== s).map(x => x[1]).join('\n')).length) needed.add(s);
  return '';
}

/** Every call of expect(), same() and need() in check.mjs, as line:column. The rules start at section 0; the lines above it define these functions. */
const rules = () => {
  const lines = text('handbook/site/checks/check.mjs').split('\n'), start = lines.findIndex(l => l.startsWith('// 0. '));
  return lines.flatMap((l, i) => i < start || /^\s*\/\//.test(l) ? [] : [...l.matchAll(/(?<![\w.$])(?:expect|same|need)\(/g)].map(m => ({ at: `${i + 1}:${m.index + 1}`, says: l.slice(m.index).trim().slice(0, 150) })));
};

// Copy the working tree: tracked files and new files that the repository does not ignore
const real = (...a) => must(run('git', ['ls-files', '-z', ...a], ROOT)).split('\0').filter(f => f && !f.startsWith('.claude/') && existsSync(join(ROOT, f)));
// .gitignore names the folder node_modules/. When it is a link, Git lists it as a file. Other links stay links
for (const f of [...real(), ...real('-o', '--exclude-per-directory=.gitignore')]) {
  if (/(^|\/)node_modules$/.test(f)) continue;
  mkdirSync(dirname(at(f)), { recursive: true });
  if (lstatSync(join(ROOT, f)).isSymbolicLink()) symlinkSync(readlinkSync(join(ROOT, f)), at(f)); else copyFileSync(join(ROOT, f), at(f));
}
cpSync(realpathSync(join(SITE, 'node_modules')), join(TOP, 'node_modules'), { recursive: true });  // above the copy, so that Git does not see it. Not a link: a case that changes a package would change the real one
must(run(process.execPath, ['handbook/site/build/build.mjs'], REPO));
must(run('git', ['init', '-q', '--template=']));
stageFixtures(); git('commit', '-qm', 'base'); git('tag', 'base');

// These return what is wrong, and do not run check.mjs
const OWN = [['指纹包括构建加载的全部模块和依赖', fingerprint], ...Array.from({ length: MISSING_PARTS }, (_, i) => [`缺少文件时说明缺哪个文件（${i + 1}/${MISSING_PARTS}）`, () => missingFiles(i)]), ['定义行不合格式时 sync 不派生', refuses], ['node_modules 是符号链接时自测能运行', linkedModules], ['勾选状态跟随控制编号', ticks], ['清单在多个标签页、存储失败和新版本记录下', tabs], ['工具中的章节链接', links], ['金融评估换版本后重新确认', versions]];
const only = process.argv[2] ?? '', TRIALS = [...CASES, ...OWN], chosen = TRIALS.map((_, i) => i).filter(i => TRIALS[i][0].includes(only));
const attempt = c => {
  reset();
  try { return (OWN.includes(c) ? c[1]() : trial(c)) || ''; } catch (e) { return `用例无法运行：${e.message}`; }
};
// A worker gets the number of one case at a time, and answers with the reason why it failed. At the end it hands over the rules that it saw
if (process.send) {
  process.on('message', i => process.send(i === null ? { needed: [...needed], located: [...located] } : { i, why: attempt(TRIALS[i]) }, () => i === null && process.exit(0)));
  process.send({ ready: true });
  await new Promise(() => {});
}
let failed = 0, ran = 0;
const report = (i, why) => { ran++; if (why) { failed++; console.error(`失败  ${TRIALS[i][0]}\n      ${why}`); } else console.log(`通过  ${TRIALS[i][0]}`); };
const workers = Math.min(Number(process.env.SELFTEST_WORKERS) || Math.min(8, Math.max(1, availableParallelism() - 2)), chosen.length);
if (workers <= 1) for (const i of chosen) report(i, attempt(TRIALS[i]));
else {
  const queue = [...chosen].sort((a, b) => OWN.includes(TRIALS[b]) - OWN.includes(TRIALS[a]));  // the slow ones first
  await Promise.all(Array.from({ length: workers }, () => new Promise((done, broken) => {
    const child = fork(fileURLToPath(import.meta.url));
    let finished = false;
    child.on('message', m => {
      if (m.needed) { finished = true; m.needed.forEach(r => needed.add(r)); m.located.forEach(r => located.add(r)); return; }
      if (!m.ready) report(m.i, m.why);
      child.send(queue.shift() ?? null);
    });
    child.on('exit', code => finished ? done() : broken(new Error(`自测的一个进程中途退出，退出码 ${code}`)));
  })));
}
if (!ran) { console.error(`没有名称包含"${only}"的用例`); process.exit(1); }
// If a rule always passed, would a case fail? Only the full run can tell
if (!only) {
  reset();
  const all = rules(), idle = all.filter(r => !needed.has(r.at)), strange = [...needed].filter(s => !all.some(r => r.at === s));
  for (const r of idle) console.error(`没有反例  check.mjs:${r.at}  ${r.says}`);
  if (process.env.SHOW_UNLOCATED) for (const r of all) if (!located.has(r.at)) console.log(`没有行号  check.mjs:${r.at}  ${r.says}`);
  for (const s of strange) console.error(`读不出规则  check.mjs:${s || '（没有位置）'}`);
  failed += idle.length + strange.length;
  console.log(`check.mjs 有 ${all.length} 条规则，${all.length - idle.length} 条有反例，${located.size} 条在反例中给出了 文件:行号`);
}
console.log(`自测 ${ran} 项，失败 ${failed} 项`);
if (ran !== chosen.length) { console.error(`应该运行 ${chosen.length} 项，实际 ${ran} 项`); failed++; }
process.exit(failed ? 1 : 0);
