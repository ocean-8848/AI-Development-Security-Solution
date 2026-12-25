// Proves that check.mjs and build.mjs fail when they should: puts one mistake at a time into a copy of the repository and reads the result.
// Usage: node check.selftest.mjs [text in the name of a case]   Exit code 1 when a mistake is not found, or when correct content is refused.
// The copy holds what a commit of the working tree would hold, so uncommitted changes are tested too. It is in the temporary folder of the system and is deleted at the end.
import { readFileSync, writeFileSync, appendFileSync, mkdirSync, mkdtempSync, rmSync, copyFileSync, symlinkSync, existsSync, readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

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
const row = (path, a = 'X', b = 'Y') => `| \`${path}\` | ${a} | ${b} |\n`, tests = () => line(MAP, '| `tools/tests/`');
const intoMap = s => swap(MAP, tests(), tests() + s);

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

let failed = 0, ran = 0;
const only = process.argv[2] ?? '';
for (const c of [...CASES, ['指纹包括构建加载的全部模块', fingerprint]].filter(c => c[0].includes(only))) {
  reset(); ran++;
  let why;
  try { why = c[1] === fingerprint ? fingerprint() : trial(c); } catch (e) { why = `用例无法运行：${e.message}`; }
  if (why) { failed++; console.error(`失败  ${c[0]}\n      ${why}`); } else console.log(`通过  ${c[0]}`);
}
if (!ran) { console.error(`没有名称包含"${only}"的用例`); process.exit(1); }
console.log(`自测 ${ran} 项，失败 ${failed} 项`);
process.exit(failed ? 1 : 0);
