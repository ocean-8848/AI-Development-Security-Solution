// A copy of the repository in a temporary folder, and the ways to put a mistake into it.
import {
  readFileSync,
  writeFileSync,
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  copyFileSync,
  cpSync,
  realpathSync,
  symlinkSync,
  lstatSync,
  readlinkSync,
  existsSync,
} from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const SITE = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
export const ROOT = resolve(SITE, '../..');
export const TOP = mkdtempSync(join(tmpdir(), 'handbook-selftest-'));
export const REPO = join(TOP, 'repo');
export const PERSONAL = join(TOP, 'personal.gitconfig');
process.on('exit', () => rmSync(TOP, { recursive: true, force: true }));
for (const s of ['SIGINT', 'SIGTERM']) process.on(s, () => process.exit(130));
// The Git settings of the user and of the computer do not count. GIT_DIR and similar variables are set inside a Git
// hook and would point at the real repository
export const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')));
Object.assign(env, {
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: PERSONAL,
  XDG_CONFIG_HOME: TOP,
  GIT_AUTHOR_NAME: 'selftest',
  GIT_AUTHOR_EMAIL: 'selftest@example.invalid',
  GIT_COMMITTER_NAME: 'selftest',
  GIT_COMMITTER_EMAIL: 'selftest@example.invalid',
});
writeFileSync(PERSONAL, '');
export const run = (cmd, args, cwd = REPO, more = {}) =>
  spawnSync(cmd, args, { cwd, env: { ...env, ...more }, encoding: 'utf8', maxBuffer: 1 << 26 });
export const must = r => {
  if (r.status !== 0) throw new Error(`${r.stderr || r.stdout || r.error}`);
  return r.stdout;
};
export const git = (...a) => must(run('git', a));
export const at = f => join(REPO, f);
export const text = f => readFileSync(at(f), 'utf8');
export const put = (f, s) => {
  mkdirSync(dirname(at(f)), { recursive: true });
  writeFileSync(at(f), s);
};
export const add = (f, s) => appendFileSync(at(f), s);
export const swap = (f, a, b) => {
  const s = text(f);
  const n = s.split(a).length - 1;
  if (n !== 1) throw new Error(`${f} 中应该有一处，实际有 ${n} 处：${a}`);
  writeFileSync(
    at(f),
    s.replace(a, () => b),
  );
};
export const drop = f => rmSync(at(f));
export const line = (f, start) => {
  const l = text(f)
    .split('\n')
    .filter(x => x.startsWith(start));
  if (l.length !== 1) throw new Error(`${f} 中应该有一行以 ${start} 开头，实际有 ${l.length} 行`);
  return l[0] + '\n';
};
export const build = () => {
  rmSync(join(REPO, 'handbook/dist'), { recursive: true, force: true });
  return run(process.execPath, ['handbook/site/build/build.mjs']);
};
export const MAP = 'README.md';
export const HOME = 'handbook/README.md';
export const P00 = 'handbook/content/products/P00-overview.md';
export const DIST = 'handbook/dist/interactive/';
export const GUARD = 'products/packages/content-protection/src/content_protection/content_guard.py';
export const TR = 'products/README.md';
export const PACKAGE = 'products/packages/content-labeling/src/content_labeling/';
export const PYPROJECT = 'products/packages/content-labeling/pyproject.toml';
export const ALL = 'products/pyproject.toml';
export const CODE = f => {
  const d = f.split('/')[0].replaceAll('_', '-');
  return `products/${['security-policies', 'inspection-runtime'].includes(d) ? 'frameworks' : 'packages'}/${d}/src/${f}`;
};
export const LABEL_PAGE = 'products/packages/content-labeling/README.md';
export const PEOPLE = 'reviewer-directory';
export const PHISH = 'phishing-response';
export const REVIEW = 'development-review';
export const CONFIG = 'configuration-checks';
export const GATE = 'tool-gateway';
export const LAB = 'handbook/interactive/';
export const CARDS = LAB + 'index.html';
export const LINKS = '<script src="assets/chapter-links.js"></script>';
export const card = name => line(CARDS, `    <a class="card lab" href="${name}.html">`);
export const row = (path, a = 'X', b = 'Y') => `| \`${path}\` | ${a} | ${b} |\n`;
export const tests = () => line(MAP, '| `products/tests/`');
export const intoMap = s => swap(MAP, tests(), tests() + s);
// In the same section, behind the table
export const belowMap = s => swap(MAP, '\n修改后运行 [CLAUDE.md]', `${s}\n修改后运行 [CLAUDE.md]`);

export const C15 = 'handbook/content/solution/security-domains/15-monitoring-detection-response.md';
export const P06 = 'handbook/content/products/P06-detect-respond.md';
export const C05 = 'handbook/content/solution/scenarios/05-ai-assisted-development.md';
export const FILES = 'products/frameworks/security-policies/src/security_policies/resources/instruction_files.json';
export const MATRIX = LAB + 'trust-risk-matrix.html';
export const FINANCE = LAB + 'financial-review.html';
export const SCOPING = LAB + 'scenario-scoping.html';
export const T01 = 'handbook/content/templates/T01-ai-system-intake-review.md';
export const T02 = 'handbook/content/templates/T02-ai-incident-runbook.md';
export const T03 = 'handbook/content/templates/T03-ai-vendor-security-questionnaire.md';
export const MATURITY = LAB + 'maturity-assessment.html';
export const C07 = 'handbook/content/solution/scenarios/07-agent-automation.md';
export const C12 = 'handbook/content/solution/security-domains/12-ai-output-security.md';
export const C01 = 'handbook/content/solution/governance/01-landscape-threat-model.md';
export const C02 = 'handbook/content/solution/governance/02-ai-governance.md';
export const C03 = 'handbook/content/solution/governance/03-standards-compliance.md';
export const C18 = 'handbook/content/solution/delivery/18-implementation-roadmap.md';
export const C19 = 'handbook/content/solution/delivery/19-scenario-tooling.md';
export const C26 = 'handbook/content/solution/ai-for-security/26-ai-for-data-security.md';
export const H = 'handbook/site/';
export const OLD_LIMIT = () => {
  swap(MATRIX, 'var risk = limit ? 3 : r;', 'var risk = r;');
  swap(
    MATRIX,
    "fin: spent ? '拒绝' : base",
    "fin: spent ? '拒绝' : limit ? DEC[Math.min(DEC.indexOf(base) + 1, 3)] : base",
  );
};
export const C11 = 'handbook/content/solution/security-domains/11-ai-supply-chain.md';
export const RADAR = 'handbook/data/radar/items.json';
export const DESIGN = CODE('development_review/design_review.py');
export const WORDING = { env: { CHECK_CODE_WORDING: '1' }, raw: true };
export const everyPage = (re, to) => {
  for (const f of git('ls-files', '-z', '--', '*.md')
    .split('\0')
    .filter(f => /^(README\.md|products\/README\.md|handbook\/)/.test(f)))
    writeFileSync(at(f), text(f).replace(re, to));
};
export const C06 = 'handbook/content/solution/scenarios/06-ai-applications-rag.md';
export const C08 = 'handbook/content/solution/scenarios/08-ai-business-decisions.md';
export const C17 = 'handbook/content/solution/delivery/17-audit-checklist-maturity.md';
export const P01 = 'handbook/content/products/P01-governance-people.md';
export const GUARDS = 'products/tests/claims.json';
export const SAME_LEVEL = 'products/tests/scoping_samples.json';
export const DEFINE = id => `\n**${id}**（必须）做一件事。理由：样例。证据：样例。\n`;
// Replace inside the only line that starts with `start`
export const edit = (f, start, a, b) => {
  const l = line(f, start);
  if (!l.includes(a)) throw new Error(`${f} 的 ${start} 一行中没有：${a}`);
  swap(
    f,
    l,
    l.replace(a, () => b),
  );
};
export const REQUIRED = () => [...text(C15).matchAll(/^\| (UC-\d{2}) \|.*\| 必选 \|/gm)].map(m => m[1]).join('、');
export const stageFixtures = () => git('add', '-A', '-f', '--', '.', ':(exclude)handbook/dist');
export function reset() {
  git('reset', '-q', '--hard', 'base');
  git('clean', '-qfdx');
  put('.git/info/exclude', '');
  writeFileSync(PERSONAL, '');
}
// Copy the working tree: tracked files and new files that the repository does not ignore
export const real = (...a) =>
  must(run('git', ['ls-files', '-z', ...a], ROOT))
    .split('\0')
    .filter(f => f && !f.startsWith('.claude/') && existsSync(join(ROOT, f)));
// .gitignore names the folder node_modules/. When it is a link, Git lists it as a file. Other links stay links
for (const f of [...real(), ...real('-o', '--exclude-per-directory=.gitignore')]) {
  if (/(^|\/)node_modules$/.test(f)) continue;
  mkdirSync(dirname(at(f)), { recursive: true });
  if (lstatSync(join(ROOT, f)).isSymbolicLink()) symlinkSync(readlinkSync(join(ROOT, f)), at(f));
  else copyFileSync(join(ROOT, f), at(f));
}
// Above the copy, so that Git does not see it. Not a link: a case that changes a package would change the real one
cpSync(realpathSync(join(SITE, 'node_modules')), join(TOP, 'node_modules'), { recursive: true });
must(run(process.execPath, ['handbook/site/build/build.mjs'], REPO));
must(run('git', ['init', '-q', '--template=']));
stageFixtures();
git('commit', '-qm', 'base');
git('tag', 'base');
