// Proves that check.mjs and build.mjs fail when they should: puts one mistake at a time into a copy of the repository
// and reads the result.
// Usage: node handbook/site/checks/check.selftest.mjs [text in the name of a case, or the name of a file in
// selftest/cases/]   Exit code 1 when a mistake is not found, or when correct content is refused.
// The cases run in several processes, each with a copy of its own. SELFTEST_WORKERS=1 runs them one after another.
// The copy holds what a commit of the working tree would hold, so uncommitted changes are tested too. It is in the
// temporary folder of the system and is deleted at the end.
import { readFileSync, rmSync, existsSync, readdirSync } from 'node:fs';
import { fork } from 'node:child_process';
import { availableParallelism } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TOP, REPO, env, run, must, at, text, build, stageFixtures, reset } from './selftest/workspace.mjs';
import { OWN } from './selftest/behaviour.mjs';

// The rules of check.mjs that at least one case needs, and the rules that gave path:line at least once
const needed = new Set();
const located = new Set();

// These are about a whole file, so there is no line to give
const WHOLE_FILE =
  /^缺少 |的文件名没有以|有两个文件|属于指定的敏感文件类型|被 \.gitignore 忽略|还没有加入 Git|不能派生|^无法构建网页|^检查没有做完|^handbook\/dist\//;
/** Every message says how to repair the mistake, and gives a position when it names a page or a source file. */
function unclear(said) {
  for (const [s, msg] of said) {
    const [first, ...more] = msg.split('\n');
    const place = more.find(l => l.startsWith('    位置：'));
    if (!/\n    怎么改：\S/.test(msg)) return `没有写怎么改：${first}`;
    if (
      !place &&
      !WHOLE_FILE.test(first) &&
      /(?:handbook|products|docs)\/[\w./-]+\.(?:md|html|py|ya?ml|json|mjs)|README\.md/.test(first)
    )
      return `没有写位置：${first}`;
    if (place && !/^    位置：(?:handbook|products|docs|README\.md)\S*/.test(place))
      return `位置不是仓库中的路径：${place}`;
    if (/^    位置：\S+:\d+/.test(place ?? '')) located.add(s);
  }
  return '';
}

/** Put the mistake in, run check.mjs and compare what it says. Gives back why the case failed. */
function trial([, mistake, want, { raw, untracked, sync, build: buildWant, env: more = {} } = {}]) {
  mistake();
  if (sync) must(run(process.execPath, ['handbook/site/build/sync.mjs']));
  if (!raw) {
    const b = build();
    if (buildWant && (b.status === 0 || !buildWant.test(b.stderr)))
      return `build.mjs 应该失败并写出 ${buildWant}，退出码是 ${b.status}`;
    if (!want && b.status !== 0) return `build.mjs 失败：${b.stderr}`;
  }
  if (!untracked) stageFixtures();
  const trace = join(TOP, 'sites.json');
  rmSync(trace, { force: true });
  const c = run(process.execPath, ['handbook/site/checks/check.mjs'], REPO, { CHECK_SITES: trace, ...more });
  const out = c.stdout + c.stderr;
  if (!want) return c.status === 0 ? '' : `应该通过，实际输出：${c.stderr.trim()}`;
  if (c.status === 0) return `应该失败，实际通过`;
  const wants = [want].flat();
  const missing = text => wants.filter(w => !(w instanceof RegExp ? w.test(text) : text.includes(w)));
  if (missing(out).length)
    return `失败的原因不对，应该写出 ${missing(out)}，实际输出：${c.stderr.trim().slice(0, 600)}`;
  // A rule is needed here when the case could not succeed without the messages of that rule
  const said = existsSync(trace) ? JSON.parse(readFileSync(trace, 'utf8')) : [];
  if (unclear(said)) return unclear(said);
  for (const s of new Set(said.map(x => x[0])))
    if (
      missing(
        said
          .filter(x => x[0] !== s)
          .map(x => x[1])
          .join('\n'),
      ).length
    )
      needed.add(s);
  return '';
}

/** Every call of expect(), same() and need() in the files of rules, as file:line:column. */
const rules = () =>
  ['pages.mjs', ...readdirSync(at('handbook/site/checks/rules')).map(f => `rules/${f}`)].flatMap(f => {
    const lines = text(`handbook/site/checks/${f}`).split('\n');
    return lines.flatMap((l, i) =>
      /^\s*\/\//.test(l)
        ? []
        : [...l.matchAll(/(?<![\w.$])(?:expect|same|need)\(/g)].map(m => ({
            at: `${f}:${i + 1}:${m.index + 1}`,
            says: [l.slice(m.index), ...lines.slice(i + 1, i + 4)]
              .map(x => x.trim())
              .join(' ')
              .slice(0, 150),
          })),
    );
  });

// The cases for the rules of one file stand in a file of the same name. A case is [name, mistake, message, options].
//   message   text or expression that check.mjs must print, or a list of them. null: check.mjs must pass
//   options   raw: do not build the pages again after the mistake. sync: run sync.mjs first. untracked: do not add new
//             files to Git. build: what build.mjs must print when it fails. env: variables for check.mjs
const CASES = [];
for (const f of readdirSync(new URL('./selftest/cases/', import.meta.url)).sort())
  for (const [name, ...rest] of (await import(`./selftest/cases/${f}`)).default)
    CASES.push([`${f.slice(0, -4)}：${name}`, ...rest]);

const only = process.argv[2] ?? '';
const TRIALS = [...CASES, ...OWN];
const chosen = TRIALS.map((_, i) => i).filter(i => TRIALS[i][0].includes(only));
const attempt = c => {
  reset();
  try {
    return (OWN.includes(c) ? c[1]() : trial(c)) || '';
  } catch (e) {
    return `用例无法运行：${e.message}`;
  }
};

// A worker gets the number of one case at a time, and answers with the reason why it failed. At the end it hands over
// the rules that it saw
if (process.send) {
  process.on('message', i =>
    process.send(
      i === null ? { needed: [...needed], located: [...located] } : { i, why: attempt(TRIALS[i]) },
      () => i === null && process.exit(0),
    ),
  );
  process.send({ ready: true });
  await new Promise(() => {});
}

let failed = 0;
let ran = 0;
const report = (i, why) => {
  ran++;
  if (why) {
    failed++;
    console.error(`失败  ${TRIALS[i][0]}\n      ${why}`);
  } else console.log(`通过  ${TRIALS[i][0]}`);
};
const workers = Math.min(
  Number(process.env.SELFTEST_WORKERS) || Math.min(8, Math.max(1, availableParallelism() - 2)),
  chosen.length,
);
if (workers <= 1) for (const i of chosen) report(i, attempt(TRIALS[i]));
else {
  const queue = [...chosen].sort((a, b) => OWN.includes(TRIALS[b]) - OWN.includes(TRIALS[a])); // the slow ones first
  await Promise.all(
    Array.from(
      { length: workers },
      () =>
        new Promise((done, broken) => {
          const child = fork(fileURLToPath(import.meta.url));
          let finished = false;
          child.on('message', m => {
            if (m.needed) {
              finished = true;
              m.needed.forEach(r => needed.add(r));
              m.located.forEach(r => located.add(r));
              return;
            }
            if (!m.ready) report(m.i, m.why);
            child.send(queue.shift() ?? null);
          });
          child.on('exit', code => (finished ? done() : broken(new Error(`自测的一个进程中途退出，退出码 ${code}`))));
        }),
    ),
  );
}
if (!ran) {
  console.error(`没有名称包含"${only}"的用例`);
  process.exit(1);
}

// If a rule always passed, would a case fail? Only the full run can tell
if (!only) {
  reset();
  const all = rules();
  const idle = all.filter(r => !needed.has(r.at));
  const strange = [...needed].filter(s => !all.some(r => r.at === s));
  for (const r of idle) console.error(`没有反例  checks/${r.at}  ${r.says}`);
  if (process.env.SHOW_UNLOCATED)
    for (const r of all) if (!located.has(r.at)) console.log(`没有行号  checks/${r.at}  ${r.says}`);
  for (const s of strange) console.error(`读不出规则  checks/${s || '（没有位置）'}`);
  failed += idle.length + strange.length;
  console.log(
    `check.mjs 有 ${all.length} 条规则，${all.length - idle.length} 条有反例，${located.size} 条在反例中给出了 文件:行号`,
  );
}
console.log(`自测 ${ran} 项，失败 ${failed} 项`);
if (ran !== chosen.length) {
  console.error(`应该运行 ${chosen.length} 项，实际 ${ran} 项`);
  failed++;
}
process.exit(failed ? 1 : 0);
