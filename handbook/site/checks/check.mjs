// Consistency check for the handbook, the interactive tools and the MVP code.
// Usage: node handbook/site/checks/check.mjs   Exit code 1 when anything does not match. Needs `npm ci` once, because
// it builds the pages in a temporary directory.
//
//   files.mjs    where the repository is, and what Git knows
//   report.mjs   how a rule says that something is wrong: expect(), same(), need(), about()
//   pages.mjs    the pages by their number. Stops when a needed file is missing
//   rules/       the rules, one file for each subject
//   selftest/    one mistake for every rule: the cases stand in a file with the name of the file of the rule
//   codes.mjs    every numbering system that is not a control
//
// check.selftest.mjs fails when a rule has no case that needs it, so add a case there for every new rule.
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

// The scripts load each other: read from the code, so nobody keeps this list by hand. This comes before the first load,
// so that a missing script is a message here and not an error of Node
const SITE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const path = p => relative(resolve(SITE, '../..'), p);
const scripts = readdirSync(SITE, { recursive: true }).filter(
  f => f.endsWith('.mjs') && !f.startsWith('node_modules') && !f.includes('selftest'),
);
const missing = scripts
  .map(f => join(SITE, f))
  .flatMap(file =>
    [...readFileSync(file, 'utf8').matchAll(/\b(?:from|import|load)\s*\(?\s*['"](\.{1,2}\/[^'"]+)['"]/g)]
      .map(m => resolve(dirname(file), m[1]))
      .filter(target => !existsSync(target))
      .map(
        target =>
          `缺少 ${path(target)}。需要它的是：${path(file)}\n    怎么改：恢复文件：git checkout HEAD -- <路径>。确实要删除时，同时改掉需要它的地方`,
      ),
  );
const load = f => import(f);
if (missing.length) {
  // Name the missing pages at the same time, when the scripts that are left can still do it: pages.mjs prints and stops
  try {
    (await load('./report.mjs')).errors.push(...new Set(missing));
    await load('./pages.mjs');
  } catch {
    console.error([...new Set(missing)].join('\n'));
  }
  process.exit(1);
}

const { stop, errors } = await load('./report.mjs');
await load('./pages.mjs');
// A later file may use what an earlier one has read, not the other way round
const { defs } = await load('./rules/controls.mjs');
const { K, UC, sources } = await load('./rules/numbers.mjs');
await load('./rules/research-radar.mjs');
const { cli } = await load('./rules/components.mjs');
const { items } = await load('./rules/maturity.mjs');
await load('./rules/references.mjs');
await load('./rules/decision-matrix.mjs');
await load('./rules/financial-review.mjs');
await load('./rules/scoping.mjs');
await load('./rules/baseline.mjs');
await load('./rules/published-pages.mjs');
await load('./rules/repository-map.mjs');
await load('./rules/templates.mjs');
await load('./rules/interactive-tools.mjs');
await load('./rules/code-references.mjs');
await load('./rules/detection.mjs');
await load('./rules/wording.mjs');
await load('./rules/scenarios.mjs');
await load('./rules/rollout.mjs');
await load('./rules/evidence.mjs');

console.log(
  `控制 ${defs.size}，组件 ${K.length}，检测用例 ${UC.length}，自评项 ${items.length}，命令 ${cli.size}，文件 ${sources.length}`,
);
if (errors.length) stop();
console.log('一致性检查通过');
