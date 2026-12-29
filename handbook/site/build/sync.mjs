// Rewrite every table that repeats facts from another page. Edit the source, then run this; never edit the derived
// tables.
// Usage: node handbook/site/build/sync.mjs        check.mjs calls stale() and fails when a file is not up to date.
//
//   derive/pages.mjs      reads the pages, and the facts of the product pages P01–P06
//   derive/products.mjs   落实控制的产品 in the chapters; coverage and risk paths in P00; the numbers in P08
//   derive/controls.mjs   the checklist of chapter 17 and its totals; the baseline of chapter 18; the key controls;
//                         the control lists of the scoping page, the self-assessment and the financial review
//   derive/layers.mjs     sections 2.1–2.4 and 3.4 of chapter 01; the summary in README.md; the governance map
//   derive/tools.mjs      products/README.md, the page of each tool, and the data of the CLI help
//   derive/small.mjs      chapter 22, titles in links, the severity levels in T02, counts
//
// By hand stay: the phase of each control (its group in chapter 17), the rows of the baseline and the mark 关键项 in
// chapter 18, and the table of controls without a product in P00.
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import * as controls from './derive/controls.mjs';
import * as layers from './derive/layers.mjs';
import { ROOT, read, readProducts, swap, uncovered } from './derive/pages.mjs';
import * as products from './derive/products.mjs';
import * as small from './derive/small.mjs';
import * as tools from './derive/tools.mjs';

export { readProducts, uncovered };

/** The pages while they change: a step sees what the steps before it wrote. Nothing is written to the disk here. */
class Pages extends Map {
  get(p) {
    return super.get(p) ?? read(p);
  }
  replace(p, re, by) {
    this.set(p, this.get(p).replace(re, by));
  }
  /** Replace one place. It is an error when the place is not there. */
  swap(p, re, text, what) {
    this.set(p, swap(this.get(p), re, text, what));
  }
  /** Replace the lines between <!-- sync:name --> and <!-- /sync -->. */
  block(p, name, what, lines) {
    const between = new RegExp(`(?<=<!-- sync:${name} -->\\n)[\\s\\S]*?(?=<!-- /sync -->)`);
    this.swap(p, between, lines.join('\n') + '\n', what);
  }
}

/** Path → text of every file with derived parts. */
export function derive() {
  const own = readProducts();
  const page = new Pages();
  products.componentHeadings({ page });
  controls.checkDefinitions();

  const full = new Set(own.flatMap(x => x.full));
  const facts = {
    page,
    products: own,
    strength: controls.strengths(), // control → 必须 or 应该
    full, // controls that at least one component does completely
    part: new Set(own.flatMap(x => x.part).filter(c => !full.has(c))),
    // Filled by the steps below
    text: new Map(), // control → requirement and evidence
    group: {}, // baseline control → 甲, 乙 or 丙
    keys: [], // the key controls
    phase: new Map(), // control → 准入, 约束, 观测 or 响应
  };
  products.productsOfChapters(facts);
  products.productOverview(facts);
  products.measuredNumbers(facts);
  controls.checklistTexts(facts);
  controls.baseline(facts);
  controls.keyControls(facts);
  controls.financialDomains(facts);
  controls.scopingControls(facts);
  controls.phases(facts);
  layers.layerTables(facts);
  layers.rootCauses(facts);
  layers.threeTracks(facts);
  small.productsOfAiForSecurity(facts);
  layers.layerSummary(facts);
  layers.governanceMap(facts);
  controls.checklistTotals(facts);
  small.linkTitles(facts);
  tools.moduleTable(facts);
  tools.toolTable(facts);
  tools.toolPages(facts);
  tools.cliCatalog(facts);
  small.severityLevels(facts);
  small.counts(facts);
  return new Map(page);
}

function onDisk(file) {
  try {
    return read(file);
  } catch (error) {
    if (file === tools.CLI_CATALOG && error.code === 'ENOENT') return '';
    throw error;
  }
}

/** The files that are not up to date, each with the first line that differs. */
export const stale = () =>
  [...derive()]
    .map(([p, s]) => [p, s.split('\n'), onDisk(p).split('\n')])
    .filter(([, a, b]) => a.join('\n') !== b.join('\n'))
    .map(([p, a, b]) => ({
      file: p.slice(ROOT.length + 1),
      line: Math.min(b.length, b.findIndex((l, i) => l !== a[i]) + 1 || b.length),
    }));

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  let all;
  try {
    all = derive();
  } catch (e) {
    console.error(`没有派生任何内容。${e.constructor === Error ? e.message : e.stack}`);
    process.exit(1);
  }
  const changed = [...all].filter(([p, s]) => s !== onDisk(p));
  for (const [p, s] of changed) {
    writeFileSync(p, s);
    console.log('更新', p.slice(ROOT.length + 1));
  }
  console.log(changed.length ? `共更新 ${changed.length} 个文件` : '没有需要更新的内容');
}
