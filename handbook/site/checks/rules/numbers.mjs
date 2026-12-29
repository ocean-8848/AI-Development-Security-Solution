// Every number that a page or the code names exists: controls, components, use cases, risks, levels.
import { join, basename } from 'node:path';
import { FRAMEWORKS } from '../../build/frameworks.mjs';
import { DASHED, PLAIN, systemOf } from '../codes.mjs';
import { near, HB, walk, ROOT, read, blank, rel, at } from '../files.mjs';
import { overview, pageOf, ch, pagesIn, chapters, products, templates, audit } from '../pages.mjs';
import { about, expect, need } from '../report.mjs';
import { byPrefix, risks, defs, retired } from './controls.mjs';

// Every reference to a control, component or use case exists (UC-00 is the built-in alert for a broken audit chain)
about(
  '改成存在的编号：控制查主责章节的定义行，其他编号查 handbook/site/checks/codes.mjs 写的来源。真的有新的编号体系时，先在 codes.mjs 登记',
);
export const K = [...overview.matchAll(/^\| (K\d{2}) \| [^|]+ \| [^|]+ \| [^|]+ \| [^|]+ \|$/gm)].map(m => m[1]);
expect(new Set(K).size === K.length, '产品目录有重复的编号', () =>
  near(pageOf('P00'), `| ${K.find((k, i) => K.indexOf(k) !== i)} |`),
);
export const UC = [...ch('15').matchAll(/^\| (UC-\d{2}) \|/gm)].map(m => m[1]);
export const industries = pagesIn('industries');
export const sources = [
  ...industries,
  ...chapters,
  ...products,
  ...templates,
  join(HB, 'docs/WRITING-GUIDE.md'),
  ...walk(join(HB, 'interactive'), /\.html$/),
  ...walk(join(ROOT, 'docs'), /\.md$/),
  join(HB, 'README.md'),
  ...walk(join(ROOT, 'products'), /\.(py|ya?ml|md)$/),
];
export const prefixes = Object.keys(byPrefix).join('|');
// The numbers of each system in codes.mjs, read from its source. A set that is empty would make every number of that
// system wrong, or hide that the source cannot be read
const first = (s, re) => new Set([...s.matchAll(re)].map(m => m[1]));
const IDS = {
  cases: new Set(['UC-00', ...UC]),
  risks: new Set(risks.keys()),
  threats: first(ch('01'), /^\| (TH-\d{2}) \|/gm),
  items: first(read(join(HB, 'interactive/maturity-assessment.html')), /^\s*\['([A-Z]{2}-\d{2})', /gm),
  lists: new Set(FRAMEWORKS.flatMap(f => f.items.map(([id]) => id))),
  components: new Set(K),
  maturity: first(audit, /^\| (ML\d) \|/gm),
  severity: first(ch('15'), /^\| (SEV\d) /gm),
};
for (const x of [...DASHED, ...PLAIN])
  if (x.ids)
    need(
      IDS[x.ids],
      2,
      `${x.name}的编号（${x.source}）`,
      'handbook/site/checks/codes.mjs',
      '来源的格式变了，读不出编号。改回原来的格式，或者更新 checks/rules/numbers.mjs 中的 IDS',
    );
for (const x of DASHED)
  for (const k of x.prefixes)
    expect(
      !byPrefix[k],
      `前缀 ${k} 既是控制，又登记为${x.name}`,
      () => near(join(HB, 'site/checks/codes.mjs'), `'${k}'`),
      '给控制换一个前缀，或者从 codes.mjs 中删除',
    );
for (const p of sources.concat(join(ROOT, 'README.md'))) {
  const s = read(p)
    .replace(/^> 停用的编号：.*$/gm, blank)
    .replace(/\bGHSA(-[0-9a-z]{4}){3}\b/g, blank); // a whole advisory number can begin with two digits
  // Any prefix, so that a misspelled one is found too
  for (const m of s.matchAll(/(?<![A-Za-z-])([A-Z]{2,4})-\d{2}(?!\d)/g)) {
    if (defs.has(m[0])) continue;
    const x = systemOf(m[1]);
    const close = Object.keys(byPrefix).filter(
      k =>
        defs.has(k + m[0].slice(-3)) && [...k].filter((c, i) => c !== m[1][i]).length <= 1 && k.length === m[1].length,
    );
    if (byPrefix[m[1]])
      expect(
        false,
        `${rel(p)} 引用${retired.has(m[0]) ? `已停用的 ${m[0]}，请改为 ${retired.get(m[0]).join('、')}` : `不存在的控制 ${m[0]}`}`,
        () => at(p, m.index),
      );
    else if (!x)
      expect(
        false,
        `${rel(p)} 引用 ${m[0]}，但前缀 ${m[1]} 不是控制，也没有在 codes.mjs 中登记${close.length ? `。是不是 ${close.map(k => k + m[0].slice(-3)).join(' 或 ')}` : ''}`,
        () => at(p, m.index),
      );
    else if (x.ids) expect(IDS[x.ids].has(m[0]), `${rel(p)} 引用不存在的${x.name} ${m[0]}`, () => at(p, m.index));
  }
  for (const x of PLAIN)
    if (x.ids)
      for (const m of s.matchAll(x.shape))
        expect(IDS[x.ids].has(m[0]), `${rel(p)} 引用不存在的${x.name} ${m[0]}`, () => at(p, m.index));
}

// The ranges in the table of numbers in handbook/README.md, section 6. A new use case, component or page must not
// leave an old range there
about('改 handbook/README.md 第 6 节的编号范围');
{
  const home = join(HB, 'README.md');
  const names = list => list.map(p => basename(p).slice(0, 3));
  const actual = { K: K, 'UC-': UC, P: names(products), T: names(templates), I: names(industries) };
  const table = read(home).match(/^## 6\. [\s\S]*?(?=^## )/m)?.[0] ?? '';
  for (const [prefix, ids] of Object.entries(actual)) {
    const list = [...ids].sort();
    const range = list.length > 1 ? `${list[0]}–${list.at(-1)}` : list[0];
    expect(table.includes(`\n| ${range} |`), `编号速查中没有 ${range}`, () => near(home, `| ${prefix}`, '## 6. '));
  }
}
