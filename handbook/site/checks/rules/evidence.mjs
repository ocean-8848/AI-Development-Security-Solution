// No statement claims more than its evidence: root causes, risk paths, uncovered controls and numbers of vendors.
import { join } from 'node:path';
import { auditEffects } from '../../build/effects.mjs';
import { ROOTS } from '../../build/layers.mjs';
import { auditPaths, PATHS } from '../../build/paths.mjs';
import { readProducts, uncovered } from '../../build/sync.mjs';
import { auditEvidence } from '../evidence.mjs';
import { present, read, ROOT, near, HB } from '../files.mjs';
import { overview, pageOf, ch } from '../pages.mjs';
import { about, expect, same } from '../report.mjs';
import { defs, defAt } from './controls.mjs';

// What a measure against a root cause really changes, and how far a risk path is verified. Neither may claim more
// than its premise
about(
  '改 handbook/site/build/effects.mjs、paths.mjs 或 layers.mjs 的 ROOTS，再运行 node handbook/site/build/sync.mjs。没有验证的前提不能写成已验证',
);
{
  const products = readProducts();
  const full = new Set(products.flatMap(p => p.full));
  const part = new Set(products.flatMap(p => p.part));
  const there = t => {
    const [file, fn] = t.split('::');
    return present.includes(file) && new RegExp(`^def ${fn}\\(`, 'm').test(read(join(ROOT, file)));
  };
  for (const e of auditEffects(ROOTS, there))
    expect(false, e, () =>
      near(
        join(HB, `site/build/${/^根因 \d/.test(e) ? 'layers' : 'effects'}.mjs`),
        `'${e.match(/[A-Z]{3}-\d\d/)?.[0]}'`,
        e.match(/[A-Z]{3}-\d\d/)?.[0],
      ),
    );
  for (const e of auditPaths(PATHS, c => (!defs.has(c) ? undefined : full.has(c) ? 0 : part.has(c) ? 1 : 2), there))
    expect(false, e, () => near(join(HB, 'site/build/paths.mjs'), e.match(/^风险路径"([^"]+)"/)?.[1]));
  about(
    '改 P00 第 1.2 节的表：没有产品的每条控制归入一类，产品做到后从表中删除。改完运行 node handbook/site/build/sync.mjs',
  );
  // Every control without a product stands in exactly one class of P00, section 1.2
  const classes = uncovered(overview);
  const listed = classes.flatMap(x => x.controls);
  same(
    ['由组织流程落实', '依赖企业已有基础设施', 'MVP 明确不实现', '有计划但未完成'],
    classes.map(x => x.kind),
    'P00 第 1.2 节的四类',
    v => near(pageOf('P00'), `| ${v} |`, '### 1.2 '),
  );
  expect(
    new Set(listed).size === listed.length,
    `P00 第 1.2 节重复归类：${listed.filter((c, i) => listed.indexOf(c) !== i).join('、')}`,
    () => near(pageOf('P00'), '### 1.2 '),
  );
  same(
    [...defs.keys()].filter(c => !full.has(c) && !part.has(c)),
    listed,
    '没有产品的控制与 P00 第 1.2 节',
    v => (listed.includes(v) ? near(pageOf('P00'), v) : defAt.get(v)),
  );
}

// A number in 一眼对比 says what was tested and who measured it, and a commercial product is not compared by the
// number of another object
about('写法见第 22 章 6.4 节：每个数字后面写〔被测对象，谁测的〕。没有同口径的数字时，写"未找到同口径测评"');
for (const n of ['23', '24', '25', '26', '27', '28', '29'])
  for (const e of auditEvidence(`第 ${n} 章`, ch(n)))
    expect(false, e, () =>
      near(
        pageOf(n),
        /下次核对|结论核对/.test(e) ? '下次核对：' : e.match(/"([^"]{4,})"没有写明/)?.[1],
        `| ${e.match(/：(.+?) (?:的|是商业产品)/)?.[1]}`,
        ' 一眼对比',
      ),
    );
