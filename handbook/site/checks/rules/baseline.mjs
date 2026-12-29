// The baseline of chapter 18: only 必须, each with a date, and against every root cause.
import { join } from 'node:path';
import { ROOTS } from '../../build/layers.mjs';
import { near, HB, read, rel } from '../files.mjs';
import { pageOf, chapters, products } from '../pages.mjs';
import { about, expect } from '../report.mjs';
import { defs } from './controls.mjs';
import { baseline, plan } from './scoping.mjs';

about('改第 18 章：基线只收"必须"的控制，每条在第 3 节的一个任务中写出编号');
for (const id of baseline) {
  expect(defs.get(id) === '必须', `基线控制 ${id} 不是"必须"`, () => near(pageOf('18'), `| ${id} |`));
  expect(plan.slice(plan.indexOf('\n## 3')).includes(id), `基线控制 ${id} 没有安排时间（第 18 章第 3 节）`, () =>
    near(pageOf('18'), `| ${id} |`),
  );
}
// Each root cause is removed by controls that are 必须, and at least one of them is in the baseline
about('改 handbook/site/build/layers.mjs 的 ROOTS，或者把其中一条根本的办法放进第 18 章的基线');
for (const r of ROOTS) {
  for (const c of r.cuts)
    expect(defs.get(c) === '必须', `根因 ${r.n} 的根本办法 ${c} 不是"必须"`, () =>
      near(join(HB, 'site/build/layers.mjs'), r.name),
    );
  expect(
    r.cuts.some(c => baseline.includes(c)),
    `根因 ${r.n} ${r.name} 的根本办法都不在第 18 章的基线中`,
    () => near(join(HB, 'site/build/layers.mjs'), r.name),
  );
}
// Sources age: a warning, so that an old commit still passes
for (const p of [...chapters, ...products])
  for (const m of read(p).matchAll(/下次核对：(\d{4}) 年 (\d+) 月/g))
    if (new Date(+m[1], +m[2]) < new Date()) console.warn(`提醒：${rel(p)} 的来源应在 ${m[1]} 年 ${m[2]} 月核对`);
