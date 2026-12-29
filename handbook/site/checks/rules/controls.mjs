// Controls: defined once in a chapter, repeated without a difference in chapter 17, and counted.
import { join } from 'node:path';
import { readDefinitions } from '../../build/definitions.mjs';
import { audit as layers } from '../../build/layers.mjs';
import { read, rel, at, near, HB } from '../files.mjs';
import { chapters, audit, pageOf } from '../pages.mjs';
import { about, expect, same, need } from '../report.mjs';

// Controls: defined once, numbered without gaps
about(
  '只改主责章节的定义行，写成：**XXX-NN**（必须）要求。理由：……证据：……。编号接着往后排，也跳过停用的编号。然后运行 node handbook/site/build/sync.mjs',
);
export const defs = new Map();
export const defAt = new Map(); // number → 必须 or 应该, and number → path:line
for (const p of chapters.filter(p => !p.includes('/17-')))
  for (const d of readDefinitions(read(p))) expect(!d.bad, `${d.id} 的定义行不合格式：${d.bad}`, `${rel(p)}:${d.line}`);
for (const p of chapters.filter(p => !p.includes('/17-')))
  for (const m of read(p).matchAll(/^(?:- )?\*\*([A-Z]{3}-\d{2})\*\*（(必须|应该)/gm)) {
    expect(!defs.has(m[1]), `${m[1]} 重复定义：${rel(p)}`, () => `${at(p, m.index)}，第一次在 ${defAt.get(m[1])}`);
    defAt.set(m[1], at(p, m.index));
    defs.set(m[1], m[2]);
  }
export const byPrefix = {};
for (const id of defs.keys()) (byPrefix[id.slice(0, 3)] ??= []).push(+id.slice(4));
// A retired number stays in one line of its chapter, so that nobody uses it again. Other pages cite the control that
// replaces it.
export const retired = new Map(
  chapters.flatMap(p =>
    [...read(p).matchAll(/^> 停用的编号：.*$/gm)].flatMap(l =>
      [...l[0].matchAll(/([A-Z]{3}-\d\d)（由 ([^）]+) 代替）/g)].map(m => [m[1], m[2].split('、')]),
    ),
  ),
);
for (const p of chapters)
  for (const m of read(p).matchAll(/^.*停用的编号：.*$/gm))
    expect(
      /^> 停用的编号：(?:[A-Z]{3}-\d\d（由 [A-Z]{3}-\d\d(?:、[A-Z]{3}-\d\d)* 代替）[；。]?)+$/.test(m[0]),
      `${rel(p)} 的停用编号读不出来`,
      () => at(p, m.index),
      '写成：> 停用的编号：XXX-NN（由 YYY-NN 代替）；XXX-NN（由 YYY-NN 代替）。',
    );
const retiredAt = id =>
  near(
    chapters.find(p => read(p).includes(`${id}（由 `)),
    `${id}（由 `,
  );
for (const [id, to] of retired) {
  expect(!defs.has(id), `${id} 已经停用，不能再定义`, () => defAt.get(id));
  for (const t of to) expect(defs.has(t), `${id} 由不存在的 ${t} 代替`, () => retiredAt(id));
}
for (const [k, v] of Object.entries(byPrefix)) {
  const n = [...v, ...[...retired.keys()].filter(id => id.startsWith(k)).map(id => +id.slice(4))];
  expect(Math.max(...n) === n.length, `${k} 编号不连续`, () =>
    defAt.get(`${k}-${String(Math.max(...v)).padStart(2, '0')}`),
  );
}
export const risks = new Map(); // a risk number means one risk
for (const p of chapters)
  for (const m of read(p).matchAll(/^\| ((?:[A-Z]{2,3}-)+R?\d{1,2}) \|/gm))
    if (!/^(UC|TH|K)/.test(m[1]) && !defs.has(m[1])) {
      expect(
        !risks.has(m[1]) || risks.get(m[1]) === p,
        `${m[1]} 在 ${rel(p)} 和 ${rel(risks.get(m[1]) ?? p)} 中含义不同`,
        () => at(p, m.index),
        '给其中一个风险换一个编号，并更新 layers.mjs',
      );
      risks.set(m[1], p);
    }
// Every control and every numbered risk belongs to one topic of the layered view, and every external risk is in a topic
// or out of scope for a stated reason
for (const e of layers([...defs.keys()], [...risks.keys()]))
  expect(
    false,
    e,
    () =>
      near(
        join(HB, 'site/build/layers.mjs'),
        e.match(/(?:控制|风险) ((?:[A-Z]{2,3}-)+R?\d+)/)?.[1],
        e.match(/主题 ([a-z]\w*)/)?.[1],
      ),
    '在 handbook/site/build/layers.mjs 中把编号归入一个主题；控制的编号写错时改成存在的编号',
  );

// The checklist in chapter 17 repeats every control with the same strength
about(
  '在第 17 章的对应阶段加一行 - [ ] **XXX-NN**，或者删除多出的一行。文字、强度和统计由 node handbook/site/build/sync.mjs 填写',
);
const list = new Map([...audit.matchAll(/^- \[ \] \*\*([A-Z]{3}-\d{2})\*\*（(必须|应该)/gm)].map(m => [m[1], m[2]]));
same(defs.keys(), list.keys(), '控制定义与第 17 章清单', v => defAt.get(v) ?? near(pageOf('17'), `**${v}**`));
for (const [id, s] of defs)
  if (list.has(id))
    expect(list.get(id) === s, `${id} 强度不一致：${s} / ${list.get(id)}`, () => near(pageOf('17'), `**${id}**`));

// The totals in chapter 17
about('不要手工改数字，运行 node handbook/site/build/sync.mjs。增加前缀时，在第 17 章的统计表加一行');
const rows = [
  ...audit.matchAll(/^\|.*`?([A-Z]{3})`?[^|]*\|\s*(\d+) \| (\d+) \| (\d+) \| (\d+) \| (\d+) \| (\d+) \| (\d+) \|$/gm),
];
expect(
  rows.length === Object.keys(byPrefix).length,
  `第 17 章统计表有 ${rows.length} 行，前缀有 ${Object.keys(byPrefix).length} 个`,
  () => near(pageOf('17'), '| **合计**'),
);
const sum = Array(7).fill(0);
for (const [, k, ...n] of rows) {
  const v = n.map(Number);
  const ids = [...defs].filter(([id]) => id.startsWith(k));
  v.forEach((x, i) => (sum[i] += x));
  expect(v[0] + v[1] + v[2] + v[3] === v[6], `${k} 四类之和不等于总数`, () => near(pageOf('17'), `| ${k} |`));
  expect(v[6] === ids.length, `${k} 总数 ${v[6]}，实际 ${ids.length}`, () => near(pageOf('17'), `| ${k} |`));
  expect(v[4] === ids.filter(([, s]) => s === '必须').length, `${k} "必须"数量不一致`, () =>
    near(pageOf('17'), `| ${k} |`),
  );
}
const total = (audit.match(/^\| \*\*合计\*\*.*$/m)?.[0].match(/\d+/g) ?? []).map(Number);
expect(total.join() === sum.join(), `合计行 ${total} 与各行之和 ${sum} 不一致`, () => near(pageOf('17'), '| **合计**'));
for (const p of [pageOf('01'), join(HB, 'site/render/shell-head.html')])
  for (const m of need([...read(p).matchAll(/(\d{3}) 条控制/g)], 1, `${rel(p)} 中"NNN 条控制"的总数`, rel(p)))
    expect(+m[1] === defs.size, `${p === pageOf('01') ? '第 01 章' : rel(p)}写 ${m[1]} 条控制，实际 ${defs.size}`, () =>
      at(p, m.index),
    );
