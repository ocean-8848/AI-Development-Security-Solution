// The self-assessment of the maturity: its items, its counts and its key controls.
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';
import { HB, read, near, rel, at } from '../files.mjs';
import { pageOf } from '../pages.mjs';
import { about, same, expect, need } from '../report.mjs';
import { byPrefix } from './controls.mjs';

// Maturity tool. The page's own list is read, so that a check item which this pattern misses is found
const MATURITY = join(HB, 'interactive/maturity-assessment.html');
const mat = read(MATURITY);
about(
  '改 handbook/interactive/maturity-assessment.html。检查项写在 ITEMS 中，每项一行；删掉检查项时，确认每个控制前缀仍然有一项',
);
export const items = [...mat.matchAll(/^\s*\['([A-Z]{2}-\d{2})', '([A-Z]{2})', [234], '/gm)];
const maturity = runInNewContext(
  mat.slice(mat.indexOf('var DOMAINS ='), mat.indexOf('</script>', mat.indexOf('var DOMAINS ='))) +
    '\n({ DOMAINS, ITEMS, KEYS, levelOf, topGaps, summaryText, sampleAnswers })',
);
{
  const lineOf = v => near(MATURITY, `['${v}'`, `'${v}'`, 'var ITEMS =');
  same(
    items.map(m => m[1]),
    maturity.ITEMS.map(i => i.id),
    '成熟度自评：能读出的检查项与页面的 ITEMS',
    lineOf,
  );
  expect(new Set(maturity.ITEMS.map(i => i.id)).size === maturity.ITEMS.length, '成熟度自评有重复的检查项编号', () =>
    near(MATURITY, 'var ITEMS ='),
  );
  same(
    maturity.DOMAINS.map(d => d.id),
    maturity.ITEMS.map(i => i.dom),
    '成熟度自评的域与检查项所在的域',
    lineOf,
  );
  // The source of what has to be asked: every control prefix has at least one item, in the domain that names the prefix
  same(
    Object.keys(byPrefix).map(
      k => `${maturity.DOMAINS.find(d => d.pre.split(' / ').includes(k))?.id ?? '没有域'} ${k}`,
    ),
    maturity.ITEMS.map(i => `${i.dom} ${i.pre.slice(0, 3)}`),
    '控制前缀与成熟度自评的检查项',
    v => lineOf(v.split(' ')[1]),
  );
}
for (const m of need(
  [...mat.matchAll(/(\d+) 个可验证的检查项/g)],
  1,
  '自评工具写"N 个可验证的检查项"的位置',
  rel(MATURITY),
))
  expect(+m[1] === items.length, `自评工具写 ${m[1]} 项，实际 ${items.length}`, () => at(MATURITY, m.index));
for (const m of need([...mat.matchAll(/在 (\d+) 个域/g)], 1, '自评工具写"在 N 个域"的位置', rel(MATURITY)))
  expect(+m[1] === new Set(items.map(x => x[2])).size, '自评工具的域数量不一致', () => at(MATURITY, m.index));

// Key controls (chapter 17, section 4.3): one missing key control keeps the level at ML1, and no other score can
// make up for it. The page's own functions are run
about(
  '关键项由第 18 章 2.2 节的标记决定，改完运行 node handbook/site/build/sync.mjs；等级和缺口的算法在 maturity-assessment.html 的 levelOf()、valueOf() 和 topGaps()',
);
{
  const m = maturity;
  const fn = n => () => near(MATURITY, `function ${n}(`);
  const all = v => Object.fromEntries(m.ITEMS.map(i => [i.id, v]));
  const itemOf = c => m.ITEMS.filter(i => i.pre === c);
  const key = m.KEYS.map(([c]) => c);
  expect(
    key.includes('GOV-01') && key.length >= 3 && key.length <= 10,
    `关键项应该是少数几条，并且包括资产清单（GOV-01）：${key.join('、') || '没有'}`,
    () => near(pageOf('18'), '**关键项**'),
  );
  expect(m.levelOf(all(1)).level === 4, '成熟度自评：全部已实施时应该是 ML4', fn('levelOf'));
  for (const [c, group] of m.KEYS) {
    const its = itemOf(c);
    const it = its[0];
    const scope = m.ITEMS.filter(i => key.includes(i.pre) && i.pre.slice(0, 3) === c.slice(0, 3));
    if (!it || its.some(i => i.lv !== 2)) {
      expect(false, `成熟度自评：关键项 ${c} 要有 ML2 的检查项，第四栏写 ${c}`, () =>
        near(MATURITY, `'${c}'`, 'var ITEMS ='),
      );
      continue;
    }
    for (const it of its)
      for (const v of [0, 0.5, undefined]) {
        const r = m.levelOf({ ...all(1), [it.id]: v });
        expect(
          r.level === 1,
          `成熟度自评：缺少关键项 ${c}（${it.id}），其他全部已实施，得到 ML${r.level}，应该不高于 ML1`,
          fn('levelOf'),
        );
      }
    const none = { ...all(1), ...Object.fromEntries(scope.map(i => [i.id, 'na'])) };
    const skip = m.levelOf(none).level;
    // "No agent" is one fact: one item that says so while another one of the same scope is answered is an unanswered
    // item
    if (scope.length > 1)
      for (const it of its)
        for (const [ans, how] of [
          [{ ...all(1), [it.id]: 'na' }, '只有它选'],
          [{ ...none, [it.id]: 1 }, '同类的其他项选'],
        ])
          expect(
            m.levelOf(ans).level === 1,
            `成熟度自评：${it.id}（${c}）与同类的关键项适用性不一致（${how}"不适用"），得到 ML${m.levelOf(ans).level}，应该不高于 ML1`,
            fn('skipped'),
          );
    expect(
      group === '甲' ? skip === 1 : skip === 4,
      `成熟度自评：关键项 ${c} 选"不适用"时得到 ML${skip}`,
      fn('canSkip'),
    );
    expect(
      m.topGaps(
        {
          ...all(0),
          ...Object.fromEntries(
            key
              .filter(k => k !== c)
              .flatMap(itemOf)
              .map(i => [i.id, 1]),
          ),
        },
        1,
      )[0]?.it.pre === c,
      `成熟度自评：没有做到的关键项 ${c} 没有排在优先缺口的第一位`,
      fn('topGaps'),
    );
  }
  // The matrix decides every cell of trust level and operation level. An item about one of them asks for a part of
  // AGT-08, so it cannot be made up for by others
  const cells = m.ITEMS.filter(i => /\bT\d|\bR[23]\b/.test(i.text));
  for (const i of cells)
    expect(
      i.pre === 'AGT-08',
      `成熟度自评：${i.id} 问的是 T × R 矩阵的一部分，第四栏要写 AGT-08，不能写 ${i.pre}`,
      () => near(MATURITY, `'${i.id}'`),
    );
  for (const [name, asks] of [
    ['R3 的确认', /R3 操作/],
    ['全部工具调用经过网关', /所有 Agent 工具调用/],
    ['T4 内容不能触发 R2', /T4.*R2/],
  ])
    expect(
      cells.some(i => asks.test(i.text)),
      `成熟度自评：关键项 AGT-08 没有问"${name}"`,
      () => near(MATURITY, "'AGT-08'", 'var ITEMS ='),
    );
  const plain = m.ITEMS.find(i => !key.includes(i.pre));
  if (plain) {
    const one = { ...all(1), [plain.id]: 0 };
    expect(
      m.levelOf(one).level === 4 && m.levelOf({ ...one, [plain.id]: 'na' }).level === 4,
      `成熟度自评：普通项 ${plain.id} 没有做到时，不应该封顶`,
      fn('levelOf'),
    );
  }
  expect(
    m.levelOf(m.sampleAnswers()).level === 2,
    '成熟度自评：示例是"典型 ML2 企业"，但算出的等级不是 ML2',
    fn('sampleAnswers'),
  );
}
