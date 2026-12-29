// The first week and the milestones of chapter 18.
import { near } from '../files.mjs';
import { pageOf, ch } from '../pages.mjs';
import { about, expect, same } from '../report.mjs';
import { plan } from './scoping.mjs';

// A small team can do the first week without breaking another rule: every step has its condition and a way out
about('改第 18 章 2.3 节的表：每一步写前置条件，以及没有满足时怎么办');
{
  const table = plan
    .match(/^### 2\.3 [\s\S]*?((?:^\|.*\n)+)/m)?.[1]
    .trim()
    .split('\n')
    .map(l =>
      l
        .split('|')
        .slice(1, -1)
        .map(x => x.trim()),
    ) ?? [[]];
  const [head, , ...days] = table;
  const col = n => head.indexOf(n);
  const before = col('前置条件');
  const out = col('未满足时怎么办');
  const what = col('做什么');
  expect(before > 0 && out > 0, '第 18 章 2.3 节的表没有"前置条件"和"未满足时怎么办"两列', () =>
    near(pageOf('18'), '### 2.3 '),
  );
  if (before > 0 && out > 0)
    for (const d of days) {
      expect(
        d[before] && d[out],
        `第 18 章 2.3 节第 ${d[0]} 天的"${d[what].slice(0, 20)}"没有写前置条件或未满足时怎么办`,
        () => near(pageOf('18'), `| ${d[what]} |`, '### 2.3 '),
      );
      if (/endpoint-inventory host|检测电脑/.test(d[what]))
        expect(
          /USE-17/.test(d[before]) && /告知/.test(d[before]) && /评估/.test(d[before]),
          '第 18 章 2.3 节让企业检测电脑，但前置条件没有写 USE-17 的告知和评估',
          () => near(pageOf('18'), `| ${d[what]} |`, '### 2.3 '),
        );
    }
  expect(
    days.some(d => /业务责任人/.test(d[what]) && /技术责任人/.test(d[what])),
    '第 18 章 2.3 节没有分别登记业务责任人和技术责任人（GOV-02）',
    () => near(pageOf('18'), '### 2.3 '),
  );
}

// The milestones of chapter 18 use the measures of chapter 02, section 8. A denominator of registered scenarios
// would hide the unregistered ones
about('指标在第 02 章第 8 节定义，第 18 章第 5 节的里程碑只引用它们的名称');
{
  const goals = [
    ...(plan.match(/^## 5[\s\S]*?(?=^## 6)/m)?.[0] ?? '').matchAll(/^\| (M\d) [^|]+ \| [^|]+ \| ([^|]+) \|/gm),
  ].map(m => [m[1], m[2].trim()]);
  const known = [...(ch('02').match(/^## 8[\s\S]*?(?=^## 9|(?![\s\S]))/m)?.[0] ?? '').matchAll(/^\| ([^|]+) \|/gm)].map(
    m => m[1].trim(),
  );
  const m1 = goals.filter(g => g[0] === 'M1').map(g => g[1]);
  same(['发现覆盖率', '登记覆盖率', '责任人完整率'], m1, '第 18 章 M1 应该分开报告的指标', () =>
    near(pageOf('18'), '| M1 ', '## 5. '),
  );
  for (const g of m1)
    expect(known.includes(g), `第 18 章 M1 的"${g}"在第 02 章第 8 节没有定义`, () => near(pageOf('18'), `| ${g} |`));
  expect(
    goals.some(g => g[0] === 'M2' && /业务验收与安全验收分别通过/.test(g[1])),
    '第 18 章 M2 没有要求业务验收与安全验收分别通过',
    () => near(pageOf('18'), '| M2 ', '## 5. '),
  );
  for (const s of ['验证通过', '有条件批准', '例外未到期', '已签署，未验证', '未签署'])
    expect(plan.includes(`| ${s} |`), `第 18 章 M2 没有单独统计"${s}"`, () =>
      near(pageOf('18'), '| 验证通过 |', '| M2 '),
    );
}
