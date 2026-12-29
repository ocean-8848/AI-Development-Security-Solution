// The decision matrix of chapter 07 is the same in the Python code and in the interactive page.
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';
import { src, HB, read, near, rel, at } from '../files.mjs';
import { ch, pageOf, chapters } from '../pages.mjs';
import { about, expect, same } from '../report.mjs';

// The same rule in text, tool and code
about('来源是第 07 章 4.0 节的决策矩阵。让 trust_risk_matrix.py 和 trust-risk-matrix.html 与它相同');
const word = { 放行: 'allow', 记录后放行: 'allow_log', 人工确认: 'needs_approval', 拒绝: 'deny' };
const GATE = src('security_policies/trust_risk_matrix.py');
const PAGE = join(HB, 'interactive/trust-risk-matrix.html');
const matrix = [...ch('07').matchAll(/^\| \*\*(T\d)\*\* [^|]+\|(.+)\|$/gm)].map(m =>
  m[2].split('|').map(c => word[c.replace(/\*/g, '').trim()]),
);
const inCode = read(GATE).match(/^MATRIX[\s\S]*?^[}\])]/m)?.[0] ?? '';
const words = s => [...s.matchAll(/\b(allow_log|allow|needs_approval|deny)\b/gi)].map(m => m[1].toLowerCase());
expect(
  matrix.length === 5 && matrix.flat().every(Boolean),
  '第 07 章的决策矩阵无法读取',
  () => near(pageOf('07'), '| **T0**', '### 4.0'),
  '矩阵要有 T0 至 T4 五行，每行写成 | **T0** 名称 | 四个结论 |',
);
// The smallest configuration (section 6.1) opens fewer operations. It never decides less strictly than the matrix,
// and an open cell is the same
{
  const min = [
    ...(ch('07').match(/^### 6\.1 [\s\S]*?(?=^### )/m)?.[0] ?? '').matchAll(
      /^\| (T[0-4]) \| ([^|]+) \| ([^|]+) \| ([^|]+) \| ([^|]+) \|$/gm,
    ),
  ].map(m => m.slice(1).map(x => x.trim()));
  same(
    ['T0', 'T1', 'T2', 'T3', 'T4'],
    min.map(r => r[0]),
    '第 07 章最小配置表的触发来源',
    () => near(pageOf('07'), '### 6.1 '),
  );
  const CN = { allow: '放行', allow_log: '记录后放行', needs_approval: '人工确认', deny: '拒绝' };
  const full = (t, r) => CN[matrix[+t[1]]?.[r]];
  for (const [t, ...row] of min)
    row.forEach((x, r) =>
      expect(
        x === '不开放' || x === full(t, r),
        `第 07 章 6.1 节的最小配置：${t} × R${r} 写"${x}"，4.0.2 节的矩阵是"${full(t, r)}"。只能与矩阵相同，或者写"不开放"`,
        () => near(pageOf('07'), `| ${t} | ${row.join(' | ')} |`),
      ),
    );
  for (const p of chapters)
    for (const m of read(p).matchAll(/两条硬规则/g))
      expect(
        false,
        `${rel(p)} 写了"${m[0]}"：T2、T3 触发的 R2 和 T4 触发的 R1 也要人工确认。缩小开放的操作，不缩小规则（第 07 章 6.1 节）`,
        () => at(p, m.index),
      );
}
expect(
  words(inCode).join() === matrix.flat().join(),
  `trust_risk_matrix.py 的矩阵与第 07 章不同：${words(inCode)}`,
  () => near(GATE, 'MATRIX'),
);
const tool = read(join(HB, 'interactive/trust-risk-matrix.html'));
const inTool = [...(tool.match(/var MATRIX = \[[\s\S]*?\];/)?.[0] ?? '').matchAll(/'([^']+)'/g)].map(m => word[m[1]]);
expect(inTool.join() === matrix.flat().join(), `决策矩阵工具与第 07 章不同：${inTool}`, () => near(PAGE, 'var MATRIX'));
// The page decides as chapter 07 says for every trust level, base risk, tainted session and amount over the limit:
// first raise R, then read the matrix.
// products/packages/tool-gateway/tests/test_handoffs.py runs call_gateway.py over the same combinations
{
  const js = [/^  var DEC = .*$/m, /^  var MATRIX = \[[\s\S]*?\];/m, /^  function decide\([\s\S]*?^  \}/m].map(
    r => tool.match(r)?.[0],
  );
  const name = a => Object.keys(word).find(k => word[k] === a);
  expect(js.every(Boolean), '决策矩阵工具的 decide() 无法读取', () => near(PAGE, 'function decide(', 'DEC ='));
  if (js.every(Boolean)) {
    const decide = runInNewContext(js.join('\n') + '\ndecide');
    const wrong = [];
    for (let t = 0; t < 5; t++)
      for (let r = 0; r < 4; r++)
        for (const taint of [false, true])
          for (const over of [false, true]) {
            const want = matrix[taint ? 4 : t]?.[over ? 3 : r];
            const got = word[decide(t, r, taint, over, false).fin];
            const how = `T${t} × R${r}${taint ? '，会话已污染' : ''}${over ? '，单次参数超限' : ''}`;
            if (got !== want) wrong.push(`${how}：页面是 ${name(got)}，第 07 章是 ${name(want)}`);
            expect(decide(t, r, taint, over, true).fin === '拒绝', `决策矩阵工具在累计额度用完时没有拒绝：${how}`, () =>
              near(PAGE, 'function decide('),
            );
          }
    expect(!wrong.length, `决策矩阵工具与第 07 章 4.0 节不同，共 ${wrong.length} 种组合：${wrong.join('；')}`, () =>
      near(PAGE, 'function decide('),
    );
  }
}
const tiers = [...ch('01').matchAll(/^\| (T\d) \| ([^|]+) \| ([^|]+) \| [^|]+ \|$/gm)];
expect(tiers.length === 5, '第 01 章的信任等级表无法读取', () => near(pageOf('01'), '### 4.2 '));
for (const [, k, n, ex] of tiers)
  expect(tool.includes(`k: '${k}', n: '${n}', ex: '${ex}'`), `决策矩阵工具的 ${k} 与第 01 章不同`, () =>
    near(PAGE, `k: '${k}'`),
  );
