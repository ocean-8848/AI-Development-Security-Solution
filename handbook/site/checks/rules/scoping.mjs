// The scoping page selects the controls that chapter 01 and chapter 18 ask for.
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';
import { HB, read, near, ROOT } from '../files.mjs';
import { ch, pageOf, templates } from '../pages.mjs';
import { about, expect, need, same } from '../report.mjs';
import { byPrefix, defs } from './controls.mjs';

about(
  '改 handbook/interactive/scenario-scoping.html 的 classify()、pickControls()、facts 或 rule()；控制清单由 node handbook/site/build/sync.mjs 写入',
);
export const SCOPING = join(HB, 'interactive/scenario-scoping.html');
export const scoping = read(SCOPING);
export const inScoping =
  (...t) =>
  () =>
    near(SCOPING, ...t);
for (const k of Object.keys(byPrefix))
  expect(
    scoping.includes(`add('${k}'`) || new RegExp(`'\\d\\d': \\['${k}'`).test(scoping),
    `定级工具从不选出 ${k}`,
    inScoping('function pickControls('),
  );
{
  // Every row of the three stages, so that a row in another form is not left out without a word
  const tasks = (ch('18').match(/^## 3[\s\S]*?(?=^## 4)/m)?.[0] ?? '')
    .split('\n')
    .filter(l => l.startsWith('|') && !/^\|[-| :]+\|$/.test(l) && !l.startsWith('| 任务 |'))
    .map(l => [
      l,
      l
        .split('|')
        .slice(1, -1)
        .map(x => x.trim()),
    ]);
  for (const [l, cells] of need(
    tasks,
    1,
    '第 18 章第 3 节的任务',
    () => near(pageOf('18'), '\n## 3', '## 3. '),
    '任务表的每一行写成 | 任务 | 产出物 | 主责 | 对应控制 |',
  ))
    expect(
      cells.length === 4 && /[A-Z]{3}-\d\d|全部/.test(cells[3]),
      `第 18 章的任务没有写控制编号：${l.slice(0, 60)}`,
      () => near(pageOf('18'), l),
      '在最后一栏"对应控制"写控制编号',
    );
}
export const plan = ch('18');
export const baseline = [...plan.matchAll(/^\| ([A-Z]{3}-\d\d) \|[^|\n]*\|$/gm)].map(m => m[1]);
expect(
  baseline.length > 30 && new Set(baseline).size === baseline.length,
  '第 18 章的基线表无法读取，或者有重复',
  () => near(pageOf('18'), `| ${baseline.find((c, i) => baseline.indexOf(c) !== i)} |`, '### 2.2 '),
  '基线表的每一行写成 | XXX-NN | 文字 |，每个编号只写一次',
);
const probes = [...ch('17').matchAll(/^\| `([A-Z]{3}-\d\d)` \| .+ \| .+ \|$/gm)].map(m => m[1]);
expect(
  probes.length === baseline.length && baseline.every(id => probes.includes(id)),
  '基线验收样例与基线不一致',
  () => near(pageOf('17'), ...[...probes.filter(c => !baseline.includes(c)).map(c => `| \`${c}\` |`), '| `GOV-01` |']),
  `让第 17 章的验收样例与第 18 章 2.2 节的基线相同。不同的编号：${[...baseline.filter(c => !probes.includes(c)), ...probes.filter(c => !baseline.includes(c))].join('、') || '有重复的行'}`,
);
// Run the page's own selection rules without DOM or clipboard access.
const select = runInNewContext(
  scoping.slice(scoping.indexOf('var CH ='), scoping.indexOf('var form =')) +
    scoping.slice(scoping.indexOf('function classify('), scoping.indexOf('function steps(')) +
    `
  f => { const {lv} = classify(f); return listControls(f, lv, pickControls(f, lv)).map(c => c.id); }`,
);
// The same facts give the same level here, in K24 and in K01 (products/tests/integration/test_handoffs.py reads the
// same samples)
{
  const classify = runInNewContext(
    scoping.slice(scoping.indexOf('function classify('), scoping.indexOf('function pickControls(')) + '\nclassify',
  );
  const samples = JSON.parse(read(join(ROOT, 'products/tests/scoping_samples.json')));
  same(
    ['S1', 'S2', 'S3'],
    samples.map(s => s.level),
    '定级样本的等级',
    () => near(join(ROOT, 'products/tests/scoping_samples.json'), '"level"'),
  );
  // The page has no "unknown": the reader is told to take the riskier answer. `reasons` names the facts whose no has a
  // reason
  for (const { name, level, facts: x, reasons } of samples) {
    const lv =
      'S' +
      classify({
        data: [+x.max_data_level[1]],
        risk: +x.risk[1],
        exp: { internal: 'emp', partner: 'partner' }[x.exposure] ?? 'public',
        use: x.affects_people_or_money ? 'impact' : x.in_business_process === 'no' ? 'personal' : 'flow',
        why: Object.fromEntries(reasons.map(k => [k, 'q'])),
      }).lv;
    expect(lv === level, `定级工具把样本"${name}"定为 ${lv}，K24 和 K01 是 ${level}`, () =>
      near(join(ROOT, 'products/tests/scoping_samples.json'), `"${name}"`),
    );
  }
}
const why = { exposure: 'q', affects_people_or_money: 'q', in_business_process: 'q' };
function candidates(scen, d, t4 = false) {
  return select({ scen, data: [d], maxD: d, risk: 0, exp: 'emp', use: 'personal', t4, why });
}
for (const d of [2, 3, 4]) {
  const rag = candidates(['06'], d, true);
  expect(!rag.some(id => id.startsWith('AGT-')), '只读 RAG 混入 Agent 控制', inScoping('function pickControls('));
  expect(rag.includes('MDL-05') === d >= 3, '模型版本评估范围错误', inScoping('function pickControls('));
  const combined = candidates(['05', '06', '07'], d);
  expect(
    ['DEV-02', 'APP-05', 'AGT-07'].every(id => combined.includes(id)) && new Set(combined).size === combined.length,
    '组合场景漏选或重复',
    inScoping('function pickControls('),
  );
}
const inspectScope = runInNewContext(
  scoping.slice(scoping.indexOf('var CH ='), scoping.indexOf('var form =')) +
    scoping.slice(scoping.indexOf('function classify('), scoping.indexOf('function steps(')) +
    `
  (key, changes) => {
    const f = {...samples[key], ...changes};
    const lv = classify(f).lv;
    return ledger(f, lv, pickControls(f, lv));
  }`,
);
for (const [key, yes, no] of [
  ['A', 'DEV-14', 'DEV-13'],
  ['B', 'DAT-03', 'APP-13'],
  ['C', 'AGT-16', 'AGT-13'],
]) {
  const rows = inspectScope(key, {});
  expect(
    rows.length === defs.size &&
      new Set(rows.map(x => x.id)).size === defs.size &&
      rows.every(x => x.reason && x.evidence),
    '全量台账缺项：' + key,
    inScoping('function ledger('),
  );
  expect(
    rows.find(x => x.id === yes).active && !rows.find(x => x.id === no).active,
    '样板范围错误：' + key,
    inScoping('function ledger('),
  );
}
for (const value of ['yes', 'no', 'unknown']) {
  const row = inspectScope('B', { tenant: value }).find(x => x.id === 'APP-13');
  expect(
    row.active === (value !== 'no') && row.reason.includes({ yes: '是', no: '否', unknown: '待确认' }[value]),
    '多租户判断错误：' + value,
    inScoping('function ledger('),
  );
}
// AGT-17 depends on the whole task, not on the number of Agents: one Agent with several tools is enough
for (const [name, combined, multi, want] of [
  ['单工具的独立任务', 'no', 'no', false],
  ['单 Agent 多工具的组合任务', 'yes', 'no', true],
  ['多 Agent 协作', 'no', 'yes', true],
  ['是否有组合任务待确认', 'unknown', 'no', true],
]) {
  const row = inspectScope('C', { combined, multi }).find(x => x.id === 'AGT-17');
  expect(
    row.active === want,
    `定级工具：${name}${want ? '没有选出' : '误选了'} AGT-17（${row.reason}）`,
    inScoping('function ledger('),
  );
}
// A technical fact makes its 必须 controls necessary in S1 too (chapter 01, section 5): the reason for them is not the
// business impact
{
  const s1 = {
    scen: ['07'],
    data: [2],
    maxD: 2,
    risk: 0,
    exp: 'emp',
    use: 'personal',
    t4: false,
    plug: false,
    ext: false,
    gateway: 'no',
    combined: 'no',
    pii: 'no',
    why,
  };
  const active = changes => inspectScope('B', { ...s1, rag: 'no', ...changes }).filter(x => x.active);
  expect(
    active({}).length > 0 && active({}).every(x => x.base),
    '定级工具：没有特殊技术的 S1 场景，应该只有基线控制',
    inScoping('function ledger('),
  );
  for (const [name, changes, id] of [
    ['本地 stdio MCP', { local: 'yes' }, 'AGT-18'],
    ['本地 stdio MCP', { local: 'yes' }, 'AGT-04'],
    ['远程 MCP', { remote: 'yes' }, 'AGT-05'],
    ['读取 T4 的自建 Agent', { t4: true }, 'APP-07'],
    ['写入会话记忆', { scen: ['06'], memory: 'yes' }, 'APP-14'],
    ['第三方插件', { plug: true }, 'SCM-11'],
    ['执行代码', { code: 'yes' }, 'CLD-14'],
    ['是否使用本地 MCP 待确认', { local: 'unknown' }, 'AGT-18'],
  ])
    expect(
      active(changes).some(x => x.id === id),
      `定级工具：S1 + ${name}没有选出 ${id}`,
      inScoping('function ledger('),
    );
  expect(
    !active({ scen: ['04'], t4: true }).some(x => x.id === 'APP-07'),
    '定级工具：员工用批准的助手读网页，误选了 APP-07',
    inScoping('function ledger('),
  );
  const { facts, asked } = runInNewContext(
    scoping.slice(scoping.indexOf('const facts ='), scoping.indexOf('const answers =')) +
      '\n({ facts, asked: Object.values(facts).map(([label]) => label) })',
  );
  for (const [label, ids] of Object.values(facts))
    for (const id of ids.split(' '))
      expect(defs.has(id), `定级工具的条件"${label}"引用了不存在的控制 ${id}`, inScoping(id));
  // T01 asks for the same facts, by the same names
  const form =
    templates
      .map(read)
      .find(s => s.startsWith('# T01'))
      ?.match(/\*\*技术事实触发的必须控制[\s\S]*?(?=\n\*\*)/)?.[0] ?? '';
  same(
    [...asked, '使用第三方插件', '自建的应用或 Agent 读取 T4'],
    [...form.matchAll(/- \[ \] ([^\n　]+)/g)].map(m => m[1].trim()),
    '定级工具的控制适用条件与 T01 第 14 部分',
    v => (v && scoping.includes(v) ? near(SCOPING, v) : near(pageOf('T01'), v, '技术事实触发的必须控制')),
    '让定级工具的 facts 与 T01 第 14 部分用相同的名称',
  );
}
