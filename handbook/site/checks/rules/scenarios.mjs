// The worked cases of chapter 19, the compliance questions and the task sheet of S1.
import { readCases, auditCases, auditMatrix } from '../../build/cases.mjs';
import { loadScoping } from '../../build/scoping.mjs';
import { read, near } from '../files.mjs';
import { templates, pageOf, ch } from '../pages.mjs';
import { about, same, expect } from '../report.mjs';
import { defs } from './controls.mjs';
import { inT01 } from './repository-map.mjs';
import { scoping, inScoping, SCOPING, baseline } from './scoping.mjs';

// Every worked case of chapter 19 has its own business acceptance with the columns of T01, and the decision follows
// it. The component matrix gives the cases what their facts need
about(
  '改第 19 章：样板的业务验收附件、决定，或者第 10 节的组件矩阵。列名以 T01 第 1.1 部分为准，条件用定级工具中的名称',
);
const page = loadScoping(scoping);
const t01 = templates.map(read).find(s => s.startsWith('# T01')) ?? '';
const in19 = e => () =>
  near(
    pageOf('19'),
    e.match(/[A-Z]-T\d+/)?.[0],
    ...[e.match(/第 10 节 (K\d\d)|需要 (K\d\d)/)].filter(Boolean).map(m => `| ${m[1] ?? m[2]} `),
    ...[e.match(/样板 ([A-Z])/)].filter(Boolean).map(m => `#### ${m[1]} · `),
    '## 10. ',
  );
// The scoping page has one sample for each case, so a case that is gone from the chapter is found
same(
  Object.keys(page.samples).filter(k => /^[A-Z]$/.test(k)),
  readCases(ch('19')).map(c => c.key),
  '定级工具的样板与第 19 章的样板',
  v => near(pageOf('19'), `#### ${v} · `, '#### '),
);
for (const e of auditCases(ch('19'), t01)) expect(false, e, in19(e));
for (const e of auditMatrix(ch('19'), page)) expect(false, e, in19(e));

// The five compliance questions have the same names in chapter 03, T01 and the scoping page. They work at every
// level, and an open answer never becomes 不适用
about('五个触发条件在第 03 章 6.1 节、T01 第 4.1 部分和定级工具的 duties 中用相同的名称和控制编号');
{
  const names = Object.values(page.duties).map(([l]) => l);
  const asked = t01.match(/^### 4\.1 [\s\S]*?(?=^## )/m)?.[0] ?? '';
  const rows = [...asked.matchAll(/^\| ([^|]+) \| [^|]+ \| ([^|]+) \|.*\| ([A-Z]{3}-\d\d) \|$/gm)];
  expect(names.length === 5, '定级工具的合规触发条件应该有五项', inScoping('duties ='));
  same(
    names,
    (ch('03').match(/回答五个触发条件：([^。]+)。/)?.[1] ?? '').split('、'),
    '定级工具的合规触发条件与第 03 章 6.1 节',
    v => (names.includes(v) ? near(SCOPING, v) : near(pageOf('03'), '回答五个触发条件：', '### 6.1 ')),
  );
  same(
    Object.values(page.duties).map(([l, c]) => `${l} ${c}`),
    rows.map(m => `${m[1]} ${m[3]}`),
    '定级工具的合规触发条件与 T01 第 4.1 部分',
    v => near(pageOf('T01'), `| ${v.split(' ')[0]} |`, '### 4.1 '),
  );
  for (const m of rows)
    expect(
      ['是', '否', '待确认'].every(x => m[2].includes(`☐ ${x}`)),
      `T01 第 4.1 部分的"${m[1]}"没有是、否、待确认三个选项`,
      inT01(`| ${m[1]} |`),
    );
  expect(
    /五项中任一为"是"或"待确认"/.test(t01.match(/^### 17\.1 [\s\S]*?(?=^###)/m)?.[0] ?? '') && /^### 17\.2 /m.test(t01),
    'T01 第 17 部分没有分开"参与义务判定"和"最终准入签字"',
    inT01('## 17. '),
  );
  const S1 = page.samples.S1;
  const S2 = { ...S1, use: 'flow' };
  const at = (f, id) => page.run(f).rows.find(x => x.id === id);
  expect(
    page.run(S1).lv === 1 && page.run(S2).lv === 2,
    '定级工具的 S1 样本或内部 S2 样本等级不对',
    inScoping('S1:{', 'function classify('),
  );
  for (const [what, f, id] of [
    ['S2 内部使用 + 数据出境', { ...S2, crossBorder: 'yes' }, 'CMP-06'],
    ['S2 内部使用 + 欧盟市场', { ...S2, eu: 'yes' }, 'CMP-07'],
    ['S1 + 数据出境', { ...S1, crossBorder: 'yes' }, 'CMP-06'],
  ])
    expect(
      at(f, id).active && at(f, 'CMP-02').active,
      `定级工具：${what}没有选出 ${id} 和 CMP-02（${at(f, id).status}）`,
      inScoping('function ledger('),
    );
  for (const f of [S1, S2])
    for (const [k, [label, id]] of Object.entries(page.duties)) {
      const x = at({ ...f, [k]: 'unknown' }, id);
      const empty = at({ ...f, [k]: undefined }, id);
      const judge = at({ ...f, [k]: 'unknown' }, 'CMP-02');
      for (const y of [x, empty])
        expect(
          y.active && y.status === '待确认' && y.reason.includes(label),
          `定级工具：${label}待确认时，${id} 显示"${y.status}"`,
          inScoping('function ledger('),
        );
      expect(judge.active, `定级工具：${label}待确认时，没有要求义务判定（CMP-02）`, inScoping('function ledger('));
      expect(
        page.run({ ...f, [k]: 'unknown' }).tasks.some(t => t.kind === '待确认' && t.what.includes(label)),
        `任务单没有列出待确认的"${label}"`,
        inScoping('function taskSheet('),
      );
    }
  for (const [, id] of Object.values(page.duties))
    expect(!at(S1, id).active, `定级工具：五项都答"否"时，仍然要求 ${id}`, inScoping('function ledger('));
  expect(
    !at(S1, 'CMP-02').active && at(S1, 'CMP-02').reason.includes('保留答案和依据'),
    '定级工具：S1 五项都答"否"时，应该只保留判定记录，不要求专项证明',
    inScoping('function ledger('),
  );
}

// The applicant of an S1 scenario gets a short list, and the audit still holds every control
about('改 scenario-scoping.html 的 ledger()、taskSheet() 或 sharedBaseline()');
{
  const { rows, tasks, shared } = page.run(page.samples.S1);
  const odd = /^(AGT|MDL|CLD|DEV|APP)-/;
  expect(
    rows.length === defs.size,
    `S1 的全量审计底稿有 ${rows.length} 条，应该是 ${defs.size} 条`,
    inScoping('function ledger('),
  );
  expect(tasks.length > 0 && tasks.length <= 10, `S1 的任务单有 ${tasks.length} 行`, inScoping('function taskSheet('));
  for (const t of tasks) expect(!odd.test(t.id), `S1 的任务单出现无关的控制 ${t.id}`, inScoping('function taskSheet('));
  const seen = new Set([...tasks.map(t => t.id), ...shared.map(x => x.id)]);
  for (const x of rows.filter(x => x.active))
    expect(
      seen.has(x.id),
      `S1 的候选控制 ${x.id} 既不在任务单中，也不在共用基线引用中`,
      inScoping('function sharedBaseline('),
    );
  for (const x of shared)
    expect(baseline.includes(x.id), `共用基线引用中的 ${x.id} 不是基线控制`, inScoping('function sharedBaseline('));
  for (const g of ['', '甲']) {
    const more = loadScoping(scoping, [['MDL-99', 1, g === '甲' ? '乙' : '', '新增的无关控制', '证据']]).run(
      page.samples.S1,
    );
    expect(
      more.rows.length === rows.length + 1 && more.tasks.length === tasks.length,
      '新增一条无关控制后，S1 的任务单行数变了',
      inScoping('function taskSheet('),
    );
  }
}
