// The three worked cases of chapter 19 as data: their acceptance attachments, the component matrix, and the three
// numbers that P08 shows about them.
// check.mjs calls the audits, sync.mjs writes the numbers. Nothing here is typed by hand: every value is read from the
// chapter, T01, the product pages and the scoping page.
const cells = l =>
  l
    .split('|')
    .slice(1, -1)
    .map(x => x.trim());
const tables = s =>
  [...s.matchAll(/((?:^\|.*\n)+)/gm)]
    .map(m => m[1].trim().split('\n').map(cells))
    .map(([head, , ...rows]) => ({ head, rows }));
export const BUSINESS = '业务验收结论';
export const RESULTS = ['通过', '不通过', '未验证'];

/** The columns of the general business acceptance table in T01, part 1.1. */
export const businessColumns = t01 =>
  tables(t01.match(/^### 1\.1 业务验收\n[\s\S]*?(?=^##)/m)?.[0] ?? '')[0]?.head ?? [];

/** One entry per case: letter, title, security attachments, business attachments and the text of its first decision. */
export function readCases(ch19) {
  return ch19
    .split(/^(?=#{1,4} )/m)
    .map(s => [s.match(/^#### ([A-Z]) · (.+)\n/), s])
    .filter(([h]) => h)
    .map(([[, key, title], s]) => {
      const ts = tables(s);
      const sec = ts.filter(t => t.head[0] === '验收附件');
      const biz = ts.filter(t => t.head.at(-1) === BUSINESS);
      return {
        key,
        title,
        security: sec
          .flatMap(t => t.rows)
          .map(r => ({ id: r[0].split(' · ')[0], controls: r[0].match(/[A-Z]{3}-\d\d/g) ?? [], cells: r })),
        business: biz.flatMap(t =>
          t.rows.map(r => ({
            id: r[0].split(' · ')[0],
            head: t.head,
            cells: r,
            result: r.at(-1),
            measured: r[t.head.indexOf('实测结果')] ?? '',
          })),
        ),
        decision: s.match(new RegExp(`^\\*\\*决定 ${key}-D，D\\d+\\*\\*。(.+)$`, 'm'))?.[1] ?? '',
      };
    });
}

/** The business acceptance of every case stands alone, and the decision follows it. */
export function auditCases(ch19, t01) {
  const bad = [];
  const cases = readCases(ch19);
  const want = businessColumns(t01);
  if (want.length !== 7) bad.push('T01 第 1.1 部分的业务验收表应该有七列');
  if (!cases.length) bad.push('第 19 章没有样板');
  for (const c of cases) {
    const say = x => bad.push(`第 19 章样板 ${c.key}：${x}`);
    if (!c.security.length) say('没有安全验收附件');
    if (!c.business.length) {
      say('没有独立的业务验收附件（表的最后一列是"业务验收结论"）');
      continue;
    }
    if (!c.decision) say(`找不到"决定 ${c.key}-D"`);
    for (const b of c.business) {
      if (b.head.slice(1, -1).join() !== want.join())
        say(`业务验收表的列与 T01 第 1.1 部分不同：${b.head.slice(1, -1).join('、')}`);
      if (!new RegExp(`^${c.key}-T\\d+$`).test(b.id) || c.security.some(x => x.id === b.id))
        say(`业务验收附件的编号 ${b.id} 不独立`);
      if (b.cells.length !== b.head.length || b.cells.some(x => !x)) say(`${b.id} 有空的格子`);
      if (!RESULTS.includes(b.result)) say(`${b.id} 的结论"${b.result}"不是${RESULTS.join('、')}之一`);
      if (b.result === '通过' && !/\d/.test(b.measured.replace(/D\d+/g, '')))
        say(`${b.id} 写了通过，但实测结果没有数字`);
      if ((b.result === '未验证') !== b.measured.startsWith('未验证')) say(`${b.id} 的实测结果和结论不一致`);
      if (b.result === '不通过' && (!/拒绝/.test(c.decision) || /批准[^。]{0,12}(试点|上线)/.test(c.decision)))
        say(`${b.id} 不通过，决定却不是拒绝`);
      if (
        b.result === '未验证' &&
        !(/试点/.test(c.decision) && /只批准到 D\d+/.test(c.decision) && /撤销|退出|停止/.test(c.decision))
      )
        say(`${b.id} 未验证，决定要写成有期限和退出条件的试点`);
    }
  }
  return bad;
}

/** The matrix of chapter 19, section 10: component → column → '●', '' or the list of conditions. */
export function readMatrix(ch19) {
  const t = tables(ch19.match(/^## 10\. [\s\S]*?(?=^## 11\. )/m)?.[0] ?? '').find(t => t.head[0] === '组件');
  return { columns: t?.head.slice(1) ?? [], rows: new Map((t?.rows ?? []).map(r => [r[0].slice(0, 3), r.slice(1)])) };
}
const conditions = c => c.replace(/^○ /, '').split('、');
const COLUMN = { '04': '员工使用', '05': '研发', '06': '自建应用与 Agent', '07': '自建应用与 Agent', '08': '业务决策' };

/**
 * The conditions that a set of answers on the scoping page makes true or leaves open, by the names used in the matrix.
 */
function holds(f, level, page) {
  const on = new Set(f.scen.map(s => page.scenes[s]));
  for (const [k, [label]] of Object.entries({ ...page.facts, ...page.duties })) if (f[k] !== 'no') on.add(label);
  for (const [ok, label] of [
    [f.maxD >= 3, 'L3 及以上数据'],
    [f.risk >= 2, 'R2 或更高操作'],
    [level === 3, 'S3 场景'],
    [f.plug, '使用第三方插件'],
    [f.sec, '用于安全工作'],
    [f.t4 && f.scen.some(s => s === '06' || s === '07'), '自建的应用或 Agent 读取 T4'],
  ])
    if (ok) on.add(label);
  return on;
}
/** What the matrix asks of a scenario. */
export function needed(ch19, f, page) {
  const m = readMatrix(ch19);
  const on = holds(f, page.run(f).lv, page);
  const cols = [...new Set(f.scen.map(s => m.columns.indexOf(COLUMN[s])))];
  return [...m.rows]
    .filter(([, r]) => cols.some(i => r[i] === '●' || (r[i] && conditions(r[i]).some(c => on.has(c)))))
    .map(([k]) => k);
}
export function auditMatrix(ch19, page) {
  const bad = [];
  const m = readMatrix(ch19);
  const threats = (ch19.match(/^\| AI 化威胁 \| ([^|]+) \|/m)?.[1] ?? '').trim().split('、');
  const names = new Set([
    ...Object.values(page.scenes),
    ...Object.values({ ...page.facts, ...page.duties }).map(([l]) => l),
    'L3 及以上数据',
    'R2 或更高操作',
    'S3 场景',
    '使用第三方插件',
    '用于安全工作',
    '自建的应用或 Agent 读取 T4',
  ]);
  for (const [k, r] of m.rows)
    r.forEach((c, i) => {
      if (!c || c === '●') return;
      if (!c.startsWith('○ ')) return bad.push(`第 19 章第 10 节 ${k} 的"${c}"要写成 ● 或"○ 条件"`);
      for (const x of conditions(c))
        if (!(m.columns[i] === 'AI 化威胁' ? threats.includes(x) : names.has(x)))
          bad.push(`第 19 章第 10 节 ${k} 的条件"${x}"不是定级工具中的名称`);
    });
  const { A, B, C } = page.samples;
  const want = (key, f, k, yes) => {
    if (needed(ch19, f, page).includes(k) !== yes)
      bad.push(`第 19 章第 10 节：${key}${yes ? '应该' : '不应该'}需要 ${k}`);
  };
  want('样板 B（只读问答）', B, 'K07', false);
  want('样板 B（只读问答）', B, 'K27', false);
  want('样板 A（没有 Agent 的补全）', A, 'K13', false);
  want('样板 A（没有 Agent 的补全）', A, 'K07', false);
  want('样板 B', B, 'K09', true);
  want('样板 C（Agent 发信）', C, 'K07', true);
  want('样板 C（对外生成内容）', C, 'K19', true);
  want('样板 C（没有工作流平台）', C, 'K27', false);
  want('样板 B 接入工作流平台后', { ...B, workflow: 'yes' }, 'K27', true);
  want('样板 B 变成 Agent 后', { ...B, scen: ['06', '07'] }, 'K07', true);
  want('样板 B 的工作流平台待确认时', { ...B, workflow: 'unknown' }, 'K27', true);
  return bad;
}

/** Three numbers about this repository. They say nothing about a company that uses it. */
export function measure(ch19, products, page) {
  const cases = readCases(ch19);
  const full = new Set(products.flatMap(p => p.full));
  const s1 = page.run(page.samples.S1);
  const cited = [...new Set(cases.flatMap(c => c.security.flatMap(x => x.controls)))].sort();
  const done = cited.filter(c => full.has(c));
  const has = cases.filter(c => c.business.length);
  const tested = has.filter(c => c.business.every(b => b.result !== '未验证'));
  return {
    cases: cases.length,
    attached: has.map(c => c.key),
    tested: tested.map(c => c.key),
    results: has.map(c => `${c.key} ${c.business.map(b => b.result).join('、')}`),
    cited,
    done,
    rows: s1.rows.length,
    idle: s1.rows.filter(x => !x.active).length,
    tasks: s1.tasks.length,
    shared: s1.shared.length,
  };
}
