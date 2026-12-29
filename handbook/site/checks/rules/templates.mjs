// The templates T01 to T04: the decision table, the key questions and the fields that other pages name.
import { read, near, rel } from '../files.mjs';
import { templates, pageOf, chapters, products } from '../pages.mjs';
import { about, expect, same } from '../report.mjs';
import { industries } from './numbers.mjs';
import { inT03 } from './repository-map.mjs';

// The decision table of T03 gives exactly one conclusion for every level, score and number of key questions with 0
// points
about('改 T03 第 R 部分的决策表：每个等级、每个得分和每个 0 分数量只能得到一个结论');
{
  const t03 = read(templates.find(p => p.includes('/T03-')));
  const lines = (t03.match(/^## R\. [\s\S]*?(?=^## )/m)?.[0] ?? '')
    .split('\n')
    .filter(l => l.startsWith('|'))
    .map(l =>
      l
        .split('|')
        .slice(1, -1)
        .map(c => c.trim()),
    );
  const RANK = { 拒绝: 0, 有条件接受: 1, 接受: 2 };
  const head = (lines[0] ?? []).map(c => c.replace(/（.*）$/, ''));
  // One condition as a test of (score in %, key questions with 0 points). 其余情况 is what no other column takes
  const atom = s => {
    let m;
    if ((m = s.match(/^得分率 (≥|<) (\d+)%$/))) return x => (m[1] === '<' ? x < +m[2] : x >= +m[2]);
    if ((m = s.match(/^得分率 (\d+)%–(\d+)%$/))) return x => x >= +m[1] && x <= +m[2];
    if ((m = s.match(/^关键问题有 (?:(≥) )?(\d+)(?:–(\d+))? 个 0 分$/)))
      return (_, z) => z >= +m[2] && (m[1] || z <= +(m[3] ?? m[2]));
    if (s === '关键问题无 0 分') return (_, z) => z === 0;
    if (s === '关键问题有任何 0 分') return (_, z) => z > 0;
    expect(
      false,
      `T03 的决策表有无法读取的条件：${s}`,
      inT03(s),
      '条件只能写"得分率 ≥ N%""得分率 < N%""得分率 A%–B%""关键问题有 N 个 0 分""关键问题无 0 分""其余情况"，用"，且"和"；或"连接',
    );
    return () => false;
  };
  const cond = s => {
    const any = s.split('；或').map(p => p.split('，且').map(atom));
    return (x, z) => any.some(all => all.every(f => f(x, z)));
  };
  expect(
    head.length === 4 && Object.keys(RANK).every(k => head.includes(k)),
    'T03 第 R 部分的决策表无法读取',
    inT03('## R. '),
  );
  same(
    ['S1', 'S2', 'S3'],
    lines.slice(2).map(r => r[0]),
    'T03 决策表的场景等级',
    () => near(pageOf('T03'), '## R. '),
  );
  if (head.length === 4)
    for (const row of lines.slice(2)) {
      const cells = row.slice(1).map((s, i) => [head[i + 1], s]);
      const tests = cells.filter(([, s]) => s !== '其余情况').map(([k, s]) => [k, cond(s)]);
      const rest = cells.filter(([, s]) => s === '其余情况').map(([k]) => k);
      const decide = (x, z) => {
        const hit = tests.filter(([, f]) => f(x, z)).map(([k]) => k);
        return hit.length ? hit : rest;
      };
      const bad = { none: [], many: [], worse: [], key: [] };
      const at = (x, z) => `${x}% 和 ${z} 个 0 分`;
      for (let x = 0; x <= 100; x += 0.5)
        for (let z = 0; z <= 5; z++) {
          const c = decide(x, z);
          if (c.length !== 1) {
            bad[c.length ? 'many' : 'none'].push(`${at(x, z)}${c.length ? `同时得到${c.join('、')}` : ''}`);
            continue;
          }
          const better = d => d.length === 1 && RANK[d[0]] > RANK[c[0]];
          if ((x > 0 && better(decide(x - 0.5, z))) || (z < 5 && better(decide(x, z + 1)))) bad.worse.push(at(x, z));
          if (z && c[0] === '接受') bad.key.push(at(x, z));
        }
      for (const [k, what] of [
        ['none', '没有结论'],
        ['many', '有多个结论'],
        ['worse', '不如更低的分数或更多的 0 分'],
        ['key', '有关键问题 0 分却是"接受"'],
      ])
        expect(
          !bad[k].length,
          `T03 决策表 ${row[0]}：${bad[k].length} 种组合${what}，例如 ${bad[k][0]}`,
          inT03(`| ${row.join(' | ')} |`, '## R. '),
        );
    }
}

// T03, exit terms: a vendor without notice of new sub-processors or without return of the data can still score 97%.
// The questions about them are conditional key questions, and step 3 of the decision looks at them
about('改 T03 第 Q.1 部分的条件性关键题和第 R 部分的第 3 步');
{
  const t03 = read(templates.find(p => p.includes('/T03-')));
  const part = t03.match(/^### Q\.1 [\s\S]*?(?=^##)/m)?.[0] ?? '';
  const step = t03.match(/^3\. 接受：.*$/m)?.[0] ?? '';
  const asked = new Map([...t03.split(/^## Q\. /m)[0].matchAll(/^\| ([A-P]-\d\d)( ★)? \|/gm)].map(m => [m[1], !!m[2]]));
  const listed = [...part.matchAll(/^\| ((?:[A-P]-\d\d、?)+) \|/gm)].flatMap(m => m[1].split('、').filter(Boolean));
  for (const [id, what] of [
    ['D-02', '子处理者变更的提前通知'],
    ['P-06', '合同中的子处理者变更通知'],
    ['P-03', '数据的返还和删除'],
    ['P-08', '终止时的导出和过渡期'],
    ['P-10', '停止服务的提前通知'],
  ])
    expect(
      listed.includes(id),
      `T03 第 Q.1 部分的条件性关键题缺少 ${id}（${what}）：它得 0 分时仍然可以直接"接受"`,
      inT03('### Q.1 '),
    );
  for (const id of listed)
    expect(
      asked.has(id) && !asked.get(id),
      `T03 第 Q.1 部分的 ${id} ${asked.has(id) ? '已经是关键问题' : '不是问卷中的问题'}`,
      inT03('### Q.1 '),
    );
  expect(/条件性关键题/.test(step), 'T03 第 R 部分的第 3 步没有检查条件性关键题', inT03('3. 接受：'));
}

// The four conclusions that an assessor has to prove without the vendor (USE-03) are in T03, and "接受" depends on
// them
about('改 T03 第 Q.2 部分的表，以及第 R、S 部分对独立取证的要求');
{
  const t03 = read(templates.find(p => p.includes('/T03-')));
  const own = t03.match(/^### Q\.2 关键结论的独立取证\n[\s\S]*?(?=^## )/m)?.[0] ?? '';
  const rows = [...own.matchAll(/^\| ([^|]+) \| ((?:[A-P]-\d\d(?:、|(?= )))+) \| ([^|]+) \|.*只有自报材料/gm)];
  same(
    ['数据不用于训练', '数据驻留', '子处理者', '认证有效性'],
    rows.map(r => r[1]),
    'T03 独立取证的关键结论',
    () => near(pageOf('T03'), '### Q.2 '),
  );
  for (const [, name, ids, source] of rows) {
    expect(source.trim(), `T03 的"${name}"没有写独立来源`, inT03(`| ${name} | ${ids}`));
    for (const q of ids.split('、'))
      expect(t03.includes(`\n| ${q} `), `T03 的"${name}"引用了不存在的问题 ${q}`, inT03(`| ${name} | ${ids}`));
  }
  expect(
    /^3\. 接受：.*独立取证/m.test(t03.match(/^## R\. [\s\S]*?(?=^## )/m)?.[0] ?? ''),
    'T03 第 R 部分的"接受"没有要求独立取证：只有自报材料时不能无条件接受',
    inT03('3. 接受：'),
  );
  expect(
    /^\| 关键结论的独立取证/m.test(t03.match(/^## S\. [\s\S]*?(?=^## )/m)?.[0] ?? ''),
    'T03 第 S 部分没有记录独立取证的结果',
    inT03('## S. '),
  );
}

// "第 N 部分" of a template exists, and a field that a text names there exists too: 第 N 部分的"字段", with a link
// to the template before it when it is another one.
// A field without quotes, such as 第 8 部分批准的等级, cannot be checked, so it is refused
about('改成模板中有的部分和字段名。引用别的模板时，先写它的链接');
{
  const strip = s =>
    s
      .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
      .replace(/（[^）]*）/g, '')
      .replace(/[*`☐☑]/g, '')
      .trim();
  const parts = new Map();
  for (const p of templates) {
    const found = new Map(); // number → names in that part, subsections included: headings and the cells of its tables
    let open = [];
    for (const l of read(p).split('\n')) {
      const h = l.match(/^(#{2,4}) ([0-9A-Z]+(?:\.\d+)*)\.? (.+)$/);
      if (h) {
        open = [...open.filter(o => o.depth < h[1].length), { depth: h[1].length, names: new Set() }];
        found.set(h[2], open.at(-1).names);
        for (const o of open) o.names.add(strip(h[3]));
      } else if (l.startsWith('|')) {
        const cells = l.split('|').slice(1, -1).map(strip);
        for (const o of open) for (const c of cells) if (c) o.names.add(c);
      }
    }
    parts.set(p.match(/\/(T\d\d)-/)[1], found);
  }
  for (const p of [...templates, ...chapters, ...products, ...industries]) {
    const own = p.match(/\/(T\d\d)-/)?.[1];
    for (const l of read(p).split('\n'))
      for (const m of l.matchAll(/(?:\[(T\d\d)[^\]]*\]\([^)]*\) ?)?第 ([0-9A-Z]+(?:\.\d+)*) 部分(?=([^\n]{0,60}))/g)) {
        const id = m[1] ?? own;
        const here = () => near(p, l);
        const part = parts.get(id)?.get(m[2]);
        const said = `${rel(p)} 写了"第 ${m[2]} 部分${m[3].slice(0, 40)}"`;
        if (!id) {
          expect(false, `${said}，没有链接到模板，不知道是哪一份`, here);
          continue;
        }
        expect(part, `${said}，但 ${id} 没有第 ${m[2]} 部分`, here);
        const fields = m[3].match(/^的((?:"[^"]+"(?:和|、)?)+)/)?.[1];
        for (const [, f] of (fields ?? '').matchAll(/"([^"]+)"/g))
          expect(!part || part.has(strip(f)), `${said}，但 ${id} 第 ${m[2]} 部分没有字段"${f}"`, here);
        expect(
          fields || !/^[^，。；：、）)|\s"]*的/.test(m[3]),
          `${said}：引用字段时写成 第 ${m[2]} 部分的"字段名"，才能检查字段是否存在`,
          here,
        );
      }
  }
}
