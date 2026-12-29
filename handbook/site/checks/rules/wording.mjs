// Sentences that would say something wrong about the method.
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { present, read, ROOT, near, HB, rel, at, walk, TOOLS, blank } from '../files.mjs';
import { chapters, products, templates } from '../pages.mjs';
import { about, expect } from '../report.mjs';
import { defAt } from './controls.mjs';

// No page says that a person confirms every R3 operation: the matrix refuses T3 × R3 and T4 × R3. Naming T0–T2, or
// adding 或拒绝, is correct
about('写成"R3 按矩阵人工确认或拒绝"，或者写明是 T0–T2 触发的');
{
  const ACT = '人工(?:确认|批准)(?!率|或(?:被|直接)?拒绝)';
  const R3 = 'R3 ?(?:操作|调用|工具|动作)?';
  const every = new RegExp(
    `${R3}[^。；，|\\n]{0,8}(?:一律|全部|强制|都|均|必须|始终|仍然|总是)[^。；|\\n]{0,10}${ACT}|(?:所有|全部|任何|每个|凡是)(?:的)? ?R3[^。；|\\n]{0,12}${ACT}|R3 ?(?:操作|调用)${ACT}`,
    'g',
  );
  for (const f of present.filter(f =>
    /^(README\.md|products\/(?:packages\/[\w-]+\/)?README\.md|docs\/.*\.md|handbook\/(?!dist\/|site\/).*\.(md|html))$/.test(
      f,
    ),
  ))
    for (const l of read(join(ROOT, f)).split('\n'))
      for (const m of l.matchAll(every))
        expect(
          /T0[^。；|]{0,12}$/.test(l.slice(0, m.index)),
          `${f} 写了"${m[0]}"。矩阵拒绝 T3、T4 触发的 R3，写成"R3 按矩阵人工确认或拒绝"`,
          () => near(join(ROOT, f), l),
        );
}

// The 理由 of a control explains. What it requires stands before 理由 or in 证据, because only those reach the
// checklist, the baseline table and the tool
about('只改主责章节的定义行，再运行 node handbook/site/build/sync.mjs');
for (const p of chapters)
  for (const l of read(p).split('\n')) {
    const m = l.match(/^(?:- )?\*\*([A-Z]{3}-\d\d)\*\*（(?:必须|应该)）.*?理由：(.*?)证据：/);
    const words = m?.[2].match(/必须|不得|不能|只能|不计入|禁止|不允许|不应|不准|应当|应该|务必/g);
    expect(
      !words,
      `${m?.[1]} 的理由中有规范用语"${[...new Set(words)].join('、')}"：把要求移到"理由"之前或"证据"中，或者改成说明原因的句子`,
      () => defAt.get(m[1]),
    );
  }

// The same as above for a requirement that uses none of those words: a limit, a list of what has to be in it, or a
// period. "至少有三起事件" and "一天内被利用" are facts and may stay
for (const p of chapters)
  for (const l of read(p).split('\n')) {
    const m = l.match(/^(?:- )?\*\*([A-Z]{3}-\d\d)\*\*（(?:必须|应该)）.*?理由：(.*?)证据：/);
    const hit = m?.[2].match(
      /[≤≥] ?\d[\d,.]*|（建议值）|至少(?:包括|包含|覆盖|记录|保留|检查|抽查|满足|写明|每)|(?:要求|规则|步骤)：|(?:内容|范围|字段|信号|事项)(?:包括|包含|覆盖)?：|方法(?:包括|包含|覆盖)：|每(?:天|周|月|季度|半年|年)[^，。；]{0,6}(?:演练|复核|比较|核对|检查|抽查|测试|更新|轮换)|\d+ (?:天|小时|分钟|个工作日)内(?:完成|补|报告|处理|修复|轮换|停用|通知)/g,
    );
    expect(!hit, `${m?.[1]} 的理由中有具体要求"${[...new Set(hit)].join('、')}"：把它移到"理由"之前或"证据"中`, () =>
      defAt.get(m[1]),
    );
  }

// The level of a source follows the task (chapter 07, section 4.0.3) and S1 needs more than the baseline (chapter
// 01, section 5). These are the old sentences.
// The texts in the code count too: a user or a model reads them. Comments do not
about('改写这一句，按后面的说明');
{
  const OLD = [
    [
      /(新|干净的|未被污染的)会话[^。；\n]{0,14}重新发起/g,
      '换会话不提高来源等级。写成"用独立的可信来源核对后，作为新任务重新发起"',
    ],
    [/结构化(结果|消息|输出)[^。；\n]{0,8}降为 T3|不跨会话传播|直到会话重置/g, '来源等级随派生的数据和业务任务保留'],
    [/S1 场景(只要求|只需要|只做)基线/g, 'S1 场景还要实施技术事实触发的必须控制'],
  ];
  // The strings of a Python file as [text, position of each character]. Strings that Python joins are one text
  const strings = s => {
    const out = [];
    let last = -1;
    for (const m of s.matchAll(/"""[\s\S]*?"""|'''[\s\S]*?'''|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|#[^\n]*/g)) {
      if (m[0][0] === '#') continue;
      const q = /^("""|''')/.test(m[0]) ? 3 : 1;
      const text = m[0].slice(q, -q);
      const where = Array.from({ length: text.length }, (_, i) => m.index + q + i);
      if (last >= 0 && /^(?:\s|#[^\n]*\n)*$/.test(s.slice(last, m.index).replace(/[rbfu]{1,2}$/i, ''))) {
        const p = out.at(-1);
        p[0] += text;
        p[1].push(...where);
      } else out.push([text, where]);
      last = m.index + m[0].length;
    }
    return out;
  };
  for (const p of [
    ...chapters,
    ...products,
    ...templates,
    join(HB, 'README.md'),
    ...readdirSync(join(HB, 'interactive'))
      .filter(f => f.endsWith('.html'))
      .map(f => join(HB, 'interactive', f)),
  ])
    for (const [re, why] of OLD)
      for (const m of read(p).matchAll(re)) expect(false, `${rel(p)} 写了"${m[0]}"：${why}`, () => at(p, m.index));
  // Off until the text in design_review.py is corrected. Then write true here. Until that time a hit is only a warning.
  // CHECK_CODE_WORDING=1 turns the rule on for one run
  const CODE_WORDING_IS_ON = true;
  const enforce = CODE_WORDING_IS_ON || process.env.CHECK_CODE_WORDING === '1';
  for (const p of ['frameworks', 'packages']
    .flatMap(d => walk(join(TOOLS, d), /\.(py|ya?ml)$/))
    .filter(p => !p.includes('/tests/'))) {
    const s = read(p);
    const parts = p.endsWith('.py') ? strings(s) : [[s.replace(/^[ \t]*#.*$/gm, blank), null]];
    for (const [text, where] of parts)
      for (const [re, why] of OLD)
        for (const m of text.matchAll(re)) {
          const said = `${rel(p)} 的提示文字写了"${m[0]}"：${why}`;
          const place = at(p, where ? where[m.index] : m.index);
          if (!enforce) console.warn(`提醒（规则 25 对代码还没有启用）：${said}\n    位置：${place}`);
          expect(!enforce, said, place);
        }
  }
}
