// From the definitions of the controls: the checklist in chapter 17, the baseline in chapter 18, and the lists in the
// interactive tools.
import { join, dirname, resolve, basename } from 'node:path';
import { readDefinitions } from '../definitions.mjs';
import { HB, ROOT, chapter, definingChapters, href, read, table } from './pages.mjs';

/** Nothing is derived from a definition that cannot be cut into requirement, reason and evidence. */
export function checkDefinitions() {
  const broken = definingChapters().flatMap(p =>
    readDefinitions(read(p))
      .filter(d => d.bad)
      .map(d => `${p.slice(ROOT.length + 1)}:${d.line} ${d.id} 的定义行不合格式：${d.bad}`),
  );
  if (broken.length) throw new Error(`${broken.join('\n')}\n写成：**XXX-NN**（必须）要求。理由：……证据：……`);
}

/** Every defined control → 必须 or 应该. */
export const strengths = () =>
  new Map(
    definingChapters().flatMap(p =>
      [...read(p).matchAll(/^(?:- )?\*\*([A-Z]{3}-\d{2})\*\*（(必须|应该)/gm)].map(m => [m[1], m[2]]),
    ),
  );

/**
 * Chapter 17: the text up to 理由 of each definition, and its 证据. A reference to a section gets the number of its
 * chapter.
 */
export function checklistTexts({ page, text }) {
  const target = chapter('17');
  const DEFINITION = /^(?:- )?\*\*([A-Z]{3}-\d{2})\*\*（(必须|应该)）(.+?)(?=（(?:准入|约束|观测|响应)）|理由：|$)/gm;
  for (const p of definingChapters()) {
    const s = read(p);
    for (const m of s.matchAll(DEFINITION)) {
      const evidence = s.slice(m.index, s.indexOf('\n', m.index)).match(/证据：.+$/)?.[0];
      if (!evidence) throw new Error(`${m[1]} 没有写证据`);
      text.set(
        m[1],
        `（${m[2]}）${m[3].trim()}${evidence}`
          .replace(/(?<!章)第 (5[\d.]*) 节/g, `第 ${basename(p).slice(0, 2)} 章第 $1 节`)
          .replace(/(?<=\]\()([^:#)\s]+\.md)(?=[#)])/g, to => href(target, resolve(dirname(p), to))),
      );
    }
  }
  page.replace(target, /^(- \[ \] \*\*([A-Z]{3}-\d\d)\*\*).*$/gm, (m, head, c) =>
    text.has(c) ? head + text.get(c) : m,
  );
}

/** The requirement alone: without its strength and its evidence. */
export const requirement = (text, c) =>
  text
    .get(c)
    .replace(/^（..）/, '')
    .replace(/ ?证据：.*$/, '');

/**
 * Chapter 18: the text of each baseline control. The rows are chosen by hand, and so is the mark **关键项** in a row: its
 * criteria are in section 4.3 of chapter 17. The mark is kept here, and the lists of the key controls come from it.
 */
export function baseline({ page, text, group, keys }) {
  const KEY = '**关键项**。';
  const p = chapter('18');
  page.replace(p, /^\| ([A-Z]{3}-\d\d) \|([^|\n]*)\|$/gm, (m, c, old) => {
    if (!text.has(c)) return m;
    const key = old.trim().startsWith(KEY);
    if (key) keys.push(c);
    return `| ${c} | ${key ? KEY : ''}${requirement(text, c)} |`;
  });
  for (const m of page.get(p).matchAll(/^\*\*([甲乙丙])组：[^\n]+\n\n((?:\|.*\n)+)/gm))
    for (const c of m[2].matchAll(/^\| ([A-Z]{3}-\d\d) /gm)) group[c[1]] = m[1];
  page.swap(join(HB, 'README.md'), /\d+ 条基线控制/, `${Object.keys(group).length} 条基线控制`, '基线控制的数量');
}

/** The key controls, in section 4.3 of chapter 17 and in the self-assessment. */
export function keyControls({ page, text, group, keys }) {
  const firstSentence = t => t.match(/^.*?。/)[0];
  const reason = c => {
    const definition = new RegExp(`^(?:- )?\\*\\*${c}\\*\\*（.*?理由：(.*?)证据：`, 'm');
    return definingChapters()
      .map(p => read(p).match(definition)?.[1])
      .find(Boolean)
      .trim();
  };
  page.block(chapter('17'), 'keys', '第 17 章的关键项', [
    ...table(
      ['关键项', '组', '要求（第一句）', '为什么（第一句）'],
      keys.map(c => [c, group[c], firstSentence(requirement(text, c)), firstSentence(reason(c))]),
    ),
    '',
  ]);
  page.swap(
    join(HB, 'interactive/maturity-assessment.html'),
    /(?<=\/\* sync:keys \*\/\n)[\s\S]*?(?=\n\/\* \/sync \*\/)/,
    `var KEYS = ${JSON.stringify(keys.map(c => [c, group[c]]))};`,
    '成熟度自评的关键项',
  );
}

/** The eight domains of the financial review come from the table in I01. */
export function financialDomains({ page }) {
  const domains = page
    .get(join(HB, 'content/industries/I01-financial-agents.md'))
    .split('\n')
    .filter(line => /^\| 0[1-8] /.test(line))
    .map(line =>
      line
        .split('|')
        .slice(1, -1)
        .map(s => s.trim()),
    );
  if (domains.length !== 8 || domains.some((r, i) => r.length !== 4 || !r[0].startsWith('0' + (i + 1))))
    throw new Error('I01 八域表格式错误');
  page.swap(
    join(HB, 'interactive/financial-review.html'),
    /(?<=\/\* sync:finance \*\/)[\s\S]*?(?=\/\* end \*\/)/,
    JSON.stringify(domains),
    'I01 八域',
  );
}

/** The scoping tool lists the controls themselves: [number, 必须 = 1, baseline group, text, evidence]. */
export function scopingControls({ page, text, group }) {
  const rows = [...text]
    .sort(([x], [y]) => (x < y ? -1 : 1))
    .map(([c, t]) => [
      c,
      +t.startsWith('（必须'),
      group[c] ?? '',
      requirement(text, c).replace(/\[([^\]]+)\]\([^)]+\)/g, '$1'),
      t.split('证据：').at(-1),
    ]);
  page.swap(
    join(HB, 'interactive/scenario-scoping.html'),
    /(?<=\/\* sync:controls \*\/\n)[\s\S]*?(?=\s*\/\* \/sync \*\/)/,
    '  var CONTROLS = [\n' + rows.map(r => '    ' + JSON.stringify(r)).join(',\n') + '\n  ];',
    '定级工具的控制清单',
  );
}

export const PHASES = ['准入', '约束', '观测', '响应'];
const PHASE_LINE = /^\*\*(准入|约束|观测|响应)\*\*$/;

/** The phase of a control is its group in the checklist of chapter 17. That group is chosen by hand. */
export function phases({ page, phase }) {
  let now = '';
  for (const l of page.get(chapter('17')).split('\n')) {
    now = l.match(PHASE_LINE)?.[1] ?? now;
    const c = l.match(/^- \[ \] \*\*([A-Z]{3}-\d\d)\*\*/)?.[1];
    if (c) phase.set(c, now);
  }
}

/** Chapter 17: how many controls each prefix has, by phase and by strength, and their sum. */
export function checklistTotals({ page }) {
  const p = chapter('17');
  const count = {}; // prefix → 准入, 约束, 观测, 响应, 必须, 应该, all
  let stage = -1;
  for (const l of page.get(p).split('\n')) {
    const name = l.match(PHASE_LINE)?.[1];
    if (/^##/.test(l)) stage = -1;
    if (name) stage = PHASES.indexOf(name);
    const [, prefix, strength] = l.match(/^- \[ \] \*\*([A-Z]{3})-\d\d\*\*（(必须|应该)/) ?? [];
    if (!prefix) continue;
    if (stage < 0) throw new Error(`第 17 章的 ${l} 不在准入、约束、观测或响应之下`);
    const n = (count[prefix] ??= Array(7).fill(0));
    n[stage]++;
    n[strength === '必须' ? 4 : 5]++;
    n[6]++;
  }
  const sum = Object.values(count).reduce((x, y) => x.map((v, i) => v + y[i]), Array(7).fill(0));
  page.replace(p, /^(\| \[[^|]+ \| ([A-Z]{3}) \|)[ \d|]+$/gm, (m, head, k) =>
    count[k] ? `${head} ${count[k].join(' | ')} |` : m,
  );
  page.replace(p, /^\| \*\*合计\*\* .*$/m, () => `| **合计** | — | ${sum.map(n => `**${n}**`).join(' | ')} |`);
}
