// Research radar: new attacks and defences around AI development, AI products and AI for security.
// data/radar/items.json is the only source. build.mjs turns it into the 研究动态 page and a 最新动态 section at the end
// of each chapter;
// check.mjs calls validate().
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

export const FILE = 'data/radar/items.json';
export const WINDOW_DAYS = 7;
export const LINES = { 研发: 'AI 研发过程', 产品: 'AI 产品安全', 赋能: 'AI 赋能安全' };
const SIDES = ['攻击', '防守'];
const KINDS = ['漏洞', '事件', '技术', '工具', '标准'];
const COVERAGE = ['覆盖', '部分', '缺口'];
const STATUS = ['待处理', '已开 PR', '已完成'];

export const load = HB => JSON.parse(readFileSync(join(HB, FILE), 'utf8'));

const day = s => Date.parse(s + 'T00:00:00Z');
const isDate = s => /^\d{4}-\d{2}-\d{2}$/.test(s) && !Number.isNaN(day(s));

/** Returns a list of error messages. known: { chapters: Set('05'), controls: Set('DEV-04'), components: Set('K32') } */
export function validate(items, known) {
  const errors = [];
  const ids = new Set();
  const urls = new Set();
  const bad = (it, msg) => errors.push(`${FILE} ${it.id ?? '(没有 id)'}：${msg}`);
  if (!Array.isArray(items)) return [`${FILE} 不是数组`];
  for (const it of items) {
    for (const k of ['id', 'date', 'added', 'title', 'org', 'url', 'summary', 'impact'])
      if (typeof it[k] !== 'string' || !it[k].trim()) bad(it, `缺少 ${k}`);
    if (typeof it.claim !== 'boolean') bad(it, 'claim 要写 true（厂商自报的数字）或 false');
    const m = /^r-(\d{4})(\d{2})(\d{2})-[a-z0-9-]+$/.exec(it.id ?? '');
    if (!m) bad(it, 'id 要写成 r-YYYYMMDD-短名');
    else if (`${m[1]}-${m[2]}-${m[3]}` !== it.date) bad(it, `id 中的日期与发布日期 ${it.date} 不同`);
    if (ids.has(it.id)) bad(it, 'id 重复');
    ids.add(it.id);
    if (urls.has(it.url)) bad(it, `原文地址重复：${it.url}`);
    urls.add(it.url);
    if (!/^https:\/\/\S+$/.test(it.url ?? '')) bad(it, '原文地址要以 https:// 开头');
    if (!isDate(it.date) || !isDate(it.added)) bad(it, '日期要写成 YYYY-MM-DD');
    else {
      const gap = (day(it.added) - day(it.date)) / 864e5;
      if (gap < 0) bad(it, '发布日期晚于收录日期');
      if (gap > WINDOW_DAYS) bad(it, `收录时已发布 ${gap} 天，超出 ${WINDOW_DAYS} 天的采集窗口`);
    }
    if (!LINES[it.line]) bad(it, `line 只能是 ${Object.keys(LINES).join('、')}`);
    if (!SIDES.includes(it.side)) bad(it, `side 只能是 ${SIDES.join('、')}`);
    if (!KINDS.includes(it.kind)) bad(it, `kind 只能是 ${KINDS.join('、')}`);
    if (!COVERAGE.includes(it.coverage)) bad(it, `coverage 只能是 ${COVERAGE.join('、')}`);
    const list = (k, set, what) => {
      if (!Array.isArray(it[k])) return bad(it, `${k} 要写成数组`);
      for (const x of it[k]) if (!set.has(x)) bad(it, `引用不存在的${what} ${x}`);
    };
    list('chapters', known.chapters, '章节');
    list('controls', known.controls, '控制');
    list('components', known.components, '组件');
    if (Array.isArray(it.chapters) && !it.chapters.length) bad(it, '至少关联一章');
    if (it.coverage === '覆盖' && !it.controls?.length) bad(it, '"覆盖"要写出是哪些控制覆盖的');
    if (!Array.isArray(it.actions)) bad(it, 'actions 要写成数组');
    else {
      if (it.coverage !== '覆盖' && !it.actions.length) bad(it, `"${it.coverage}"要写出行动`);
      for (const a of it.actions) {
        if (!['A', 'B'].includes(a.type)) bad(it, '行动的 type 只能是 A（直接合入）或 B（走 PR）');
        if (!STATUS.includes(a.status)) bad(it, `行动的 status 只能是 ${STATUS.join('、')}`);
        if (!a.text?.trim()) bad(it, '行动缺少 text');
        if (a.status !== '待处理' && !a.ref?.trim())
          bad(it, `"${a.status}"的行动要写 ref（改动的位置、提交号或 PR 地址）`);
        if (a.type === 'B' && a.status === '已完成' && !/\/pull\/\d+/.test(a.ref ?? ''))
          bad(it, 'B 类行动要经过 PR，ref 写 PR 地址');
      }
    }
  }
  return errors;
}

// Monday of the week, as YYYY-MM-DD
const monday = s => {
  const d = new Date(day(s));
  d.setUTCDate(d.getUTCDate() - ((d.getUTCDay() + 6) % 7));
  return d.toISOString().slice(0, 10);
};
const plus = (s, n) => new Date(day(s) + n * 864e5).toISOString().slice(0, 10);
const cn = s => {
  const [y, m, d] = s.split('-').map(Number);
  return { y, m, d };
};
const weekName = start => {
  const a = cn(start);
  const b = cn(plus(start, 6));
  return `${a.y} 年 ${a.m} 月 ${a.d} 日至${b.m === a.m ? '' : ` ${b.m} 月`} ${b.d} 日`;
};
const byDate = (x, y) => y.date.localeCompare(x.date) || x.id.localeCompare(y.id);
// A table cell holds the start of the title
const short = t => (t.length > 28 ? t.slice(0, 27) + '…' : t);
const label = it => `${LINES[it.line]} · ${it.side} · ${it.kind}`;
const refs = it => [...it.controls, ...it.components].join('、');

export function page(items, chapterLink) {
  const rows = [...items].sort(byDate);
  const out = [
    '# 研究动态',
    '',
    '> 每天采集一次发布在最近 7 天内的新攻击和新防守方法，分三条线：AI 研发过程（模型、编码 Agent、插件、MCP、规则文件）、AI 产品安全、AI 赋能安全。',
    '> 每条写明对本方案的影响，以及现有控制能否应对：覆盖、部分或缺口。"部分"和"缺口"写出行动。A 类行动（案例、文字检测规则和样本、局限）直接合入；B 类行动（控制要求、产品声明、代码逻辑）走 PR，由人评审。',
    '> 收录规则：打开过原文；对本方案有增量；同一事件只收一条。厂商自己的数字标〔自报〕。预印本没有经过同行评审，数字以原文为准。',
    '',
  ];
  if (!rows.length) return out.concat('还没有条目。').join('\n');
  const latest = rows.reduce((a, b) => (b.added > a ? b.added : a), '');
  const pending = rows.flatMap(it => it.actions.filter(a => a.status !== '已完成').map(a => [it, a]));
  const count = k => rows.filter(it => it.coverage === k).length;
  out.push(
    `截至 ${latest}，共收录 ${rows.length} 条。现有控制完全覆盖的 ${count('覆盖')} 条，部分覆盖的 ${count('部分')} 条，有缺口的 ${count('缺口')} 条。未完成的行动 ${pending.length} 项。`,
    '',
  );
  if (pending.length) {
    out.push('## 未完成的行动', '', '| 动态 | 类别 | 状态 | 行动 |', '|---|---|---|---|');
    for (const [it, a] of pending)
      out.push(
        `| [${it.date} ${short(it.title)}](#${it.id}) | ${a.type === 'A' ? 'A 类，直接合入' : 'B 类，走 PR'} | ${a.status}${a.ref ? `（${a.ref}）` : ''} | ${a.text} |`,
      );
    out.push('');
  }
  let week = '';
  for (const it of rows) {
    const w = monday(it.date);
    if (w !== week) {
      week = w;
      out.push(`## ${weekName(w)}（${rows.filter(x => monday(x.date) === w).length} 条）`, '');
    }
    const chs = it.chapters.map(n => `[第 ${n} 章](${chapterLink(n)})`).join('、');
    out.push(
      `### <a id="${it.id}"></a>${it.date} · ${it.title}`,
      '',
      `**${label(it)}** · ${it.org}${it.claim ? ' 〔自报〕' : ''}`,
      '',
      it.summary,
      '',
      `**对本方案**：${it.impact}`,
      '',
      `**现有控制**：${it.coverage}${refs(it) ? `（${refs(it)}）` : ''}。相关章节：${chs}。`,
      '',
    );
    if (it.actions.length)
      out.push(
        '**行动**：',
        '',
        ...it.actions.map(
          a => `- ${a.type === 'A' ? 'A 类' : 'B 类'} · ${a.status}${a.ref ? `（${a.ref}）` : ''}：${a.text}`,
        ),
        '',
      );
    out.push(`原文：[${it.url.replace('https://', '')}](${it.url})（${it.date} 发布，${it.added} 收录）`, '');
  }
  return out.join('\n');
}

export function chapterSection(items, nn, radarLink, max = 8) {
  const rows = items.filter(it => it.chapters.includes(nn)).sort(byDate);
  if (!rows.length) return '';
  return [
    '## 最新动态',
    '',
    `来自[研究动态](${radarLink})，最新的在前${rows.length > max ? `，只列最近 ${max} 条` : ''}。`,
    '',
    ...rows
      .slice(0, max)
      .map(
        it =>
          `- ${it.date} · [${it.title}](${radarLink}#${it.id})。现有控制：${it.coverage}${refs(it) ? `（${refs(it)}）` : ''}。`,
      ),
    '',
  ].join('\n');
}
