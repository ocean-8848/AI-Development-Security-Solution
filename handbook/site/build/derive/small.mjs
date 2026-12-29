// Short pieces that repeat a fact of another page: titles in links, counts, and two tables.
import { join, basename } from 'node:path';
import { LABS } from '../../render/labs.mjs';
import { HB, chapter, href, list, pageOf, read, table } from './pages.mjs';

/** Chapter 22: the products taken apart in the table 一眼对比 of chapters 23–29. */
export function productsOfAiForSecurity({ page }) {
  const cells = line =>
    line
      .split('|')
      .slice(1, -1)
      .map(x => x.trim());
  const areas = ['23', '24', '25', '26', '27', '28', '29'].map(n => {
    const s = read(chapter(n));
    const rows = s
      .match(/^### 4\.\d+ 一眼对比\n[\s\S]*?((?:^\|.*\n)+)/m)?.[1]
      .trim()
      .split('\n')
      .map(cells);
    if (!rows) throw new Error(`第 ${n} 章没有"一眼对比"表`);
    const source = rows[0].indexOf('来源');
    if (source < 1) throw new Error(`第 ${n} 章的"一眼对比"没有"来源"一列`);
    return { n, title: s.match(/^# \d\d (.+)$/m)[1], products: rows.slice(2).map(r => `${r[0]}（${r[source]}）`) };
  });
  const target = chapter('22');
  page.block(target, 'ai4s', '第 22 章的产品目录', [
    ...table(
      ['领域', '拆解的产品和项目（来源）'],
      areas.map(a => [`[${a.n} ${a.title}](${href(target, chapter(a.n))})`, a.products.join('；')]),
    ),
    '',
    `共 ${areas.reduce((n, a) => n + a.products.length, 0)} 行。有的行包含几个相近的项目。`,
    '',
  ]);
}

/** A link such as [13 身份、权限与密钥](13-….md) always carries the title of its target. */
export function linkTitles({ page }) {
  const pages = [...list('solution'), ...list('products'), ...list('templates')];
  const title = new Map(
    pages.map(p => [
      basename(p),
      read(p)
        .match(/^# (.+)$/m)[1]
        .trim(),
    ]),
  );
  const numbered = /\[([PT]?\d\d) (?!章)([^\]]+)\](?=\((?:[^)#\s]*\/)?([PT]?\d\d-[^)#\/\s]+\.md)\))/g;
  for (const p of [...pages, join(HB, 'README.md')])
    page.replace(p, numbered, (m, n, words, file) =>
      title.has(file) && !/第 ?\d/.test(words) ? `[${title.get(file)}]` : m,
    );
}

/** T02: the conditions and deadlines of each severity level come from chapter 15. */
export function severityLevels({ page }) {
  const rows = read(chapter('15')).matchAll(/^\| (SEV\d) [^|]+ \| ([^|]+ \| [^|]+) \|/gm);
  const levels = new Map([...rows].map(m => [m[1], m[2]]));
  if (levels.size !== 4) throw new Error('第 15 章的 SEV 表无法读取');
  page.replace(
    pageOf('templates', 'T02'),
    /^(\| (SEV\d) [^|]+ \|) [^|]+ \| [^|]+ \|/gm,
    (m, head, k) => `${head} ${levels.get(k)} |`,
  );
}

/** "NNN 条控制" and the number of interactive tools. */
export function counts({ page, strength }) {
  const shell = join(HB, 'site/render/shell-head.html');
  for (const p of [chapter('01'), shell]) page.replace(p, /\d{3}(?= 条控制)/g, () => strength.size);
  for (const p of [join(HB, 'README.md'), shell])
    page.swap(p, /\d+ 个交互工具/, `${LABS.length} 个交互工具`, `${basename(p)} 的交互工具数量`);
}
