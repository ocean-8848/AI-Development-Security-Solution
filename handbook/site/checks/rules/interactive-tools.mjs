// The interactive tools: the pages, the list in labs.mjs and the cards.
import { join } from 'node:path';
import { cards, LABS } from '../../render/labs.mjs';
import { present, read, ROOT, near, HB } from '../files.mjs';
import { about, same, expect } from '../report.mjs';

// Interactive tools: the pages, the list in labs.mjs and the cards of index.html are the same. Only
// assets/chapter-links.js opens a chapter
about('每个工具在 handbook/site/render/labs.mjs 中有一行，在 handbook/interactive/index.html 中有一张卡片，名称相同');
{
  const dir = 'handbook/interactive/';
  const pages = present.filter(f => f.startsWith(dir) && f.endsWith('.html')).map(f => f.slice(dir.length, -5));
  const shown = cards(read(join(ROOT, dir, 'index.html')));
  const title = new Map(LABS);
  const CARDS = join(ROOT, dir, 'index.html');
  const inCards = name => near(CARDS, `href="${name}.html"`, '<section class="layer">');
  same(
    pages.filter(p => p !== 'index'),
    title.keys(),
    `${dir} 的页面与 labs.mjs`,
    v => near(join(HB, 'site/render/labs.mjs'), `'${v}'`, 'export const LABS'),
  );
  same(
    title.keys(),
    shown.map(c => c.name),
    `labs.mjs 与 ${dir}index.html 的卡片`,
    v => inCards(v),
  );
  expect(shown.length === new Set(shown.map(c => c.name)).size, `${dir}index.html 有重复的卡片`, () =>
    inCards(shown.map(c => c.name).find((c, i, a) => a.indexOf(c) !== i)),
  );
  for (const c of shown) {
    for (const [k, what] of [
      ['desc', '描述'],
      ['num', '对应的章节'],
      ['group', '分组'],
    ])
      expect(c[k], `${dir}index.html 中 ${c.name} 的卡片没有${what}`, () => inCards(c.name));
    expect(
      !title.has(c.name) || c.title === title.get(c.name),
      `${c.name} 的名称不同：卡片写"${c.title}"，labs.mjs 写"${title.get(c.name)}"`,
      () => inCards(c.name),
    );
  }
  const script = '<script src="assets/chapter-links.js"></script>';
  for (const p of pages) {
    const s = read(join(ROOT, dir, p + '.html')).replace(/<!--[\s\S]*?-->/g, '');
    expect(
      !/cexNav|\.postMessage\(/.test(s),
      `${dir}${p}.html 自己写了打开章节的代码，请改用 assets/chapter-links.js`,
      () => near(join(ROOT, dir, p + '.html'), 'cexNav', '.postMessage('),
    );
    expect(
      !/\.\.\/(content\/|README\.md)/.test(s) || s.includes(script),
      `${dir}${p}.html 有章节链接，但没有 ${script}`,
      () => near(join(ROOT, dir, p + '.html'), '../content/', '../README.md'),
      `在页面末尾加上 ${script}`,
    );
  }
}
