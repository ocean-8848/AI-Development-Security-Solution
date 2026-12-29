// Derived text, pictures and the built pages are up to date, and their links work.
import { spawnSync } from 'node:child_process';
import { readdirSync, existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { runInNewContext } from 'node:vm';
import { stale } from '../../build/sync.mjs';
import { draw } from '../../render/figures.mjs';
import { readTerms } from '../../render/terms.mjs';
import { near, HB, read, rel, blank, at } from '../files.mjs';
import { chapters, products, templates } from '../pages.mjs';
import { about, expect, same } from '../report.mjs';
import { prefixes } from './numbers.mjs';

// Derived tables and link titles are up to date
about('不要改这个文件中派生的部分。先改来源（项目规则第 1 节的表），再运行 node handbook/site/build/sync.mjs');
{
  let old = [];
  try {
    old = stale();
  } catch (e) {
    expect(
      false,
      `sync.mjs 不能派生：${e.message}`,
      '',
      '先改这里写出的来源，再运行 node handbook/site/build/sync.mjs',
    );
  }
  for (const { file, line } of old)
    expect(false, `${file} 的派生内容过期，请运行 node handbook/site/build/sync.mjs`, `${file}:${line}`);
}

// Every picture is what figures.mjs draws, and a page shows it
about(
  '不要手工改 SVG。改 handbook/site/render/figures.mjs 或 objects.mjs，再运行 node handbook/site/render/figures.mjs；没有页面使用的图从 figures.mjs 中删除',
);
const inFigures = f => near(join(HB, 'site/render/figures.mjs'), `'${f}'`, f.replace('.svg', ''), 'export ');
const drawn = draw();
const pages = [join(HB, 'README.md'), ...chapters, ...products, ...templates].map(read).join('\n');
same(
  Object.keys(drawn),
  readdirSync(join(HB, 'generated/figures')),
  'figures.mjs 与 handbook/generated/figures',
  inFigures,
);
for (const [f, svg] of Object.entries(drawn)) {
  expect(
    existsSync(join(HB, 'generated/figures', f)) && read(join(HB, 'generated/figures', f)) === svg,
    `figures/${f} 不是由 figures.mjs 画的，请运行 node handbook/site/render/figures.mjs`,
    () => inFigures(f),
  );
  expect(pages.includes(`figures/${f})`), `figures/${f} 没有页面使用`, () => inFigures(f));
}

// A colour outside MMD_VAR would stay the same in the dark theme
const themed = new Set(
  [
    ...read(join(HB, 'site/render/shell-tail.html'))
      .match(/const MMD_VAR = \{[\s\S]*?\n\};/)[0]
      .matchAll(/'(#[0-9a-f]{6})'/g),
  ].map(m => m[1]),
);
for (const p of [join(HB, 'README.md'), ...chapters, ...products, ...templates])
  for (const [block] of read(p).matchAll(/^```mermaid\n[\s\S]*?^```/gm))
    for (const [, c] of block.matchAll(/(?:fill|stroke|color):([^,;\s]+)/g))
      expect(
        c === 'none' || themed.has(c.toLowerCase()),
        `${rel(p)} 的 Mermaid 图用了不跟随主题的颜色 ${c}`,
        () => near(p, `:${c}`),
        '改用 shell-tail.html 的 MMD_VAR 中的颜色，或者在那里增加这个颜色',
      );

// A reader can understand every number and code without a legend (WRITING-GUIDE section 5.1)
about('写法见 handbook/docs/WRITING-GUIDE.md 第 5.1 节');
{
  const T = readTerms(HB, f => f);
  const pages = [...chapters, ...products, ...templates, join(HB, 'README.md')];
  for (const p of pages) {
    const s = read(p).replace(/```[\s\S]*?```/g, blank);
    for (const m of s.matchAll(/^\|.*$/gm))
      for (const c of m[0].split('|').map(x => x.replace(/\*/g, '').trim()))
        expect(
          !/^\d+ ?\/ ?\d+ ?\/ ?\d+$/.test(c),
          `${rel(p)} 的表格写了"${c}"：几个数字放在一起，要看图例才懂。写成"9 条中 6 条有产品"这样的句子`,
          () => at(p, m.index),
        );
    for (const m of s.matchAll(new RegExp(`(?<![A-Za-z-])(?:${prefixes})-\\d{2}、\\d{2}(?!\\d)`, 'g')))
      expect(false, `${rel(p)} 写了"${m[0]}"：编号要写全，页面才能给每个编号加链接和说明`, () => at(p, m.index));
    for (const m of s.matchAll(/(?<![\w-])(?:[A-Z]{2,3}-)+R(?:S-)?\d{1,2}(?![\w-])/g))
      expect(
        T[m[0]],
        `${rel(p)} 引用的风险 ${m[0]} 没有出现在任何风险表中`,
        () => at(p, m.index),
        '改成风险表中有的编号，或者先在主责章节的风险表中加一行',
      );
  }
}

// The committed pages are exactly what build.mjs makes from these sources: the same files, with the same content
about(
  '网页由 CI 从源文件构建，不要提交 handbook/dist。源文件有问题时先改源文件，再运行 node handbook/site/checks/check.mjs',
);
const deadLinks = []; // for the rule below that needs the built pages
let linked = 0;
export const navOf = new Map(); // path below handbook/ → group in the navigation of the published page
{
  const tmp = mkdtempSync(join(tmpdir(), 'handbook-pages-'));
  try {
    const run = spawnSync(process.execPath, [join(HB, 'site/build/build.mjs'), '--out', tmp], { encoding: 'utf8' });
    if (run.status !== 0)
      expect(
        false,
        `无法构建网页：${run.stderr?.match(/^\w*Error.*$/m)?.[0] || run.stderr?.trim() || run.error}`,
        '',
        '改这里写出的来源，再运行 node handbook/site/build/build.mjs',
      );
    else {
      const built = readdirSync(tmp, { recursive: true, withFileTypes: true })
        .filter(e => e.isFile())
        .map(e => join(e.parentPath, e.name).slice(tmp.length + 1));
      const pages = built;
      const data = runInNewContext(`(${read(join(tmp, 'index.html')).match(/const DATA = (.*);$/m)[1]})`);
      for (const g of data.nav)
        for (const id of g.items) navOf.set(data.docs[id].file, g.part === 'prod' ? data.parts.prod : g.name);
      // A link to a chapter (.md) is opened by chapter-links.js, so it is compared with the pages that the handbook
      // knows
      const places = new Set(['', 'labs', ...Object.keys(data.docs), ...data.labs.map(l => l.id)]);
      for (const f of built.filter(f => /^interactive\/.*\.html$/.test(f))) {
        const html = read(join(tmp, f)).replace(/<!--[\s\S]*?-->/g, '');
        const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1]).join('\n');
        const found = [
          ...html
            .replace(/(<script\b[^>]*>)[\s\S]*?<\/script>/g, '$1')
            .matchAll(/\s(?:href|src)\s*=\s*(?:"([^"]*)"|'([^']*)')/g),
          ...scripts.matchAll(/\s(?:href|src)="([^"'`+$]+)"/g),
        ].map(m => m[1] ?? m[2]);
        linked += found.length;
        for (const l of new Set(found)) {
          if (/^([a-z][a-z0-9+.-]*:|#|\/\/)/i.test(l)) continue;
          const [path, frag = ''] = l.split('#');
          const to = join(dirname(f), decodeURIComponent(path.replace(/\?.*$/, '')));
          if (
            path.endsWith('.md')
              ? !data.mdMap[path]
              : !built.includes(to) || (to === 'index.html' && !places.has(frag.split('/')[0]))
          )
            deadLinks.push([
              `handbook/dist/${f} 的链接 ${l} 没有目标：发布目录中没有这个${path.endsWith('.md') ? '章节' : '文件或位置'}`,
              f,
              l,
            ]);
        }
      }
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

// Every local link in a published tool leads to a page that is published too (collected above, from the
// pages built there)
about('改交互工具源文件中的链接（handbook/interactive/），或者 build.mjs 的 inline()');
if (navOf.size)
  expect(linked > 0, '在发布的交互工具中没有读到任何链接，等于没有检查', () =>
    near(join(HB, 'site/build/build.mjs'), 'const inline ='),
  );
for (const [e, name, l] of deadLinks) expect(false, e, () => near(join(HB, name), l));
