// Relative links and references such as 第 07 章 4.0 节 lead to something.
import { existsSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { ROOT, read, blank, rel, at, HB } from '../files.mjs';
import { chapters, products, templates } from '../pages.mjs';
import { about, expect } from '../report.mjs';
import { sources, industries } from './numbers.mjs';

// Relative links
about('改成存在的文件或产品锚点，路径从这一页所在的目录算起');
for (const p of sources.concat(join(ROOT, 'README.md')).filter(p => p.endsWith('.md'))) {
  const s = read(p)
    .replace(/^(`{3,})[\s\S]*?^\1/gm, blank)
    .replace(/`[^`\n]*`/g, blank);
  const resolveLink = href => resolve(dirname(p), decodeURIComponent(href));
  for (const m of s.matchAll(/\]\((?!https?:|#|mailto:)([^)#\s]+)/g))
    expect(existsSync(resolveLink(m[1])), `${rel(p)} 链接失效：${m[1]}`, () => at(p, m.index));
  for (const m of s.matchAll(/\]\(([^)#\s:]*)#(k\d\d)\)/g))
    expect(
      (!m[1] || existsSync(resolveLink(m[1]))) && read(m[1] ? resolveLink(m[1]) : p).includes(`<a id="${m[2]}">`),
      `${rel(p)} 的产品链接失效：${m[0]}`,
      () => at(p, m.index),
    );
}

// References by number: 第 NN 章 exists, and a bare 第 N.N 节 is a heading of the same file
about('改成存在的章和节。节号以目标章的标题为准');
export const heads = s => new Set([...s.matchAll(/^#{2,4} (\d+(?:\.\d+)*)\.? /gm)].map(m => m[1]));
for (const p of [
  ...industries,
  ...chapters,
  ...products,
  ...templates,
  join(HB, 'README.md'),
  join(HB, 'docs/WRITING-GUIDE.md'),
]) {
  const s = read(p);
  const own = heads(s);
  for (const m of s.matchAll(/第 (\d\d) 章(?:第 (\d+(?:\.\d+)*) 节)?/g)) {
    const t = chapters.find(q => q.includes(`/${m[1]}-`));
    expect(t, `${rel(p)} 引用不存在的第 ${m[1]} 章`, () => at(p, m.index));
    if (t && m[2]) expect(heads(read(t)).has(m[2]), `${rel(p)}：第 ${m[1]} 章没有第 ${m[2]} 节`, () => at(p, m.index));
  }
  for (const m of s.matchAll(/(.{0,12})第 (\d+(?:\.\d+)+) 节/g))
    if (!/[章)》P\d]\s?(的)?\s?$/.test(m[1]))
      expect(own.has(m[2]), `${rel(p)} 没有第 ${m[2]} 节：${m[0]}`, () => at(p, m.index));
}
