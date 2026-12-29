// Comments in the code name a chapter and a section that exist.
import { join } from 'node:path';
import { present, read, ROOT, at } from '../files.mjs';
import { chapters } from '../pages.mjs';
import { about, expect } from '../report.mjs';
import { heads } from './references.mjs';

// The code names a chapter and a section that exist. Only text on one line is read. "handbook 4.5" does not say
// which chapter, so it is refused
about('改成现在的章号和节号，写成 handbook chapter NN, section N.N 或 第 NN 章 N.N 节');
for (const f of present.filter(
  f =>
    /^(products\/(?!samples\/)|handbook\/site\/|handbook\/interactive\/).*\.(py|ya?ml|sh|mjs|js|html)$/.test(f) &&
    !f.startsWith('handbook/site/checks/selftest/'), // the mistakes of the self test
)) {
  const s = read(join(ROOT, f));
  const refs = []; // [text, chapter, section, position]
  for (const m of s.matchAll(/\bhandbook \d+(?:\.\d+)+/gi))
    if (f !== 'handbook/site/checks/rules/code-references.mjs')
      expect(false, `${f} 写了"${m[0]}"，没有说明是哪一章。写成 handbook chapter NN, section N.N`, () =>
        at(join(ROOT, f), m.index),
      );
  for (const m of s.matchAll(/第 ?(\d\d) ?章(?: ?(?:第 ?)?(\d+(?:\.\d+)*) ?节)?/g))
    refs.push([m[0], m[1], m[2], m.index]);
  for (const m of s.matchAll(/\b(?:handbook|chapter) (\d\d)(?!\d|\.\d)(?:,? sections? (\d+(?:\.\d+)*))?/gi))
    refs.push([m[0], m[1], m[2], m.index]);
  for (const m of s.matchAll(/\bsections? (\d+(?:\.\d+)*)(?:[–-][\d.]+)? of chapter (\d\d)/gi))
    refs.push([m[0], m[2], m[1], m.index]);
  for (const [said, nn, sec, i] of refs) {
    const t = chapters.find(q => q.includes(`/${nn}-`));
    expect(t, `${f} 引用不存在的第 ${nn} 章：${said}`, () => at(join(ROOT, f), i));
    if (t && sec)
      expect(heads(read(t)).has(sec), `${f} 写了"${said}"，但第 ${nn} 章没有第 ${sec} 节`, () => at(join(ROOT, f), i));
  }
}
