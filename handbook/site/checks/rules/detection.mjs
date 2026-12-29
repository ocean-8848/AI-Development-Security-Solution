// Lists that detection depends on: the required use cases and the instruction files.
import { join } from 'node:path';
import { read, near, present, ROOT, LIST_USERS } from '../files.mjs';
import { chapters, pageOf } from '../pages.mjs';
import { about, expect, same } from '../report.mjs';

// A line that names DET-10 together with use cases names every required one, or says that the list is only a stage
about('名单以第 15 章 5.3 节的"必选"为准。补上缺少的编号，或者写明只是一个阶段');
{
  const MARK = '（阶段性名单，不代表 DET-10 符合）';
  const ch15 = read(chapters.find(p => p.includes('/15-')));
  const required = [...ch15.matchAll(/^\| (UC-\d{2}) \|.*\| (必选|可选) \|/gm)]
    .filter(m => m[2] === '必选')
    .map(m => m[1]);
  expect(
    required.length,
    '第 15 章 5.3 节的表中读不到必选用例',
    () => near(pageOf('15'), '### 5.3 '),
    '表的最后一栏写"必选"或"可选"',
  );
  for (const f of present.filter(f => /^(README\.md|handbook\/(README\.md|content\/.*\.md))$/.test(f))) {
    for (const l of read(join(ROOT, f))
      .replace(/```[\s\S]*?```/g, '')
      .split('\n')) {
      if (!l.includes('DET-10') || l.includes(MARK)) continue;
      const named = new Set(l.match(/UC-\d{2}/g) ?? []);
      for (const [, a, b] of l.matchAll(/UC-(\d{2}) ?(?:至|到|–|-|~) ?UC-(\d{2})/g))
        for (let i = +a; i <= +b; i++) named.add(`UC-${String(i).padStart(2, '0')}`);
      if (!named.size) continue;
      const less = required.filter(u => !named.has(u));
      const more = [...named].filter(u => !required.includes(u));
      expect(
        !less.length && !more.length,
        `${f} 用一份用例名单说明 DET-10，但名单与 5.3 节的必选用例不同：${less.length ? `缺少 ${less.join('、')}` : ''}${more.length ? ` 多出 ${more.join('、')}` : ''}。只是其中一个阶段时，在同一行写"${MARK}"`,
        () => near(join(ROOT, f), l),
      );
    }
  }
}

// The table of instruction files in chapter 05 is the source. The scan, the merge check and the hook read the same
// list from one data file
about(
  '第 05 章 1.2 节的表是来源，products/frameworks/security-policies/src/security_policies/resources/instruction_files.json 要与它相同',
);
{
  const ch05 = read(chapters.find(p => p.includes('/05-')));
  const table = (ch05.split('\n### 1.2 ')[1] ?? '').split(/\n##+ /)[0];
  const LISTED = join(
    ROOT,
    'products/frameworks/security-policies/src/security_policies/resources/instruction_files.json',
  );
  const list = JSON.parse(read(LISTED));
  const kinds = { rule: '规则文件', config: 'Agent 配置', context: '说明文件' };
  same(
    new Set(Object.keys(kinds)),
    new Set(Object.keys(list)),
    '检查与 instruction_files.json 的类别',
    v => near(LISTED, `"${v}"`),
    '同时更新 instruction_files.json、第 05 章的表和 checks/rules/detection.mjs 中的 kinds',
  );
  for (const [k, name] of Object.entries(kinds)) {
    const cell = table.match(new RegExp(`^\\| ${name} \\|([^|]*)\\|`, 'm'))?.[1];
    expect(cell, `第 05 章 1.2 节的表没有"${name}"一行`, () => near(pageOf('05'), '### 1.2 '));
    if (cell)
      same(
        new Set([...cell.matchAll(/`([^`]+)`/g)].map(m => m[1])),
        new Set(list[k]),
        `第 05 章 1.2 节与 instruction_files.json 的${name}`,
        v => (list[k].includes(v) ? near(LISTED, `"${v}"`) : near(pageOf('05'), `| ${name} |`)),
      );
  }
  for (const f of LIST_USERS)
    expect(
      /^\s*(from|import) .*\binstruction_files\b/m.test(read(join(ROOT, f))),
      `${f} 没有使用共用的识别清单 instruction_files`,
      () => near(join(ROOT, f), 'import '),
      '从 instruction_files 导入清单，不要自己写一份',
    );
}
