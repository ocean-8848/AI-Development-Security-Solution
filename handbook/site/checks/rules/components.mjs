// Components and use cases: P00, the product pages, chapter 19, P09 and the code say the same.
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { declared, registered } from '../../build/commands.mjs';
import { read, at, near, ROOT, HB, rel, TOOLS, src } from '../files.mjs';
import { products, pageOf, ch, chapters, overview } from '../pages.mjs';
import { about, expect, same, need } from '../report.mjs';
import { K, UC } from './numbers.mjs';

// Components: catalogue (P00), product pages, matrix in chapter 19, market table (P09) and the research report
about(
  '每个组件在 P00 目录、P01–P06 的组件小节、第 19 章第 10 节、P09 和 docs/research/components.md 各有一处。补上缺少的一处，或者删除多出的一处',
);
const rowsOf = s => [...s.matchAll(/^\| (K\d{2}) /gm)].map(m => m[1]);
const sections = products.flatMap(p =>
  read(p)
    .split(/^(?=###? )/m)
    .filter(s => /^### <a id="k\d\d">/.test(s))
    .map(s => [s.match(/<\/a>(K\d\d)/)[1], s, p]),
);
expect(sections.length === new Set(sections.map(s => s[0])).size, '有产品被介绍了两次', () => {
  const [k, , p] = sections.find((x, i) => sections.findIndex(y => y[0] === x[0]) !== i);
  return at(p, read(p).lastIndexOf(`<a id="${k.toLowerCase()}">`));
});
same(
  K,
  sections.map(s => s[0]),
  '产品目录与产品页',
  v => near(pageOf('P00'), `| ${v} |`),
);
same(K, rowsOf(ch('19')), '产品目录与第 19 章矩阵', v => near(pageOf('19'), `| ${v} `, '## 10. '));
same(K, rowsOf(read(products.find(p => p.includes('/P09-')))), '产品目录与 P09', v =>
  near(pageOf('P09'), `| ${v} `, '| K01 '),
);
const advice = read(products.find(p => p.includes('/P09-'))).match(/^## 5\. [\s\S]*?(?=^## 6)/m)?.[0] ?? '';
for (const k of K)
  expect(advice.includes(k), `P09 第 5 节没有说明 ${k} 采购还是自研`, () => near(pageOf('P09'), '## 5. '));
same(K, rowsOf(read(join(ROOT, 'docs/research/components.md'))), '产品目录与调研报告', v =>
  near(join(ROOT, 'docs/research/components.md'), `| ${v} `, '| K01 '),
);
{
  const counts = [
    ...chapters,
    ...products,
    join(ROOT, 'README.md'),
    join(HB, 'README.md'),
    join(ROOT, 'products/README.md'),
    join(HB, 'site/render/shell-head.html'),
  ].flatMap(p => [...read(p).matchAll(/(?<!前 ?|第 ?|其中 ?)(\d\d) 个(?:组件|产品)/g)].map(m => [p, m]));
  for (const [p, m] of need(counts, 1, '写"NN 个组件"或"NN 个产品"的位置', 'README.md'))
    expect(
      +m[1] === K.length,
      `${rel(p)} 写 ${m[1]} 个组件，实际 ${K.length}`,
      () => at(p, m.index),
      '改成 P00 产品目录的行数',
    );
}
about(
  '命令写在 P00 第 3 节和各工具的 cli.py 中，两边要相同，写成"程序 子命令"。改完运行 node handbook/site/build/sync.mjs，products/README.md 由它更新',
);
// Every command that the code registers is in P00, and the other way round
export const { components, shared } = declared(overview);
export const entries = shared.map(([c]) => c);
export const cli = new Set([...components.flatMap(([, , cs]) => cs), ...entries]);
const { commands: inCli, unreadable, differing } = registered(TOOLS);
const tableAt = c => near(src(inCli.get(c).table), `"${c.split(' ')[1] ?? ''}": (`);
for (const u of unreadable)
  expect(false, `读不出命令表：${u}。每行写成 "子命令": ("模块", "K00 说明"),`, () => {
    const [f, code] = u.split('：');
    return near(src(f.split(' ')[0]), code, 'COMMANDS = {');
  });
for (const d of differing)
  expect(
    false,
    `命令表与代码不一致：${d}`,
    () => {
      const f = d.match(/\w+(?:\/\w+)+\.py/)?.[0];
      const own = d.match(/(?:packages|frameworks)\/[\w-]+\/pyproject\.toml/)?.[0];
      return own
        ? near(join(TOOLS, own), '[project.scripts]', '[project]')
        : f && existsSync(src(f))
          ? near(src(f), 'COMMANDS = {', 'def arguments(')
          : near(join(TOOLS, 'pyproject.toml'), 'dependencies = [');
    },
    '命令、模块、cli.py 的 COMMANDS 和 pyproject.toml 的入口写成一样',
  );
for (const c of inCli.keys())
  expect(cli.has(c), `命令 ${c} 已在 ${inCli.get(c).table} 中登记，但 P00 第 3 节没有写`, () => tableAt(c));
// Row by row, not only the two sets: a command that two components share, or that stands in the wrong row, leaves the
// sets equal
for (const [c, { components: ks }] of inCli)
  if (cli.has(c)) {
    const rows = components.filter(([, , cs]) => cs.includes(c)).map(([k]) => k);
    expect(
      [...rows].sort().join() === [...ks].sort().join(),
      `命令 ${c} 在 P00 中属于 ${rows.join('、') || '公共入口'}，在 ${inCli.get(c).table} 中属于 ${ks.join('、') || '公共入口'}`,
      () => near(pageOf('P00'), `\`${c}\``),
      '改 P00 第 3 节的"命令"一栏，或者改 COMMANDS 中说明的组件编号',
    );
  }
for (const c of cli)
  expect(inCli.has(c), `P00 第 3 节写了命令 ${c}，但没有工具登记它`, () => near(pageOf('P00'), `\`${c}\``));
expect(
  components.length === K.length,
  'P00 的产品目录有读不出命令的行',
  () => near(pageOf('P00'), ...K.filter(k => !components.some(c => c[0] === k)).map(k => `| ${k} |`)),
  '产品目录的每一行写成 | K01 | [名称](链接) | …… | `命令` |',
);
for (const [k, , cs] of components) expect(cs.length, `P00 没有写 ${k} 的命令`, () => near(pageOf('P00'), `| ${k} |`));
for (const c of entries)
  expect(!components.some(([, , cs]) => cs.includes(c)), `命令 ${c} 既是组件的命令，又是公共入口`, () =>
    near(pageOf('P00'), `| \`${c}\` |`),
  );
expect(new Set(entries).size === entries.length, 'P00 的公共入口有重复的命令', () =>
  near(pageOf('P00'), `| \`${entries.find((c, i) => entries.indexOf(c) !== i)}\` |`),
);
const sectionAt = v => {
  const [k, c] = v.split(' ');
  const x = sections.find(s => s[0] === k);
  if (!x) return '';
  const from = read(x[2]).indexOf(x[1]);
  const i = x[1].indexOf(`[${c}]`);
  return at(x[2], from + Math.max(i, 0));
};
// A product page and the solution chapters name the same controls for a product
about('改 P01–P06 的组件小节，再运行 node handbook/site/build/sync.mjs；章节中的表不要手工改');
const idsIn = s => [...s.matchAll(/(?<![A-Z-])[A-Z]{3}-\d{2}/g)].map(m => m[0]);
const fromPages = sections.flatMap(([k, s]) =>
  idsIn((s.match(/^\| (?:完全|部分)做到的控制 \|.*$/gm) ?? []).join('\n').replace(/\]\([^)]+\)/g, '')).map(
    c => `${k} ${c}`,
  ),
);
const fromChapters = chapters.flatMap(p =>
  [
    ...(read(p).match(/^### 4\.\d+ 落实控制的产品\n[\s\S]*?(?=^## )/m)?.[0] ?? '').matchAll(/^\| \[(K\d\d) .*$/gm),
  ].flatMap(m => idsIn(m[0]).map(c => `${m[1]} ${c}`)),
);
same(fromPages, fromChapters, '产品页与方案章节的"落实控制的产品"', sectionAt);
// Every control under 完全做到的控制 names the tests that fail when the function is taken out:
// products/tests/claims.json, component → control → ["packages/<tool>/tests/file.py::test_name", …]
about(
  '在 products/tests/claims.json 的这个组件和控制下写"从 products/ 算起的路径::测试名"。没有去掉功能就会失败的测试时，把控制移到"部分做到的控制"',
);
const GUARDS = join(ROOT, 'products/tests/claims.json');
const guards = JSON.parse(read(GUARDS));
const guardAt = (k, c) => {
  const s = read(GUARDS);
  return at(GUARDS, Math.max(s.indexOf(`"${c}"`, s.indexOf(`"${k}"`)), 0));
};
same(
  sections.flatMap(([k, s]) =>
    idsIn((s.match(/^\| 完全做到的控制 \|.*$/m)?.[0] ?? '').replace(/\]\([^)]+\)/g, '')).map(c => `${k} ${c}`),
  ),
  Object.entries(guards).flatMap(([k, cs]) => Object.keys(cs).map(c => `${k} ${c}`)),
  '产品页的"完全做到的控制"与守卫测试的登记（products/tests/claims.json）',
  sectionAt,
);
for (const [k, cs] of Object.entries(guards))
  for (const [c, tests] of Object.entries(cs)) {
    expect(tests.length, `${k} ${c} 没有点名守卫测试（products/tests/claims.json）`, () => guardAt(k, c));
    for (const t of tests) {
      const [file, name] = t.split('::');
      const p = join(TOOLS, file);
      expect(
        existsSync(p) && new RegExp(`^(?:async )?def ${name}\\(`, 'm').test(read(p)),
        `${k} ${c} 的守卫测试不存在：${t}`,
        () => near(join(ROOT, 'products/tests/claims.json'), t),
      );
    }
  }

// Use cases: chapter 15 and the detection rules
about(
  '检测用例成对添加：第 15 章 5.3 节的表和 products/packages/incident-response/src/incident_response/resources/event_detection_rules.yaml 各一处',
);
same(
  UC,
  [
    ...read(
      join(ROOT, 'products/packages/incident-response/src/incident_response/resources/event_detection_rules.yaml'),
    ).matchAll(/\bid: (UC-\d{2})/g),
  ].map(m => m[1]),
  '第 15 章与检测规则',
  v =>
    UC.includes(v)
      ? near(pageOf('15'), `| ${v} |`)
      : near(
          join(ROOT, 'products/packages/incident-response/src/incident_response/resources/event_detection_rules.yaml'),
          `id: ${v}`,
        ),
);
