import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  TOP,
  PERSONAL,
  run,
  git,
  put,
  add,
  swap,
  line,
  MAP,
  HOME,
  row,
  tests,
  intoMap,
  belowMap,
  C02,
} from '../workspace.mjs';

export default [
  ['<服务名>.env', () => put('products/deploy/review.env', ''), /review\.env 属于指定的敏感文件类型/],
  ['<服务名>.env.local', () => put('products/deploy/review.env.local', ''), /review\.env\.local 属于/],
  ...[
    'demo.p12',
    'demo.pfx',
    'demo.jks',
    'demo.keystore',
    'demo.ppk',
    'demo.pem',
    'demo.key',
    'id_rsa',
    'id_ed25519',
    '.env',
  ].map(f => [`${f}`, () => put(`products/deploy/${f}`, ''), `products/deploy/${f} 属于指定的敏感文件类型`]),
  [
    '.gitignore 忽略同样的类型',
    () => {
      const names = [
        'a.env',
        'a.env.local',
        '.env',
        'a.p12',
        'a.pfx',
        'a.jks',
        'a.keystore',
        'a.ppk',
        'a.pem',
        'a.key',
        'id_rsa',
        'id_dsa',
        'id_ecdsa',
        'id_ed25519',
      ];
      const open = names.filter(f => run('git', ['check-ignore', '-q', '--no-index', `products/${f}`]).status !== 0);
      if (open.length) throw new Error(`.gitignore 没有忽略 ${open}`);
    },
    null,
  ],
  [
    '公开模板和公钥可以提交',
    () => {
      put('products/deploy/review.env.example', '');
      put('products/deploy/id_rsa.pub', '');
    },
    null,
  ],
  [
    '已提交的文件被仓库的 .gitignore 忽略',
    () => add('.gitignore', '\nproducts/examples/fleet.json\n'),
    /fleet\.json 已提交，但被 \.gitignore 忽略/,
  ],
  ['.git/info/exclude 不影响结果', () => put('.git/info/exclude', 'products/examples/fleet.json\n'), null],
  [
    '个人的全局忽略文件不影响结果',
    () => {
      writeFileSync(join(TOP, 'ignore'), 'fleet.json\n');
      writeFileSync(PERSONAL, `[core]\n\texcludesFile = ${join(TOP, 'ignore')}\n`);
    },
    null,
  ],
  [
    '目录表的 T04 链接到 T01',
    () =>
      swap(HOME, '](content/templates/T04-financial-review.md)', '](content/templates/T01-ai-system-intake-review.md)'),
    /目录表的 T04 应该链接到 content\/templates\/T04/,
  ],
  [
    '目录表重复写 T04',
    () => {
      const l = line(HOME, '| T04 |');
      swap(HOME, l, l + l);
    },
    /目录表重复写了 T04/,
  ],
  [
    'T04 画在产品组',
    () => {
      const l = line(HOME, '        T04[');
      swap(HOME, l, '');
      swap(HOME, '        D0[', l + '        D0[');
    },
    /T04 在结构图中属于"第二部分 · 安全产品"/,
  ],
  [
    '第 04 章画在第一篇',
    () => {
      const l = line(HOME, '        C04[');
      swap(HOME, l, '');
      swap(HOME, '        C01[', l + '        C01[');
    },
    /04 在结构图中属于"第一篇 · 全景与治理"/,
  ],
  [
    'I01 画在分组中',
    () => {
      const l = line(HOME, '    P2 --> I01[');
      swap(HOME, l, '    P2 --> I01\n');
      swap(HOME, '        C04[', '        I01["行业专项 I01 · 金融与交易 Agent 安全"]\n        C04[');
    },
    /I01 在结构图中属于"第二篇 · 使用场景"/,
  ],
  [
    '第 17 章列在目录表的另一篇',
    () => {
      const l = line(HOME, '| 17 |');
      const k = line(HOME, '| 04 |');
      swap(HOME, l, '');
      swap(HOME, k, k + l);
    },
    /17 在网页导航中属于"第四篇 · 落地与评估"，在目录表中属于"第二篇 · 使用场景"/,
  ],
  [
    '新目录只写在代码块中',
    () => {
      put('extras/x', '');
      belowMap(`\n\`\`\`\n${row('extras/')}\`\`\`\n`);
    },
    /没有说明 extras\//,
  ],
  [
    '新目录只写在注释中',
    () => {
      put('extras/x', '');
      intoMap(`<!-- ${row('extras/').trim()} -->\n`);
    },
    /没有说明 extras\//,
  ],
  [
    '新目录写在另一张表中',
    () => {
      put('extras/x', '');
      belowMap(`\n| 位置 | 甲 | 乙 |\n|---|---|---|\n${row('extras/')}`);
    },
    /要有一张三列的表/,
  ],
  [
    '说明是空的',
    () => {
      put('products/new/x', '');
      intoMap(row('products/new/', '', ''));
    },
    /products\/new\/ 这一行有空的单元格/,
  ],
  [
    '说明只有注释',
    () => {
      put('products/new/x', '');
      intoMap(row('products/new/', '<!-- 用途 -->'));
    },
    /products\/new\/ 这一行有空的单元格/,
  ],
  ['表中的目录不在仓库中', () => intoMap(row('products/gone/')), /写了 products\/gone\/，但 Git 中没有它/],
  [
    '表中的目录只在本机',
    () => {
      put('products/local/x', '');
      intoMap(row('products/local/'));
    },
    /写了 products\/local\/，但 Git 中没有它/,
    { untracked: true },
  ],
  ['重复的行', () => intoMap(tests()), /重复写了 products\/tests\//],
  ['少一行', () => swap(MAP, tests(), ''), /没有说明 products\/tests\//],
  [
    '没有空格的表格',
    () => {
      const l = tests();
      swap(MAP, l, l.replace(/ *\| */g, '|'));
    },
    null,
  ],
  ['别的页面的例外', () => add(MAP, '\n`docs/safety.md`\n'), /README\.md 写了不存在的路径 docs\/safety\.md/],
  [
    '不存在的 CI 文件',
    () => add(MAP, '\n`.github/workflows/wrong.yml`\n'),
    /不存在的路径 \.github\/workflows\/wrong\.yml/,
  ],
  [
    '新的一级目录中不存在的文件',
    () => {
      put('extras/x', '');
      intoMap(row('extras/'));
      add(MAP, '\n`extras/y`\n');
    },
    /不存在的路径 extras\/y/,
  ],
  [
    '不存在的 ./ 路径',
    () => add(HOME, '\n`./docs/WRONG.md`\n'),
    /handbook\/README\.md 写了不存在的路径 \.\/docs\/WRONG\.md/,
  ],
  [
    '从根目录算才存在的 ./ 路径',
    () => add(HOME, '\n`./handbook/README.md`\n'),
    /handbook\/README\.md 写了不存在的路径 \.\/handbook\/README\.md/,
  ],
  [
    '没有用到的例外',
    () => swap('docs/research/notes-company-alibaba.md', 'docs/guides/scan-detection.md', '那个文件'),
    /路径例外没有用到/,
  ],
  [
    '两篇文档只互相引用',
    () => {
      put('docs/a.md', '[B](b.md)\n');
      put('docs/b.md', '[A](a.md)\n');
    },
    /没有写 docs\/a\.md[\s\S]*没有写 docs\/b\.md/,
  ],
  [
    '调研目录中只互相引用',
    () => {
      put('docs/research/a.md', '[B](b.md)\n');
      put('docs/research/b.md', '[A](a.md)\n');
    },
    /没有列出 docs\/research\/a\.md[\s\S]*没有列出 docs\/research\/b\.md/,
  ],
  [
    '只在注释中引用',
    () => {
      put('docs/a.md', 'a\n');
      add(MAP, '\n<!-- [A](docs/a.md) -->\n');
    },
    /没有写 docs\/a\.md/,
  ],
  [
    '调研目录只在注释和代码块中列出',
    () => {
      put('docs/research/a.md', 'a\n');
      add('docs/research/README.md', '\n<!-- [A](a.md) -->\n\n```\n[A](a.md)\n```\n');
    },
    /没有列出 docs\/research\/a\.md/,
  ],
  [
    '只有未跟踪的文件引用',
    () => {
      put('docs/a.md', 'a\n');
      git('add', 'docs/a.md');
      put('scratch.md', '[A](docs/a.md)\n');
    },
    /没有写 docs\/a\.md/,
    { untracked: true },
  ],
  [
    '子目录的 README 没有加入 Git',
    () => {
      put('docs/new/a.md', 'a\n');
      git('add', 'docs/new/a.md');
      put('docs/new/README.md', '[A](a.md)\n');
      intoMap(row('docs/new/'));
    },
    /docs\/new\/README\.md 没有列出 docs\/new\/a\.md/,
    { untracked: true },
  ],
  ...['agent-payments.md', 'axivow.md'].map(f => [
    `调研目录漏了 ${f}`,
    () => swap('docs/research/README.md', line('docs/research/README.md', `| [${f}]`), ''),
    `没有列出 docs/research/${f}`,
  ]),
  [
    '调研快照没有写截止日期',
    () => swap('docs/research/axivow.md', '> 调研快照，截至 2026-12-15，不再更新。\n', ''),
    /axivow\.md 是调研快照：标题下面要写/,
  ],
  [
    '调研快照的日期与目录不同',
    () => swap('docs/research/axivow.md', '截至 2026-12-15，', '截至 2026-12-25，'),
    /文件写 2026-12-25，README\.md 写 2026-12-15/,
  ],
  [
    '持续维护的文件写成快照',
    () =>
      swap(
        'docs/research/components.md',
        '# 组件调研：K01 至 K34\n',
        '# 组件调研：K01 至 K34\n\n> 调研快照，截至 2026-12-07，不再更新。\n',
      ),
    /components\.md 写了快照的截止日期，却列在/,
  ],
  [
    '新的调研文件不说明属于哪一类',
    () => {
      put('docs/research/a.md', '# A\n');
      add('docs/research/README.md', '\n[A](a.md)\n');
    },
    /要把 a\.md 写进"目录（持续维护）"或"调研快照"中的一个/,
  ],
  [
    '目录表的位置和链接',
    () => {
      put('extras/x', '');
      intoMap('| 样例 | 甲 | 乙 |\n| [`extras/`](docs/README.md) | 甲 | 乙 |\n');
    },
    ['有一行没有写位置：样例', '中 extras/ 链接到了 docs/README.md'],
    { raw: true },
  ],
  [
    '目录表和结构图少了页面，多了编号',
    () => {
      const c = line(HOME, '        C04[');
      swap(HOME, c, c + c);
      swap(HOME, line(HOME, '        T04['), '');
      const l = line(HOME, '| T04 |');
      swap(HOME, l, l.replace('| T04 |', '| T09 |'));
    },
    [
      '的结构图重复画了 04',
      'content/templates/T04-financial-review.md 不在 handbook/README.md 的目录表中',
      'content/templates/T04-financial-review.md 不在 handbook/README.md 的结构图中',
      '的目录表写了 T09，但没有这个文件',
    ],
    { raw: true },
  ],
  [
    '已登记的编号可以写',
    () =>
      add(
        C02,
        '\nTH-03、MR-01、UC-00、ML2、SEV1、CWE-89、UTF-16、GPT-5.2、SHA-256、CVE-2026-12345、GHSA-64mg-x7c3-hgj7。\n',
      ),
    null,
  ],
];
