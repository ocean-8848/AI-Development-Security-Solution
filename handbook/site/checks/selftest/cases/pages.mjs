import { put, drop, LAB, C15, P06, MATRIX, H, RADAR } from '../workspace.mjs';

export default [
  ['没有错误时通过', () => {}, null],
  [
    '两个第 01 章',
    () => put('handbook/content/solution/governance/01-zzz.md', '# 01 备用方案\n'),
    /编号 01 有两个文件/,
    { build: /编号重复/ },
  ],
  [
    '两个 P03',
    () => put('handbook/content/products/P03-zzz.md', '# P03 备用\n'),
    /编号 P03 有两个文件/,
    { build: /编号重复/ },
  ],
  [
    '两个 T04',
    () => put('handbook/content/templates/T04-zzz.md', '# T04 备用\n'),
    /编号 T04 有两个文件/,
    { build: /编号重复/ },
  ],
  [
    '两个 I01',
    () => put('handbook/content/industries/I01-zzz.md', '# I01 备用\n'),
    /编号 I01 有两个文件/,
    { build: /编号重复/ },
  ],
  ['没有编号的章节', () => put('handbook/content/solution/extra.md', '# 备用\n'), /没有以章节的编号开头/],
  ['labs.mjs 写了没有的工具', () => drop(LAB + 'trust-risk-matrix.html'), /trust-risk-matrix/, { build: /ENOENT/ }],
  [
    '删除章节、产品页和数据文件',
    () => {
      drop(C15);
      drop(P06);
      drop(RADAR);
      drop(H + 'build/layers.mjs');
    },
    [
      '缺少 handbook/content/solution/security-domains/15-monitoring-detection-response.md。需要它的是：检测用例和事件等级、handbook/README.md 的目录表',
      '缺少 handbook/content/products/P06-detect-respond.md',
      '缺少 handbook/data/radar/items.json',
      '缺少 handbook/site/build/layers.mjs。需要它的是：handbook/site/',
    ],
    { raw: true },
  ],
  [
    '删除一个交互工具',
    () => drop(MATRIX),
    '缺少 handbook/interactive/trust-risk-matrix.html。需要它的是：labs.mjs 中的"信任 × 风险决策矩阵"',
    { raw: true },
  ],
  [
    '没有安装依赖',
    () => put('node_modules/marked/package.json', '{"name":"marked","main":"gone.js"}'),
    /没有安装 marked\n    怎么改：在 handbook\/site 运行 npm ci/,
    { raw: true },
  ],
  ['数据文件不是 JSON', () => put(RADAR, '{'), /检查没有做完，停在 \w+\.mjs:\d+：/, { raw: true }],
];
