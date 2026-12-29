import { text, put, add, swap, drop, line, HOME, P00, PYPROJECT, CODE, LABEL_PAGE, GATE, C15, P06, FINANCE, SCOPING, C18, H, C06 } from '../workspace.mjs';

export default [
  [
    '新章节不在网页导航中',
    () => put('handbook/content/solution/30-new.md', '# 30 新章节\n'),
    /30-new\.md 不在 NAV 中/,
    { build: /不在 NAV 中/ },
  ],
  [
    'products/README.md 的命令表过期',
    () => swap(P00, `、\`${GATE} shared-mcp\``, ''),
    /products\/README\.md 的派生内容过期/,
  ],
  ['工具表过期', () => swap(PYPROJECT, 'core-task = "', 'core-task = "先'), /products\/README\.md 的派生内容过期/],
  [
    '工具说明中的命令表过期',
    () => swap(LABEL_PAGE, '| `content-labeling` | ', '| `content-labeling` | 改'),
    /content-labeling\/README\.md 的派生内容过期/,
  ],
  [
    '缺少一个工具的说明',
    () => drop(LABEL_PAGE),
    /缺少 products\/packages\/content-labeling\/README\.md，每个工具要有一页说明/,
  ],
  [
    '工具的说明没有派生内容的标记',
    () => swap(LABEL_PAGE, '<!-- sync:tool -->\n', ''),
    /找不到要更新的位置：content-labeling 的说明/,
  ],
  [
    'catalog 工具用途过期',
    () => swap('catalog/tools.yaml', '关键操作执行前的带外核验', '改过的工具用途'),
    [/products\/README\.md 的派生内容过期/, /cli_catalog\.json 的派生内容过期/],
  ],
  [
    '缺少 CLI 目录时提示派生过期',
    () => drop(CODE('inspection_runtime/cli_catalog.json')),
    /cli_catalog\.json 的派生内容过期/,
    { raw: true },
  ],
  [
    '缺少 CLI 目录时 sync 重新生成',
    () => drop(CODE('inspection_runtime/cli_catalog.json')),
    null,
    { raw: true, sync: true },
  ],
  [
    '组件小节的标题与 catalog 不同',
    () => swap(P06, '</a>K17 Agent 事件止损编排', '</a>K17 止损编排'),
    /P06-detect-respond\.md 的派生内容过期/,
  ],
  [
    'catalog 组件名称过期',
    () => swap('catalog/components.yaml', 'Agent 工具策略网关', '改过的组件名称'),
    /products\/README\.md 的派生内容过期/,
  ],
  ['工具数量过期', () => swap(HOME, '7 个交互工具', '6 个交互工具'), /handbook\/README\.md 的派生内容过期/],
  [
    '网页元数据的工具数量过期',
    () => swap('handbook/site/render/shell-head.html', '7 个交互工具', '6 个交互工具'),
    /shell-head\.html 的派生内容过期/,
  ],
  [
    '标记改变后没有运行 sync',
    () => {
      const l = line(C18, '| IAM-09 | ');
      swap(C18, l, l.replace('| IAM-09 | ', '| IAM-09 | **关键项**。'));
    },
    /17-audit-checklist-maturity\.md/,
  ],
  [
    '写法要看图例才懂',
    () => add(C15, '\n| 甲 | 乙 |\n|---|---|\n| 样例 | 3 / 2 / 1 |\n\n见 DEV-02、03。见 LLM-R99。\n'),
    ['的表格写了"3 / 2 / 1"', '写了"DEV-02、03"：编号要写全', '引用的风险 LLM-R99 没有出现在任何风险表中'],
    { raw: true },
  ],
  [
    '图片和 Mermaid 颜色',
    () => {
      put('handbook/generated/figures/old.svg', '<svg/>');
      add('handbook/generated/figures/ambush.svg', '<!-- x -->');
      put(C06, text(C06).replaceAll('figures/ambush.svg)', 'figures/gone.svg)'));
      add(C15, '\n```mermaid\ngraph TD\n  A --> B\n  style A fill:#123456\n```\n');
    },
    [
      'figures.mjs 与 handbook/generated/figures: old.svg 只在右侧',
      'figures/ambush.svg 不是由 figures.mjs 画的',
      'figures/ambush.svg 没有页面使用',
      '的 Mermaid 图用了不跟随主题的颜色 #123456',
    ],
    { raw: true },
  ],
  [
    '发布的工具链接到没有发布的文件',
    () => swap('handbook/site/build/build.mjs', `.replaceAll('href="index.html"', 'href="../index.html#labs"')`, ''),
    /interactive\/scenario-scoping\.html 的链接 index\.html 没有目标/,
  ],
  [
    '工具链接到没有的位置',
    () => swap('handbook/site/build/build.mjs', '../index.html#labs"\')', '../index.html#tools"\')'),
    /的链接 \.\.\/index\.html#tools 没有目标/,
  ],
  [
    '工具链接到没有的章节',
    () =>
      swap(
        SCOPING,
        '<a href="../content/solution/governance/02-ai-governance.md">',
        '<a href="../content/solution/governance/02-gone.md">',
      ),
    /scenario-scoping\.html 的链接 \.\.\/content\/solution\/governance\/02-gone\.md 没有目标/,
  ],
  [
    '工具引用没有打包的文件',
    () => add(FINANCE, '<img src="assets/x.png">'),
    /financial-review\.html 的链接 assets\/x\.png 没有目标/,
  ],
  [
    '正确的链接',
    () =>
      add(
        FINANCE,
        '<a href="scenario-scoping.html">a</a><a href="../index.html#c07/4">b</a><a href="https://example.com/x">c</a><a href="#x">d</a><!-- <a href="gone.html"> -->',
      ),
    null,
  ],
  [
    '手工改四类的数量',
    () => swap(P00, text(P00).match(/由组织流程落实 \d+ 条/)[0], '由组织流程落实 600 条'),
    /P00-overview\.md 的派生内容过期/,
  ],
  [
    '发布的工具没有任何链接',
    () =>
      swap(
        H + 'build/build.mjs',
        'const inline = html =>\n  html\n',
        "const inline = html =>\n  html\n    .replaceAll('href=', 'data-href=')\n",
      ),
    '在发布的交互工具中没有读到任何链接',
  ],
];
