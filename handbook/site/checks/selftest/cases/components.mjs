import {
  text,
  put,
  add,
  swap,
  drop,
  line,
  HOME,
  P00,
  PACKAGE,
  PYPROJECT,
  ALL,
  LABEL_PAGE,
  PEOPLE,
  PHISH,
  REVIEW,
  CONFIG,
  GATE,
  H,
  everyPage,
  P01,
  GUARDS,
} from '../workspace.mjs';

export default [
  ['正确的 ./ 和 ../ 路径', () => add(HOME, '\n`./docs/WRITING-GUIDE.md` `../products/README.md` `../docs/`\n'), null],
  ...[
    [`${GATE} shared-mcp`, 'tool_gateway/cli.py'],
    [`${CONFIG} client-access`, 'configuration_checks/cli.py'],
  ].map(([c, f]) => [
    `P00 漏了 ${c}`,
    () => swap(P00, `、\`${c}\``, ''),
    `命令 ${c} 已在 ${f} 中登记，但 P00 第 3 节没有写`,
    { sync: true },
  ]),
  [
    'P00 漏了公共入口',
    () => swap(P00, line(P00, `| \`${PEOPLE}\` |`), ''),
    `命令 ${PEOPLE} 已在 reviewer_directory/cli.py 中登记`,
    { sync: true },
  ],
  [
    '代码增加了命令',
    () => swap(PACKAGE + 'cli.py', 'COMMANDS = {\n', 'COMMANDS = {\n    "newcmd": ("labels", "K19 样例"),\n'),
    '命令 content-labeling newcmd 已在 content_labeling/cli.py 中登记',
  ],
  [
    'P00 写了没有的命令',
    () => swap(P00, `、\`${GATE} shared-mcp\``, `、\`${GATE} shared-mcp\`、\`${GATE} gone\``),
    `写了命令 ${GATE} gone，但没有工具登记它`,
    { sync: true },
  ],
  [
    '命令表有读不出的一行',
    () => swap(PACKAGE + 'cli.py', '"": ("labels", "K19 AI 生成内容标识"),', '"": LABEL,'),
    '读不出命令表：content_labeling/cli.py 的 COMMANDS："": LABEL,',
  ],
  [
    '命令表写错了模块',
    () => swap(PACKAGE + 'cli.py', '("labels"', '("api"'),
    '命令表与代码不一致：content_labeling/cli.py 的 COMMANDS 写明 content-labeling 在 content_labeling/api.py 中，但那里没有 arguments()',
  ],
  [
    '有命令的模块没有写进命令表',
    () => put(PACKAGE + 'orphan.py', '"""K99 样例"""\n\n\ndef arguments(p) -> None:\n    pass\n'),
    /命令表与代码不一致：content_labeling\/orphan\.py 有 arguments\(\)，但没有 cli\.py 的 COMMANDS 写它/,
  ],
  [
    '从别处导入 arguments 的模块没有写进命令表',
    () => put(PACKAGE + 'orphan.py', '"""K99 样例"""\nfrom .labels import arguments  # noqa: F401\n'),
    /命令表与代码不一致：content_labeling\/orphan\.py 有 arguments\(\)/,
  ],
  [
    '命令表把一个命令写了两次',
    () => swap(PACKAGE + 'cli.py', 'COMMANDS = {\n', 'COMMANDS = {\n    "": ("api", "K19 重复"),\n'),
    '命令表与代码不一致：content_labeling/cli.py 的 COMMANDS 把 content-labeling 写了两次',
  ],
  [
    '工具没有写进 pyproject.toml 的入口',
    () => swap(PYPROJECT, 'content-labeling = "content_labeling.cli:main"\n', ''),
    'content_labeling/cli.py 没有对应的入口',
  ],
  [
    '入口指向不存在的模块',
    () =>
      swap(
        PYPROJECT,
        'content-labeling = "content_labeling.cli:main"\n',
        'content-labeling = "content_labeling.cli:main"\ngone-tool = "gone_tool.cli:main"\n',
      ),
    '入口 gone-tool 指向不存在的 gone_tool.cli',
  ],
  [
    '工具的包没有装进发行包',
    () => swap(PYPROJECT, 'packages = ["src/content_labeling"]', 'packages = ["src/content_label"]'),
    'content_labeling 没有写进 packages/content-labeling/pyproject.toml 的 packages',
  ],
  [
    '一次装齐时漏了一个工具',
    () => swap(ALL, '"content-labeling"', '"content-protection"'),
    'content-labeling 没有写进 products/pyproject.toml 的 dependencies',
  ],
  ['工具没有命令表', () => drop(PACKAGE + 'cli.py'), 'content-labeling 没有 content_labeling/cli.py，它没有命令'],
  // The two sets of commands stay equal in these cases: only the comparison row by row finds them
  [
    '两个组件共用的命令，P00 的一行漏了它',
    () => swap(P00, `| \`${CONFIG} baseline\`、\`${REVIEW} coding-standard\` |`, `| \`${REVIEW} coding-standard\` |`),
    `命令 ${CONFIG} baseline 在 P00 中属于 K30，在 configuration_checks/cli.py 中属于 K13、K30`,
    { sync: true },
  ],
  [
    '命令写到了 P00 的另一个组件',
    () => {
      swap(P00, '| `content-labeling` |', `| \`${PHISH}\` |`);
      swap(P00, line(P00, '| K21 |'), line(P00, '| K21 |').replace(`\`${PHISH}\``, '`content-labeling`'));
    },
    '命令 content-labeling 在 P00 中属于 K21，在 content_labeling/cli.py 中属于 K19',
    { sync: true },
  ],
  [
    '命令的说明和模块的第一行写了不同的组件',
    () => swap(PACKAGE + 'labels.py', '"""K19 ', '"""K18 '),
    'content_labeling/cli.py 写明 content-labeling 属于 K19，但 content_labeling/labels.py 的第一行没有写 K19',
    { raw: true },
  ],
  [
    '工具说明中的命令表过期时 sync 重新生成',
    () => swap(LABEL_PAGE, '| `content-labeling` | ', '| `content-labeling` | 改'),
    null,
    { sync: true },
  ],
  [
    'P00 的产品没有写进其他页面',
    () => {
      put(PACKAGE + 'extra.py', '\"\"\"K99 a component\"\"\"\n');
      const l = line(P00, '| K32 |');
      swap(
        P00,
        l,
        `${l}| K99 | [样例](P01-governance-people.md#k01) | 样例 | 治理 | 没有 |\n| K98 | 样例 | 样例 | 治理 | 没有 |\n`,
      );
    },
    [
      '产品目录与产品页: K99 只在左侧',
      '产品目录与第 19 章矩阵: K99 只在左侧',
      '产品目录与 P09: K99 只在左侧',
      'P09 第 5 节没有说明 K99',
      '产品目录与调研报告: K99 只在左侧',
      '写 34 个组件，实际 36',
      'P00 的产品目录有读不出命令的行',
      'P00 没有写 K99 的命令',
    ],
    { raw: true },
  ],
  [
    '公共入口又写了组件的命令',
    () => {
      const l = line(P00, `| \`${PEOPLE}\` |`);
      swap(P00, l, `${l}${l}| \`content-labeling\` | 样例 |\n`);
    },
    ['命令 content-labeling 既是组件的命令，又是公共入口', 'P00 的公共入口有重复的命令'],
    { raw: true },
  ],
  [
    '产品页的声明没有写进章节',
    () =>
      swap(
        P01,
        '| 部分做到的控制 | [GOV-',
        '| 部分做到的控制 | [GOV-13](../../solution/governance/02-ai-governance.md)：样例<br>[GOV-',
      ),
    /产品页与方案章节的"落实控制的产品": K\d\d GOV-13 只在左侧/,
    { raw: true },
  ],
  [
    '完全做到的控制没有登记守卫测试',
    () => {
      const f = GUARDS;
      const all = JSON.parse(text(f));
      delete all.K01['GOV-01'];
      put(f, JSON.stringify(all));
    },
    /守卫测试的登记（products\/tests\/claims\.json）: K01 GOV-01 只在左侧/,
  ],
  [
    '登记了产品页没有声明的控制',
    () => {
      const f = GUARDS;
      const all = JSON.parse(text(f));
      all.K01['GOV-99'] = all.K01['GOV-01'];
      put(f, JSON.stringify(all));
    },
    /守卫测试的登记（products\/tests\/claims\.json）: K01 GOV-99 只在右侧/,
  ],
  [
    '登记了控制，但没有点名测试',
    () => {
      const f = GUARDS;
      const all = JSON.parse(text(f));
      all.K01['GOV-01'] = [];
      put(f, JSON.stringify(all));
    },
    /K01 GOV-01 没有点名守卫测试/,
  ],
  [
    '守卫测试改了名字',
    () =>
      swap(
        'products/packages/ai-asset-registry/tests/test_claim_guards.py',
        'def test_gov01_every_kind_of_asset_is_in_the_inventory(',
        'def test_next_review(',
      ),
    /K01 GOV-01 的守卫测试不存在：packages\/ai-asset-registry\/tests\/test_claim_guards\.py::test_gov01/,
  ],
  [
    '检测规则少一个用例',
    () =>
      swap(
        'products/packages/incident-response/src/incident_response/resources/event_detection_rules.yaml',
        'id: UC-01,',
        'id: UC-00,',
      ),
    '第 15 章与检测规则: UC-01 只在左侧',
    { raw: true },
  ],
  [
    '网页的说明写旧的组件总数',
    () => swap(H + 'render/shell-head.html', `${text(P00).match(/^\| K\d\d \|/gm).length} 个组件`, '32 个组件'),
    /shell-head\.html 写 32 个组件，实际/,
  ],
  [
    '没有页面写组件总数',
    () => {
      everyPage(/\d\d 个(组件|产品)/g, '全部$1');
      put(H + 'render/shell-head.html', text(H + 'render/shell-head.html').replace(/\d\d 个组件/, '全部组件'));
    },
    '写"NN 个组件"或"NN 个产品"的位置：只读到 0 项',
    { raw: true },
  ],
];
