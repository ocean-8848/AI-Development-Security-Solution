import { writeFileSync } from 'node:fs';
import { at, text, put, add, swap, line, CODE, C15, P06, C05, FILES, REQUIRED } from '../workspace.mjs';

export default [
  [
    '不完整的用例名单说明 DET-10',
    () => swap(C15, '（阶段性名单，不代表 DET-10 符合）', '（DET-10）'),
    /15-monitoring.*名单与 5\.3 节的必选用例不同：缺少 UC-02/,
  ],
  [
    '产品页写不完整的名单',
    () => add(P06, '\nUC-01 至 UC-17 满足 DET-10。\n'),
    /P06-.*缺少 UC-18、UC-19、UC-20、UC-21 多出 UC-08/,
  ],
  [
    '必选用例改变后，完整的名单也要改',
    () => {
      add(P06, `\n${REQUIRED()}满足 DET-10。\n`);
      swap(C15, line(C15, '| UC-20 |'), line(C15, '| UC-20 |').replace('| 必选 |', '| 可选 |'));
    },
    /P06-.*多出 UC-20/,
  ],
  [
    '完整的名单和阶段性名单可以写',
    () => {
      add(P06, `\n${REQUIRED()}满足 DET-10。\n\n先上线 UC-01（阶段性名单，不代表 DET-10 符合）。\n`);
    },
    null,
  ],
  ['代码的识别清单少一种文件', () => swap(FILES, '".cursorrules", ', ''), /规则文件: \.cursorrules 只在左侧/],
  [
    '第 05 章的识别清单少一种文件',
    () => swap(C05, '`.cursorrules`、', ''),
    /规则文件: \.cursorrules 只在右侧/,
    { sync: true },
  ],
  [
    '文件归入了不同的类别',
    () => {
      swap(C05, '、`.mcp.json` |', ' |');
      swap(C05, '| 说明文件 | `README`', '| 说明文件 | `.mcp.json`、`README`');
    },
    /Agent 配置: \.mcp\.json 只在右侧[\s\S]*说明文件: \.mcp\.json 只在左侧/,
  ],
  ['表中少一个类别', () => swap(C05, line(C05, '| 说明文件 |'), ''), /第 05 章 1\.2 节的表没有"说明文件"一行/],
  ...['component_trust/component_scan', 'development_review/change_checks', 'coding_agent_hooks/client_events'].map(
    m => [
      `${m} 不用共用的清单`,
      () => writeFileSync(at(CODE(`${m}.py`)), text(CODE(`${m}.py`)).replaceAll('instruction_files', 'own_files')),
      `${m}.py 没有使用共用的识别清单`,
    ],
  ),
  [
    '读不到必选用例',
    () => put(C15, text(C15).replaceAll('| 必选 |', '| 一定要 |')),
    '第 15 章 5.3 节的表中读不到必选用例',
    { raw: true },
  ],
  [
    '共用的清单多一个类别',
    () => put(FILES, JSON.stringify({ ...JSON.parse(text(FILES)), other: ['x.md'] })),
    '检查与 instruction_files.json 的类别: other 只在右侧',
    { raw: true },
  ],
  [
    '两边同时增加一种文件',
    () => {
      swap(C05, '`.cursorrules`、', '`.cursorrules`、`.newrules`、');
      swap(FILES, '".cursorrules", ', '".cursorrules", ".newrules", ');
    },
    null,
  ],
];
