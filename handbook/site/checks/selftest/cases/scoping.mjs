import { text, put, swap, line, SCOPING, T01, C18, SAME_LEVEL, edit } from '../workspace.mjs';

export default [
  [
    '定级工具和 K24、K01 不同',
    () =>
      put(
        'products/tests/scoping_samples.json',
        text('products/tests/scoping_samples.json').replace(
          '"name": "内部业务流程", "level": "S2"',
          '"name": "内部业务流程", "level": "S1"',
        ),
      ),
    /样本"内部业务流程"定为 S2，K24 和 K01 是 S1/,
  ],
  [
    'AGT-17 只看 Agent 之间的通信',
    () =>
      swap(
        SCOPING,
        "combined:['多个工具或 Agent 共同完成的任务','AGT-17']",
        "combined:['多个工具或 Agent 共同完成的任务','AGT-06']",
      ),
    /单 Agent 多工具的组合任务没有选出 AGT-17/,
  ],
  [
    '两个事实中后一个覆盖前一个',
    () => swap(SCOPING, 'if (!old || rank[value] > rank[old.value])', 'if (true)'),
    /单 Agent 多工具的组合任务没有选出 AGT-17/,
  ],
  [
    '单工具的独立任务也选出 AGT-17',
    () =>
      swap(
        SCOPING,
        "if (p==='AGT' && !f.scen",
        "if (id==='AGT-17') status='条件命中';\n      else if (p==='AGT' && !f.scen",
      ),
    /单工具的独立任务误选了 AGT-17/,
  ],
  [
    'S1 不要求技术事实触发的控制',
    () => swap(SCOPING, "base || (must && cond && cond.value!=='no') || (lv>=2", 'base || (lv>=2'),
    /S1 \+ 本地 stdio MCP没有选出 AGT-18/,
  ],
  ['条件中少了 AGT-18', () => swap(SCOPING, "'AGT-04 AGT-18'", "'AGT-04'"), /S1 \+ 本地 stdio MCP没有选出 AGT-18/],
  [
    '自建 Agent 读取 T4 不要求隔离',
    () => swap(SCOPING, "rule('APP-07'", "if (lv>1) rule('APP-07'"),
    /S1 \+ 读取 T4 的自建 Agent没有选出 APP-07/,
  ],
  ['条件引用不存在的控制', () => swap(SCOPING, "'MDL-04 SCM-07'", "'MDL-04 SCM-97'"), /引用了不存在的控制 SCM-97/],
  [
    '没有依据的否仍然算否',
    () => swap(SCOPING, "else if (noBasis('exposure'))", 'else if (false)'),
    /样本"开放范围没有依据"定为 S1/,
  ],
  ['T01 少问一个技术事实', () => swap(T01, '　- [ ] 写入会话记忆', ''), /定级工具的控制适用条件与 T01 第 14 部分/],
  [
    '定级工具选得太多',
    () => {
      swap(SCOPING, "if (p==='AGT' && !f.scen", 'if (false && !f.scen');
      swap(SCOPING, "    add('DET', '全部场景", "    add('AGT', '样例');\n    add('DET', '全部场景");
      swap(SCOPING, "status='条件不符待核'", "status='待确认'");
    },
    ['只读 RAG 混入 Agent 控制', '样板范围错误：A', '多租户判断错误：no'],
    { raw: true },
  ],
  [
    '定级工具漏选、重复和台账缺项',
    () => {
      swap(SCOPING, "'S2 或 S3',lv>=2?'yes':'no')", "'S2 或 S3','no')");
      swap(SCOPING, 'return rows.filter(x=>x.active)', 'return rows.concat(rows).filter(x=>x.active)');
      swap(SCOPING, 'return CONTROLS.map(', 'return CONTROLS.slice(1).map(');
      swap(SCOPING, "add('GOV',", 'add("GOV",');
    },
    [
      '模型版本评估范围错误',
      '组合场景漏选或重复',
      '全量台账缺项：A',
      'S1 的全量审计底稿有 323 条，应该是 324 条',
      '定级工具从不选出 GOV',
    ],
    { raw: true },
  ],
  [
    '定级样本少一个等级',
    () => put(SAME_LEVEL, text(SAME_LEVEL).replaceAll('"level": "S3"', '"level": "S2"')),
    '定级样本的等级: S3 只在左侧',
    { raw: true },
  ],
  [
    '第 18 章的任务和基线',
    () => {
      edit(C18, '| 完成分角色培训和一次 AI 钓鱼演练 |', 'PPL-01、PPL-02、PPL-08、PPL-09', '培训');
      const l = line(C18, '| GOV-01 |');
      swap(C18, l, `${l}${l}| PDL-18 | 样例 |\n`);
    },
    [
      '第 18 章的任务没有写控制编号',
      '第 18 章的基线表无法读取，或者有重复',
      '基线验收样例与基线不一致',
      '基线控制 PDL-18 不是"必须"',
      '基线控制 PDL-18 没有安排时间',
    ],
    { raw: true },
  ],
  [
    'S1 场景选出基线以外的控制',
    () => swap(SCOPING, '(lv>=2 && (must || lv===3))', '(must || lv===3)'),
    '没有特殊技术的 S1 场景，应该只有基线控制',
    { raw: true },
  ],
  [
    '员工用助手读网页时选出 APP-07',
    () => swap(SCOPING, "f.t4 && f.scen.some(id=>id!=='04')?'yes':'no'", "f.t4?'yes':'no'"),
    '员工用批准的助手读网页，误选了 APP-07',
    { raw: true },
  ],
  [
    '第 18 章第 3 节读不出任务',
    () => swap(C18, '\n## 3. ', '\n### 3. '),
    '第 18 章第 3 节的任务：只读到 0 项',
    { raw: true },
  ],
];
