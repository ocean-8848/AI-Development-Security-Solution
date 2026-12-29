import { swap, line, SCOPING, T01, C19 } from '../workspace.mjs';

export default [
  ['样板 A 没有业务验收附件', () => swap(C19, line(C19, '| A-T5 '), ''), /样板 A：没有独立的业务验收附件/],
  [
    '只在正文提到业务验收',
    () => {
      swap(C19, line(C19, '| B-T5 '), '');
      swap(C19, '**决定 B-D，D6**。', '业务验收已经完成。\n\n**决定 B-D，D6**。');
    },
    /样板 B：没有独立的业务验收附件/,
  ],
  [
    '业务验收的列与 T01 不同',
    () => swap(T01, '| 现有流程 | 预期改善 | 不可接受的损失 |', '| 现有流程 | 预期改善 | 最大损失 |'),
    /业务验收表的列与 T01 第 1\.1 部分不同/,
  ],
  [
    '业务验收不通过仍然批准',
    () => swap(C19, '委员会主席签署拒绝。', '委员会主席批准上线。'),
    /C-T4 不通过，决定却不是拒绝/,
  ],
  [
    '未验证写成没有期限的批准',
    () => swap(C19, '所以只批准到 D36，不批准推广', '仍然批准推广'),
    /A-T5 未验证，决定要写成有期限和退出条件的试点/,
  ],
  [
    '没有数字却写通过',
    () =>
      swap(
        C19,
        '未验证：D6 时还没有试点数据 | 用时没有减少，或返工率高于试点前；最迟 D36 判定 | 研发主管 | 未验证 |',
        '安全测试全部通过 | 用时没有减少 | 研发主管 | 通过 |',
      ),
    /A-T5 写了通过，但实测结果没有数字/,
  ],
  [
    '矩阵把 K07 写成无条件必需',
    () => swap(C19, '○ Agent 与自动化、R2 或更高操作', '●'),
    /样板 B（只读问答）不应该需要 K07/,
  ],
  [
    '矩阵把 K27 写成无条件必需',
    () => swap(C19, line(C19, '| K27 '), '| K27 工作流编排审计 | ○ 工作流编排平台 |  | ● | ○ 工作流编排平台 |  |\n'),
    /样板 B（只读问答）不应该需要 K27/,
  ],
  [
    '矩阵的条件不是工具中的名称',
    () => swap(C19, '○ Agent 与自动化、R2 或更高操作', '○ Agent 与自动化、比较重要时'),
    /条件"比较重要时"不是定级工具中的名称/,
  ],
  [
    '矩阵漏掉 Agent 需要的 K07',
    () => swap(C19, '○ Agent 与自动化、R2 或更高操作', ''),
    /样板 C（Agent 发信）应该需要 K07/,
  ],
  ['T01 少一个触发条件', () => swap(T01, line(T01, '| 欧盟市场 |'), ''), /T01 第 4\.1 部分: 欧盟市场 CMP-07 只在左侧/],
  [
    'T01 没有待确认',
    () =>
      swap(
        T01,
        '| 数据出境 | 包括调用境外模型 API | ☐ 是　☐ 否　☐ 待确认 |',
        '| 数据出境 | 包括调用境外模型 API | ☐ 是　☐ 否 |',
      ),
    /"数据出境"没有是、否、待确认三个选项/,
  ],
  [
    '数据出境没有选出 CMP-06',
    () =>
      swap(SCOPING, "for (const [key,[label,ids]] of Object.entries(duties)) rule(ids,label,f[key] || 'unknown');", ''),
    /S1 \+ 数据出境没有选出 CMP-06 和 CMP-02/,
  ],
  [
    '待确认被当作否',
    () =>
      swap(
        SCOPING,
        "Object.entries(duties)) rule(ids,label,f[key] || 'unknown');",
        "Object.entries(duties)) rule(ids,label,f[key]==='yes' ? 'yes' : 'no');",
      ),
    /数据出境待确认时，CMP-06 显示/,
  ],
  [
    '义务判定只看 S 等级',
    () => swap(SCOPING, "open.length || lv>=2?'yes':'no'", "lv>=2?'yes':'no'"),
    /待确认时，没有要求义务判定（CMP-02）/,
  ],
  [
    '签字不区分判定和准入',
    () => swap(T01, '### 17.2 最终准入签字', '最终准入签字'),
    /没有分开"参与义务判定"和"最终准入签字"/,
  ],
  [
    '定级工具少一个触发条件',
    () => {
      const l = line(SCOPING, '    eu:');
      swap(SCOPING, l, '');
    },
    ['定级工具的合规触发条件应该有五项', '定级工具的合规触发条件与第 03 章 6.1 节: 欧盟市场 只在右侧'],
    { raw: true },
  ],
  [
    'S1 样本不再是 S1',
    () =>
      swap(SCOPING, "S1:{...common, scen:['04'], data:[2], maxD:2}", "S1:{...common, scen:['04'], data:[3], maxD:3}"),
    '定级工具的 S1 样本或内部 S2 样本等级不对',
    { raw: true },
  ],
  [
    '答"否"的触发条件仍然选出控制',
    () =>
      swap(
        SCOPING,
        "Object.entries(duties)) rule(ids,label,f[key] || 'unknown');",
        "Object.entries(duties)) rule(ids,label,f[key]==='no' ? 'yes' : 'unknown');",
      ),
    /五项都答"否"时，仍然要求 CMP-06/,
    { raw: true },
  ],
  [
    '五项都答"否"时仍然要求专项证明',
    () => swap(SCOPING, "open.length || lv>=2?'yes':'no'", "'yes'"),
    '应该只保留判定记录，不要求专项证明',
    { raw: true },
  ],
  [
    '任务单列出全部控制',
    () => swap(SCOPING, "if (x.active && x.status!=='待确认'", "if (x.status!=='待确认'"),
    [/S1 的任务单有 \d+ 行/, 'S1 的任务单出现无关的控制 AGT-', '新增一条无关控制后，S1 的任务单行数变了'],
  ],
  [
    '任务单丢掉待确认的事实',
    () =>
      swap(
        SCOPING,
        "if ((f[k] || 'unknown')==='unknown') out.push({kind:'待确认'",
        "if (false) out.push({kind:'待确认'",
      ),
    /任务单没有列出待确认的/,
  ],
  [
    '企业共用基线不再列出',
    () =>
      swap(
        SCOPING,
        "rows.filter(x => x.group==='甲' && !PER_SCENARIO[x.id])",
        "rows.filter(x => x.group==='甲' && x.id==='GOV-05')",
      ),
    /S1 的(候选控制|任务单)/,
  ],
  [
    '任务单和共用基线都不列本场景的登记',
    () => swap(SCOPING, '&& !shared.includes(x))', "&& x.group!=='甲')"),
    'S1 的候选控制 GOV-01 既不在任务单中，也不在共用基线引用中',
    { raw: true },
  ],
  [
    '共用基线引用列出其他控制',
    () =>
      swap(SCOPING, "rows.filter(x => x.group==='甲' && !PER_SCENARIO[x.id])", 'rows.filter(x => !PER_SCENARIO[x.id])'),
    /共用基线引用中的 \S+ 不是基线控制/,
    { raw: true },
  ],
  [
    '第 19 章少一个样板',
    () => swap(C19, '\n#### C · ', '\n#### 丙 · '),
    '定级工具的样板与第 19 章的样板: C 只在左侧',
    { raw: true },
  ],
  [
    '正例 样板 A 补上实测数字后写通过',
    () => {
      swap(C19, '未验证：D6 时还没有试点数据', 'D36 测得中位用时 4 小时，返工率没有上升');
      swap(C19, '研发主管 | 未验证 |', '研发主管 | 通过 |');
    },
    null,
    { sync: true },
  ],
  [
    '正例 一种能力只加一个工具中的条件',
    () => swap(C19, '○ Agent 与自动化、R2 或更高操作', '○ Agent 与自动化、R2 或更高操作、远程 MCP 服务'),
    null,
    { sync: true },
  ],
  [
    '正例 改写触发条件的说明',
    () => swap(T01, '| 数据出境 | 包括调用境外模型 API |', '| 数据出境 | 包括使用境外的模型 API |'),
    null,
  ],
  ['正例 改写任务单的证据说明', () => swap(SCOPING, "'资产登记号'", "'资产清单中的编号'"), null],
];
