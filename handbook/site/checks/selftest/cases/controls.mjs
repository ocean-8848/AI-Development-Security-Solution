import { text, put, add, swap, line, row, C05, C12, C01, C11, C06, C08, C17, DEFINE, edit } from '../workspace.mjs';

export default [
  // One mistake may break several rules. Every text in the list is a rule that this case needs
  [
    '同一条控制定义两次',
    () => add(C06, DEFINE('DEV-01')),
    'DEV-01 重复定义：handbook/content/solution/scenarios/06-ai-applications-rag.md',
    { raw: true },
  ],
  ['停用的编号重新使用', () => add(C05, DEFINE('DEV-18')), 'DEV-18 已经停用，不能再定义', { raw: true }],
  [
    '停用的编号由不存在的控制代替',
    () => swap(C08, '（由 PDL-22 代替）', '（由 PDL-99 代替）'),
    'BIZ-16 由不存在的 PDL-99 代替',
    { raw: true },
  ],
  [
    '新控制没有写进清单和分层',
    () => add(C08, DEFINE('BIZ-99')),
    [
      'BIZ 编号不连续',
      '控制定义与第 17 章清单: BIZ-99 只在左侧',
      '控制 BIZ-99 没有归入任何主题',
      'BIZ 总数 15，实际 16',
      '第 01 章写 324 条控制，实际 325',
    ],
    { raw: true },
  ],
  [
    '同一个风险编号有两种含义',
    () => {
      const row = text(C06).match(/^\| ((?:[A-Z]{2,3}-)+R?\d{1,2}) \|/m)[0];
      add(C08, `\n${row} 另一种风险 | x |\n`);
    },
    /在 handbook\/content\/solution\/scenarios\/08-ai-business-decisions\.md 和 handbook\/content\/solution\/scenarios\/06-ai-applications-rag\.md 中含义不同/,
    { raw: true },
  ],
  [
    '第 17 章的强度和统计不同',
    () => {
      edit(C17, '- [ ] **DEV-02**', '（必须）', '（应该）');
      swap(C17, line(C17, '| [16 人员与意识]'), '');
      edit(C17, '| [02 AI 安全治理]', '| 4 | 4 | 3 | 2 | 12 |', '| 5 | 4 | 3 | 2 | 11 |');
    },
    [
      'DEV-02 强度不一致：必须 / 应该',
      '第 17 章统计表有 16 行，前缀有 17 个',
      'GOV 四类之和不等于总数',
      'GOV "必须"数量不一致',
      '与各行之和',
    ],
    { raw: true },
  ],
  [
    '定义行先写证据后写理由',
    () => {
      const l = line(C11, '- **SCM-01**');
      const [, a, why, proof] = l.match(/^(.*?)理由：(.*?)证据：(.*)\n$/);
      swap(C11, l, `${a}证据：${proof}理由：${why}\n`);
    },
    [
      /SCM-01 的定义行不合格式："证据："写在了"理由："之前\n    位置：handbook\/content\/solution\/security-domains\/11-ai-supply-chain\.md:\d+/,
      'sync.mjs 不能派生：',
    ],
    { raw: true },
  ],
  [
    '定义行没有理由',
    () => {
      const l = line(C12, '- **OUT-06**');
      swap(C12, l, l.replace(/理由：.*?(?=证据：)/, ''));
    },
    'OUT-06 的定义行不合格式：没有写"理由："',
    { raw: true },
  ],
  [
    '定义行写了两次证据',
    () => {
      const l = line(C12, '- **OUT-06**');
      swap(C12, l, l.replace('理由：', '证据：记录。理由：'));
    },
    'OUT-06 的定义行不合格式："证据："写了 2 次',
    { raw: true },
  ],
  [
    '定义行没有要求',
    () => {
      const l = line(C12, '- **OUT-06**');
      swap(C12, l, l.replace(/）.*?理由：/, '）理由：'));
    },
    'OUT-06 的定义行不合格式：要求是空的',
    { raw: true },
  ],
  [
    '定义行的强度和编号',
    () => {
      edit(C12, '- **OUT-06**', '（必须）', '（建议）');
      add(C12, '\n**OUTX-07**（必须）做一件事。理由：样例。证据：样例。\n');
    },
    ['OUT-06 的定义行不合格式：编号后面要紧接（必须）或（应该）', 'OUTX-07 的定义行不合格式：编号要写成三个大写字母'],
    { raw: true },
  ],
  [
    '停用编号的写法',
    () => swap(C08, '> 停用的编号：BIZ-16（由 PDL-22 代替）。', '> 停用的编号：BIZ-16，由 PDL-22 代替。'),
    '08-ai-business-decisions.md 的停用编号读不出来',
    { raw: true },
  ],
  [
    '第 01 章不再写控制总数',
    () => put(C01, text(C01).replace(/\d{3} 条控制/g, '全部控制')),
    '中"NNN 条控制"的总数：只读到 0 项',
    { raw: true },
  ],
];
