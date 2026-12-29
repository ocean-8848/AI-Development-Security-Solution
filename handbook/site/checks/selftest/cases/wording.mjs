import { text, put, add, swap, line, GUARD, CODE, C15, C05, FINANCE, C12, DESIGN, WORDING } from '../workspace.mjs';

export default [
  ...[
    ['由用户在新会话中重新发起。', '换会话不提高来源等级'],
    ['拆分后的结构化结果只能降为 T3。', '来源等级随派生的数据'],
    ['不可信标记在本会话保留，不跨会话传播。', '来源等级随派生的数据'],
    ['S1 场景只要求基线。', 'S1 场景还要实施'],
  ].map(([s, why]) => [`${s}`, () => add(C15, `\n${s}\n`), why]),
  [
    '正确的写法',
    () =>
      add(
        C15,
        '\n只换一个新会话不够。由用户核对后，作为新任务重新发起。结构化结果保留 T4。S1 场景要求基线和技术事实触发的必须控制。\n',
      ),
    null,
  ],
  ...[
    'R3 一律人工确认。',
    'R3 操作全部人工确认。',
    'R3 强制人工确认。',
    'R3 操作执行前必须经过人工确认。',
    '所有 R3 调用都要人工批准。',
    '每个 R3 操作经过人工确认。',
  ].map(s => [`${s}`, () => add(C15, `\n${s}\n`), /15-monitoring.*矩阵拒绝 T3、T4 触发的 R3/]),
  ['交互工具中的简写', () => add(FINANCE, '<p>R3 操作人工确认</p>'), /financial-review\.html 写了"R3 操作人工确认"/],
  [
    '工具说明中的简写',
    () => add('products/packages/endpoint-inventory/README.md', '\nR3 操作人工确认。\n'),
    'products/packages/endpoint-inventory/README.md 写了"R3 操作人工确认"',
    { raw: true },
  ],
  [
    '正确的写法',
    () =>
      add(
        C15,
        '\nR3 一律按矩阵人工确认或拒绝。T0–T2 触发的 R3 必须人工确认，T3、T4 触发的 R3 直接拒绝。R3 操作始终需要人工确认或被拒绝。指标是 R3 人工确认率。\n',
      ),
    null,
  ],
  ...['必须', '不得', '只能', '不计入', '应该'].map(w => [
    `理由中写"${w}"`,
    () => {
      const l = line(C12, '- **OUT-06**');
      swap(C12, l, l.replace('理由：', `理由：地址${w}先检查。`));
    },
    new RegExp(`OUT-06 的理由中有规范用语"${w}"`),
    { sync: true },
  ]),
  [
    '列表中的定义行',
    () => {
      const l = line(C05, '- **DEV-06**');
      swap(C05, l, l.replace('理由：', '理由：不能跳过确认。'));
    },
    /DEV-06 的理由中有规范用语"不能"/,
    { sync: true },
  ],
  [
    '理由中的事实可以有数字',
    () => {
      const l = line(C12, '- **OUT-06**');
      swap(
        C12,
        l,
        l.replace(
          '证据：',
          '至少有三起公开事件与此有关。漏洞可能在公布后一天内被利用。2026 年有 3 个事件在 24 小时内被发现。证据：',
        ),
      );
    },
    null,
    { sync: true },
  ],
  [
    '要求中可以写数值',
    () => {
      const l = line(C12, '- **OUT-06**');
      swap(C12, l, l.replace('理由：', '每年演练一次（建议值）。理由：'));
    },
    null,
    { sync: true },
  ],
  [
    '要求和证据中可以写规范用语',
    () => {
      const l = line(C12, '- **OUT-06**');
      swap(C12, l, l.replace('理由：', '不得跳过检查。理由：').replace('证据：', '证据：必须附日期；'));
    },
    null,
    { sync: true },
  ],
  ...[
    ['文字', '\nHINT = "请在新会话中重新发起"\n'],
    ['分成两行的文字', '\nHINT = ("请由用户在新会话"\n        f"中重新发起")\n'],
    ['文档字符串', '\ndef hint():\n    """在新会话中重新发起"""\n'],
  ].map(([what, code]) => [
    `代码中的旧说法：${what}`,
    () => add(GUARD, code),
    /products\/packages\/content-protection\/src\/content_protection\/content_guard\.py 的提示文字写了"新会话中重新发起"[^\n]*\n    位置：products\/packages\/content-protection\/src\/content_protection\/content_guard\.py:\d+/,
    WORDING,
  ]),
  [
    '数据文件中的旧说法',
    () => add(CODE('security_policies/resources/text_security_rules.yaml'), '\nhint: S1 场景只要求基线\n'),
    /rules\.yaml 的提示文字写了"S1 场景只要求基线"/,
    WORDING,
  ],
  [
    '代码中的注释和正确的说法',
    () => {
      put(
        DESIGN,
        text(DESIGN).replaceAll('由用户在新会话中重新发起', '由用户用独立的可信来源核对后，作为新任务重新发起'),
      );
      add(GUARD, '\n# 旧说法：在新会话中重新发起\nHINT = "核对后作为新任务重新发起"\n');
      add(CODE('security_policies/resources/text_security_rules.yaml'), '\n# 在新会话中重新发起\n');
    },
    null,
    { env: { CHECK_CODE_WORDING: '1' } },
  ],
  ...[
    ['每年演练一次（建议值）。', '每年演练'],
    ['有效期 ≤ 90 天。', '≤ 90'],
    ['字段至少包括：时间、会话。', '至少包括'],
    ['要求：先检查。', '要求：'],
    ['每天比较一次。', '每天比较'],
    ['24 小时内完成。', '24 小时内完成'],
  ].map(([s, w]) => [
    `理由中写具体要求"${s}"`,
    () => {
      const l = line(C12, '- **OUT-06**');
      swap(C12, l, l.replace('证据：', `${s}证据：`));
    },
    `OUT-06 的理由中有具体要求"${w}`,
    { sync: true },
  ]),
];
