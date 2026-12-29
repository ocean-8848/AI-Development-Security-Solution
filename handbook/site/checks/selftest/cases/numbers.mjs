import { at, text, put, add, swap, line, MAP, HOME, P00, GUARD, C15, C01, C02, H, P01 } from '../workspace.mjs';

export default [
  [
    '引用不存在的控制、组件和用例',
    () => add(C15, '\n见 DEV-99、K99 和 UC-99。\n'),
    ['引用不存在的控制 DEV-99', '引用不存在的组件 K99', '引用不存在的检测用例 UC-99'],
    { raw: true },
  ],
  ['引用已停用的控制', () => add(C15, '\n见 DEV-18。\n'), '引用已停用的 DEV-18，请改为 PDL-09', { raw: true }],
  [
    '同一个产品写了两次',
    () => {
      const l = line(P00, '| K01 |');
      const s = text(P01);
      const at = s.indexOf('### <a id="k01">');
      swap(P00, l, l + l);
      add(P01, '\n' + s.slice(at, s.indexOf('\n### <a id=', at + 1) + 1));
    },
    ['产品目录有重复的编号', '有产品被介绍了两次'],
    { raw: true },
  ],
  // The number of a control has to be right in every part, also in its prefix
  [
    '拼错前缀的控制编号',
    () => add(C02, '\n见 ZZZ-01、GV-01 和 DEX-02。\n'),
    [
      '引用 ZZZ-01，但前缀 ZZZ 不是控制，也没有在 codes.mjs 中登记',
      '引用 GV-01，但前缀 GV 不是控制',
      '引用 DEX-02，但前缀 DEX 不是控制，也没有在 codes.mjs 中登记。是不是 DEV-02',
      /位置：handbook\/content\/solution\/governance\/02-ai-governance\.md:\d+/,
    ],
    { raw: true },
  ],
  [
    '代码和根目录 README 中拼错的前缀',
    () => {
      add(GUARD, '\n# ZZZ-01\n');
      add(MAP, '\n见 ZZZ-02。\n');
    },
    [
      'products/packages/content-protection/src/content_protection/content_guard.py 引用 ZZZ-01',
      'README.md 引用 ZZZ-02',
    ],
    { raw: true },
  ],
  [
    '已登记的编号体系中没有的编号',
    () => add(C02, '\n见 MR-99、TH-99、GC-99、ML9 和 SEV9。\n'),
    [
      '引用不存在的风险 MR-99',
      '引用不存在的威胁 TH-99',
      '引用不存在的成熟度自评的检查项 GC-99',
      '引用不存在的成熟度等级 ML9',
      '引用不存在的事件等级 SEV9',
    ],
    { raw: true },
  ],
  [
    '登记的编号体系读不出来源',
    () => put(C01, text(C01).replace(/^\| (TH-\d\d) \|/gm, '| **$1** |')),
    '威胁的编号（第 01 章的威胁表）：只读到 0 项',
    { raw: true },
  ],
  [
    '控制的前缀又登记为别的编号',
    () => swap(H + 'checks/codes.mjs', "['CWE', 'EIP', 'ISA', 'UTF']", "['CWE', 'ISA', 'UTF', 'DEV']"),
    '前缀 DEV 既是控制，又登记为外部标准',
    { raw: true },
  ],
  [
    '编号速查的范围过期',
    () => swap(HOME, '| UC-01–UC-54 |', '| UC-01–UC-50 |'),
    '编号速查中没有 UC-01–UC-54',
    { raw: true },
  ],
  ['公告编号要写完整', () => add(C02, '\nGHSA-64。\n'), 'GHSA-64'],
];
