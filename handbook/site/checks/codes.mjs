// Every numbering system of the repository that is not a control. check.mjs reads any text of the shape GOV-01 (2 to 4
// capital letters, a dash, two digits).
// It has to be a control that a chapter defines, or a number of a system in this list. An unknown prefix is a mistake,
// so a new system is added here first.

/**
 * With a dash, so it can be mistaken for a control. `ids` is the key of the set of valid numbers that check.mjs reads
 * from the source; without it only the prefix is known (standards of other bodies).
 */
export const DASHED = [
  { prefixes: ['UC'], name: '检测用例', source: '第 15 章 5.3 节的表', ids: 'cases' },
  { prefixes: ['TH'], name: '威胁', source: '第 01 章的威胁表', ids: 'threats' },
  {
    prefixes: ['AR', 'CR', 'DR', 'GR', 'MO', 'MR', 'OR', 'PR', 'SR'],
    name: '风险',
    source: '各章的风险表',
    ids: 'risks',
  },
  {
    prefixes: ['AA', 'DA', 'DV', 'GC', 'IO', 'MS', 'OB', 'PC', 'US'],
    name: '成熟度自评的检查项',
    source: 'handbook/interactive/maturity-assessment.html',
    ids: 'items',
  },
  {
    prefixes: ['GAI', 'MAE', 'MSF'],
    name: '公开风险清单的条目',
    source: 'handbook/site/build/frameworks.mjs',
    ids: 'lists',
  },
  { prefixes: ['CWE', 'EIP', 'ISA', 'UTF'], name: '外部标准' },
  { prefixes: ['CP'], name: '内容策略中的规则', source: 'products/examples/content-policy.yaml' },
  { prefixes: ['XXX'], name: '写作指南中的占位编号' },
];
/**
 * Without a dash, so it is never read as a control. Where `ids` is given, check.mjs checks the number too. The other
 * letters also have other meanings in the code (P95, T1 in a test), so only the source is written down.
 */
export const PLAIN = [
  { shape: /(?<![A-Za-z0-9])K\d{2}(?![\dA-Za-z])/g, name: '组件', source: 'P00 的产品目录', ids: 'components' },
  { shape: /(?<![A-Za-z0-9-])ML\d(?![\dA-Za-z])/g, name: '成熟度等级', source: '第 17 章 4.1 节', ids: 'maturity' },
  { shape: /(?<![A-Za-z0-9-])SEV\d(?![\dA-Za-z])/g, name: '事件等级', source: '第 15 章 5.4 节', ids: 'severity' },
  { name: '信任、风险和数据等级 T0–T4、R0–R3、L1–L4', source: '第 01 章 4.2 节' },
  { name: '场景等级 S1–S3', source: '第 01 章第 5 节' },
  { name: '产品页 P00–P10、模板 T01–T04、行业专项 I01', source: '文件名' },
];

export const systemOf = prefix => DASHED.find(s => s.prefixes.includes(prefix));
