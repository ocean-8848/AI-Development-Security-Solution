import { text, put, swap, line, LAB, MATURITY, C18, edit } from '../workspace.mjs';

export default [
  [
    '关键项缺失时不封顶',
    () => swap(MATURITY, 'level: missing.length ? 1 : level', 'level: level'),
    /缺少关键项 GOV-01（GC-01），其他全部已实施，得到 ML4/,
  ],
  [
    '关键项写"部分"也算做到',
    () => swap(MATURITY, "valueOf(ans, it) !== 1 && valueOf(ans, it) !== 'na'; }); }", 'valueOf(ans, it) === 0; }); }'),
    /缺少关键项 GOV-01（GC-01），其他全部已实施，得到 ML4/,
  ],
  [
    '关键项的标记被取消',
    () => {
      const l = line(C18, '| GOV-01 | ');
      swap(C18, l, l.replace('**关键项**。', ''));
    },
    /并且包括资产清单（GOV-01）/,
    { sync: true },
  ],
  [
    '新的关键项没有检查项',
    () => {
      const l = line(C18, '| IAM-09 | ');
      swap(C18, l, l.replace('| IAM-09 | ', '| IAM-09 | **关键项**。'));
    },
    /关键项 IAM-09 要有 ML2 的检查项/,
    { sync: true },
  ],
  [
    '甲组的关键项可以选不适用',
    () => swap(MATURITY, "return g !== '' && g !== '甲';", "return g !== '';"),
    /关键项 GOV-01 选"不适用"时得到 ML4/,
  ],
  [
    '没有 Agent 时关键项不能选不适用',
    () => swap(MATURITY, "return g !== '' && g !== '甲';", 'return false;'),
    /关键项 AGT-08 选"不适用"时得到 ML1/,
  ],
  [
    'T4 × R2 只是普通项',
    () => swap(MATURITY, "['AA-04', 'AA', 2, 'AGT-08',", "['AA-04', 'AA', 3, 'AGT',"),
    /AA-04 问的是 T × R 矩阵的一部分/,
  ],
  [
    '关键项的一个条件没有问',
    () =>
      swap(
        MATURITY,
        '上下文含 T4 内容时，Agent 不能触发 R2 及以上操作，测试过。',
        '不可信内容不能触发写操作，测试过。',
      ),
    /关键项 AGT-08 没有问"T4 内容不能触发 R2"/,
  ],
  [
    '关键项的一个条件排在 ML3',
    () => swap(MATURITY, "['AA-02', 'AA', 2, 'AGT-08',", "['AA-02', 'AA', 3, 'AGT-08',"),
    /关键项 AGT-08 要有 ML2 的检查项/,
  ],
  [
    '同一类对象的适用性互相矛盾',
    () => swap(MATURITY, "(skipped(ans, it) ? 'na' : 0)", "(canSkip(it) ? 'na' : 0)"),
    /AA-07（AGT-23）与同类的关键项适用性不一致（只有它选"不适用"）/,
  ],
  [
    '达标比例高于全部项数',
    () => swap(MATURITY, 'var THRESHOLD = 0.8;', 'var THRESHOLD = 1.1;'),
    '全部已实施时应该是 ML4',
    { raw: true },
  ],
  [
    '缺一个普通项就降级',
    () => swap(MATURITY, 'var THRESHOLD = 0.8;', 'var THRESHOLD = 1;'),
    /普通项 \S+ 没有做到时，不应该封顶/,
    { raw: true },
  ],
  [
    '优先缺口不先列关键项',
    () => swap(MATURITY, 'return b.key - a.key || a.it.lv', 'return a.it.lv'),
    /没有做到的关键项 \S+ 没有排在优先缺口的第一位/,
    { raw: true },
  ],
  [
    '示例企业不是 ML2',
    () => swap(MATURITY, 'a[it.id] = it.sample;', 'a[it.id] = 1;'),
    '但算出的等级不是 ML2',
    { raw: true },
  ],
  [
    '自评工具的数量过期',
    () => {
      swap(LAB + 'maturity-assessment.html', '用 53 个可验证的检查项', '用 52 个可验证的检查项');
      swap(LAB + 'maturity-assessment.html', '在 9 个域的实施程度', '在 8 个域的实施程度');
    },
    ['自评工具写 52 项，实际 53', '自评工具的域数量不一致'],
    { raw: true },
  ],
  // A list that is empty or too short
  [
    '自评工具没有检查项',
    () => {
      const s = text(MATURITY);
      const i = s.indexOf('var ITEMS = [');
      const j = s.indexOf('].map(function (r)', i);
      put(
        MATURITY,
        (s.slice(0, i) + 'var ITEMS = [' + s.slice(j))
          .replace(/\d+ 个可验证的检查项/g, '0 个可验证的检查项')
          .replace(/在 \d+ 个域/g, '在 0 个域'),
      );
    },
    ['成熟度自评：能读出的检查项与页面的 ITEMS：两边都没有读到内容', '成熟度自评的域与检查项所在的域: GC 只在左侧'],
    { raw: true },
  ],
  [
    '自评工具少了一个控制前缀',
    () => {
      swap(MATURITY, line(MATURITY, "  ['GC-05'"), '');
      put(MATURITY, text(MATURITY).replace(/53 个可验证的检查项/g, '52 个可验证的检查项'));
    },
    '控制前缀与成熟度自评的检查项: GC CMP 只在左侧',
    { raw: true },
  ],
  [
    '自评工具有读不出的检查项',
    () => edit(MATURITY, "  ['GC-06'", "'GC', 4", "'GC', 5"),
    '能读出的检查项与页面的 ITEMS: GC-06 只在右侧',
    { raw: true },
  ],
  [
    '自评工具的编号重复',
    () => edit(MATURITY, "  ['GC-06'", 'GC-06', 'GC-05'),
    '成熟度自评有重复的检查项编号',
    { raw: true },
  ],
  [
    '自评工具不再写数量',
    () =>
      put(
        MATURITY,
        text(MATURITY)
          .replace(/\d+ 个可验证的检查项/g, '许多检查项')
          .replace(/在 \d+ 个域/g, '在各个域'),
      ),
    ['自评工具写"N 个可验证的检查项"的位置：只读到 0 项', '自评工具写"在 N 个域"的位置：只读到 0 项'],
    { raw: true },
  ],
];
