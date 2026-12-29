import { put, swap, LAB, CARDS, LINKS, card } from '../workspace.mjs';

export default [
  ['新工具没有写进 labs.mjs', () => put(LAB + 'new-tool.html', '<p>x</p>'), /new-tool 只在左侧/],
  [
    '工具没有卡片',
    () => swap(CARDS, card('financial-review'), ''),
    /卡片: financial-review 只在左侧/,
    { build: /没有 financial-review 的卡片/ },
  ],
  [
    '卡片在注释中',
    () => {
      const c = card('financial-review');
      swap(CARDS, c, `<!-- ${c.trim()} -->\n`);
    },
    /卡片: financial-review 只在左侧/,
    { build: /没有 financial-review 的卡片/ },
  ],
  [
    '卡片没有描述',
    () => {
      const c = card('financial-review');
      swap(CARDS, c, c.replace(/<span class="d">.*?<\/span>/, '<span class="d"> </span>'));
    },
    /financial-review 的卡片没有描述/,
    { build: /没有描述/ },
  ],
  [
    '重复的卡片',
    () => {
      const c = card('financial-review');
      swap(CARDS, c, c + c);
    },
    /有重复的卡片/,
  ],
  [
    '卡片的名称不同',
    () => swap(CARDS, '<span class="t">成熟度自评</span>', '<span class="t">自评</span>'),
    /maturity-assessment 的名称不同/,
  ],
  [
    '工具自己写导航代码',
    () =>
      swap(
        LAB + 'trust-risk-matrix.html',
        LINKS,
        `${LINKS}<script>window.parent.postMessage({cexNavMd:'x'},'*')</script>`,
      ),
    /trust-risk-matrix\.html 自己写了打开章节的代码/,
  ],
  [
    '工具有章节链接但没有共用代码',
    () => swap(LAB + 'trust-risk-matrix.html', LINKS, ''),
    /trust-risk-matrix\.html 有章节链接，但没有/,
  ],
];
