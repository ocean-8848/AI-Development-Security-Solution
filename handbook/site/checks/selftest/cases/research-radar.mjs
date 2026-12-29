import { text, put, RADAR } from '../workspace.mjs';

export default [
  [
    '研究动态的分类不存在',
    () => {
      const F = 'handbook/data/radar/items.json';
      const items = JSON.parse(text(F));
      items[0].line = '其他';
      put(F, JSON.stringify(items));
    },
    /radar\/items\.json .*line 只能是/,
    { raw: true },
  ],
  ['研究动态被清空', () => put(RADAR, '[]'), '研究动态的条目：只读到 0 项', { raw: true }],
];
