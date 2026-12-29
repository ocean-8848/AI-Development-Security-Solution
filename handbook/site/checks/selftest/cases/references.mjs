import { add, MAP, C15 } from '../workspace.mjs';

export default [
  [
    '链接到不存在的页面',
    () => add(MAP, '\n[样例](handbook/gone.md)\n'),
    'README.md 链接失效：handbook/gone.md',
    { raw: true },
  ],
  [
    '同名文件不能掩盖错误目录',
    () => add(C15, '\n[样例](missing/02-ai-governance.md)\n'),
    /链接失效：missing\/02-ai-governance\.md/,
    { raw: true },
  ],
  [
    '链接到不存在的产品',
    () => add(C15, '\n[样例](../../products/P01-governance-people.md#k99)\n'),
    /15-monitoring.* 的产品链接失效/,
    { raw: true },
  ],
  [
    '引用不存在的章和节',
    () => add(C15, '\n见第 99 章。见第 07 章第 9.9 节。\n\n见第 9.8 节。\n'),
    ['引用不存在的第 99 章', '第 07 章没有第 9.9 节', '没有第 9.8 节'],
    { raw: true },
  ],
];
