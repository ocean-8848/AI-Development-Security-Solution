import { add, GUARD } from '../workspace.mjs';

export default [
  ['没有写是哪一章', () => add(GUARD, '\n# follows handbook 4.5\n'), /guard\.py 写了"handbook 4\.5"，没有说明是哪一章/],
  ['没有的节', () => add(GUARD, '\n# handbook chapter 01, section 4.9\n'), /第 01 章没有第 4\.9 节/],
  [
    '没有的节（中文）',
    () => add('products/examples/tool-call-policy.yaml', '\n# 见第 07 章 6.9 节\n'),
    /tool-call-policy\.yaml 写了"第 07 章 6\.9 节"，但第 07 章没有/,
  ],
  [
    '没有的节（倒写）',
    () => add('handbook/site/render/terms.mjs', '\n// section 9.9 of chapter 15\n'),
    /第 15 章没有第 9\.9 节/,
  ],
  ['没有的章', () => add(GUARD, '\n# handbook 77\n'), /不存在的第 77 章/],
  [
    '正确的引用',
    () => add(GUARD, '\n# handbook chapter 01, section 4.2. 第 01 章第 5 节。handbook 14 (AUD-25)\n'),
    null,
  ],
];
