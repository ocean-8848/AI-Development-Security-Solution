import { add } from '../workspace.mjs';

export default [
  [
    '根因的根本办法不在基线中',
    () => add('handbook/site/build/layers.mjs', "\nROOTS[0].cuts = ['PDL-18'];\n"),
    ['根因 1 的根本办法 PDL-18 不是"必须"', '的根本办法都不在第 18 章的基线中'],
    { raw: true },
  ],
];
