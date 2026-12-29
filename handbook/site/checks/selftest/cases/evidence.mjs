import { text, put, swap, P00, C26, H, edit } from '../workspace.mjs';

export default [
  [
    '只降低概率的措施写成根本的办法',
    () =>
      swap(
        H + 'build/layers.mjs',
        "'AGT-07 AGT-08 AGT-09 APP-08 APP-11'",
        "'AGT-07 AGT-08 AGT-09 APP-07 APP-08 APP-11'",
      ),
    /把 APP-07 写成"根本的办法"，但它只降低概率/,
    { sync: true },
  ],
  [
    '消除条件没有写前提',
    () => swap(H + 'build/effects.mjs', "'每个资源都校验受众；网关不透传令牌'", "''"),
    /IAM-06 写了"消除条件"，但没有写前提/,
    { sync: true },
  ],
  [
    '消除条件的反例测试不存在',
    () =>
      swap(
        H + 'build/effects.mjs',
        'packages/nonhuman-identity/tests/test_governance.py::test_token_exchange',
        'test_governance.py::test_nothing',
      ),
    /IAM-06 的反例测试不存在/,
    { sync: true },
  ],
  [
    '消除条件的措施写成只能减轻',
    () => {
      swap(H + 'build/layers.mjs', "'PPL-04 PPL-05 AGT-13'", "'PPL-04 PPL-05'");
      swap(H + 'build/layers.mjs', "'BIZ-09 AGT-12 CMP-05 PPL-01", "'AGT-13 BIZ-09 AGT-12 CMP-05 PPL-01");
    },
    /把 AGT-13 写成"只能减轻"，但它消除条件/,
    { sync: true },
  ],
  [
    '部署前提没有验证却写已验证',
    () =>
      swap(
        H + 'build/paths.mjs',
        "normal: '脱敏后仍能调用；没有测量回答质量', verdict: '只验证了机制'",
        "normal: '脱敏后仍能调用；没有测量回答质量', verdict: '已验证'",
      ),
    /部署前提"全部模型调用经过网关"没有验证，结论不能写"已验证"/,
    { sync: true },
  ],
  [
    '没有产品的控制漏了归类',
    () => swap(P00, 'GOV-05、GOV-09、', 'GOV-09、'),
    /没有产品的控制与 P00 第 1\.2 节: GOV-05 只在左侧/,
    { sync: true },
  ],
  [
    '有产品的控制写成没有产品',
    () => swap(P00, 'GOV-05、GOV-09、', 'GOV-01、GOV-05、GOV-09、'),
    /没有产品的控制与 P00 第 1\.2 节: GOV-01 只在右侧/,
    { sync: true },
  ],
  [
    '没有产品的控制少一类',
    () => edit(P00, '| 有计划但未完成 |', '有计划但未完成', '以后再做'),
    'P00 第 1.2 节的四类: 有计划但未完成 只在左侧',
    { raw: true },
  ],
  [
    '没有产品的控制归类两次',
    () => swap(P00, 'GOV-05、GOV-09、', 'GOV-05、GOV-05、GOV-09、'),
    'P00 第 1.2 节重复归类：GOV-05',
    { raw: true },
  ],
  [
    '一眼对比没有一行产品',
    () => put(C26, text(C26).replace(/(^### 4\.\d+ 一眼对比\n[\s\S]*?^\|.*\n\|[-| :]+\|\n)(?:\|.*\n)+/m, '$1')),
    '第 26 章："一眼对比"表没有一行产品',
    { raw: true },
  ],
  [
    '正例 改写消除条件的前提',
    () =>
      swap(
        H + 'build/effects.mjs',
        "'每个资源都校验受众；网关不透传令牌'",
        "'每个资源都校验受众；任何一层都不透传令牌'",
      ),
    null,
    { sync: true },
  ],
  [
    '商业产品配内部系统的指标',
    () =>
      swap(
        C26,
        '商业产品：未找到同口径测评。厂商内部系统另有自报结果，见 4.2 节，不用于产品效果比较 |',
        '精确率最高 92%〔内部系统，自报〕 |',
      ),
    /Databricks 数据分类 是商业产品，但数字测的是内部系统/,
  ],
  [
    '数字没有写明谁测的',
    () => swap(C26, '准确率 98%，没有方法〔商业产品，自报〕', '准确率 98%'),
    /Varonis 的"准确率 98%"没有写明被测对象和谁测的/,
  ],
  [
    '只改下次核对的日期',
    () => swap(C26, '下次核对：2027 年 3 月', '下次核对：2027 年 6 月'),
    /第 26 章：下次核对是 2027 年 6 月，但结论最后核对于 2026 年 12 月/,
  ],
  [
    '重新核对结论后可以改日期',
    () => {
      swap(C26, '下次核对：2027 年 3 月', '下次核对：2027 年 6 月');
      swap(C26, '> 结论核对：2026 年 12 月', '> 结论核对：2027 年 3 月');
    },
    null,
  ],
];
