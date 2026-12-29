import { swap, FINANCE } from '../workspace.mjs';

export default [
  [
    '换版本后旧证据仍然计为通过',
    () => swap(FINANCE, "version:'版本', ", ''),
    /金融评估：version 变化后，旧的通过项仍然计为通过/,
  ],
  [
    '换能力后旧证据仍然计为通过',
    () => swap(FINANCE, '`能力：${has(CAPS)}`, ', ''),
    /金融评估：trade 变化后，旧的通过项仍然计为通过/,
  ],
  [
    '备注改变验收范围',
    () => swap(FINANCE, "audience:'服务对象'}", "audience:'服务对象', note:'备注'}"),
    /备注不应该改变验收范围/,
  ],
  [
    '只改证据就算重新确认',
    () =>
      swap(FINANCE, "state: current(item, scope) === 'recheck' ? 'recheck' : item.state}", 'state: item.state, scope}'),
    /只有人重新选择结论才算重新确认/,
  ],
  [
    '金融评估放行全部方案',
    () =>
      swap(
        FINANCE,
        'const noted = ',
        "const kept = assess, YES = '可提交执行评审'; assess = (f, s) => { const r = kept(f, s); return {...r, decision: YES, bans: [], actions: r.actions.map(a => ({...a, decision: YES}))}; };\nconst noted = ",
      ),
    [
      '无人实盘不得放行',
      '缺证据不得放行',
      '无风控、不能停用的付费不得放行',
      '资格未确认不得提交执行评审',
      '只读评审错误',
      '金融评估没有按动作分别判定',
      '读写未隔离时查询不能单独申请',
      '签名域待验证时不得提交',
      '钱包画像缺少禁止项',
      '待重新确认的项目仍然显示可提交',
    ],
    { raw: true },
  ],
  [
    '金融评估拒绝全部方案',
    () =>
      swap(
        FINANCE,
        'const noted = ',
        "const kept = assess; assess = (f, s) => ({...kept(f, s), decision: '拒绝执行'}); domains.push(domains[0]); domains[0][3] += '、IAM-99';\nconst noted = ",
      ),
    ['实盘评审错误', '金融八域缺项', '金融评估引用了不存在的控制 IAM-99'],
    { raw: true },
  ],
  [
    '有证据的通过项不计为通过',
    () => swap(FINANCE, "item.scope === scope ? 'pass' : 'recheck'", "'recheck'"),
    '有证据的通过项没有计为通过',
    { raw: true },
  ],
  [
    '没有证据的通过项计为通过',
    () => swap(FINANCE, "!item.evidence.trim() ? 'pending' : ", ''),
    '没有证据的通过项或失败项的状态错误',
    { raw: true },
  ],
  [
    '金融评估不列出控制',
    () =>
      swap(
        FINANCE,
        'const noted = ',
        'const kept = assess; assess = (f, s) => ({...kept(f, s), controls: []});\nconst noted = ',
      ),
    '金融评估列出的控制：只读到 0 项',
    { raw: true },
  ],
];
