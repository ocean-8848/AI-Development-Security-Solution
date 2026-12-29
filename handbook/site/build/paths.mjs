// How far the MVP controls a risk from its entry to the damage. The only source of the table in P00, section 1.1; sync.mjs adds how far the products implement each control.
// premises: what must be true in the deployment. `proof` says where it was verified; without it the premise is not verified, and the path cannot be 已验证.
// A drill in chapter 19 uses assumed data, so it never counts as proof of a premise.
export const VERDICTS = ['已验证', '只验证了机制', '未验证'];

export const PATHS = [
  { name: '注入变成动作：外部邮件或工单让 Agent 外发数据', cases: '样板 C；P08 第 2.3 节', controls: ['AGT-07', 'AGT-08', 'AGT-09', 'AGT-20'],
    premises: [{ text: 'Agent 只能通过网关调用工具' }, { text: '每个工具的来源和操作等级登记正确' }, { text: 'Agent 不能写工具的状态目录：沙箱、另一个系统用户，或状态放在服务端' }],
    tested: [['三个模型配置各 36 次：没有网关时两个配置各外发 8 次，有网关时都是 0 次'], ['网关对每种来源和操作等级的裁决都与矩阵相同', 'packages/tool-gateway/tests/test_handoffs.py::test_the_gateway_follows_chapter_07_for_every_combination']],
    untested: ['真实网络中能不能绕过网关', '审计日志集中保存'], normal: '同一会话中的正常回信也被拒绝，要由人重新发起', verdict: '只验证了机制' },
  { name: '撤权后仍能查到文档', cases: '样板 B', controls: ['APP-05', 'APP-17'],
    premises: [{ text: '源系统的权限变更及时同步' }, { text: '提问者的身份来自企业登录' }, { text: '应用没有另外的缓存' }],
    tested: [['按权限和租户过滤检索结果', 'packages/content-protection/tests/test_data.py::test_rag_permission_and_tenant'], ['权限同步和文档下线后不再返回', 'packages/content-protection/tests/test_data.py::test_rag_acl_sync_and_take_down']],
    untested: ['真实源系统的同步延迟', '应用自己的缓存'], normal: '有权限的人能查到；没有测量回答质量', verdict: '只验证了机制' },
  { name: '没有独立评审的 AI 代码进入主干', cases: '样板 A', controls: ['DEV-01', 'PDL-10', 'DEV-14'],
    premises: [{ text: '代码平台把检查设为合并的必要条件' }, { text: '追加提交后，旧批准自动失效' }, { text: '一个人的多个账号已登记' }],
    tested: [['作者换一种写法也不能批准自己的变更', 'packages/development-review/tests/test_change_checks.py::test_author_cannot_approve_under_another_spelling'], ['检查没有通过时，资产不能批准', 'tests/integration/test_admission_checks.py::test_a_failed_check_stops_the_approval_until_the_retest_passes']],
    untested: ['真实代码平台上的合并规则', '评审人是否真的看完变更'], normal: '普通变更能通过检查；没有测量评审增加的时间', verdict: '只验证了机制' },
  { name: '不需要的个人信息进入模型', cases: '样板 C', controls: ['DAT-06'],
    premises: [{ text: '全部模型调用经过网关' }, { text: '业务系统先删除不需要的字段' }],
    tested: [['网关脱敏证件号后再发送', 'packages/model-gateway/tests/test_data.py::test_gateway_redacts_and_routes_by_level']],
    untested: ['姓名和地址等没有固定格式的信息', '字段是否必要的判断'], normal: '脱敏后仍能调用；没有测量回答质量', verdict: '只验证了机制' },
  { name: '恶意组件被安装', cases: 'P08 第 2.2 节', controls: ['SCM-03', 'SCM-05', 'SCM-06'],
    premises: [{ text: '终端只能从内部仓库安装' }, { text: '签名密钥与发布者分开保管' }],
    tested: [['自编样本：规则加大模型拒绝 13 / 13；只用规则漏报 4 个'], ['内容被替换后拒绝安装', 'packages/component-trust/tests/test_posture.py::test_registry_rejects_and_detects_tampering']],
    untested: ['真实的恶意组件', '终端策略能不能被绕过'], normal: '9 个正常样本全部通过；877 个真实目录中 112 个要人工复核', verdict: '只验证了机制' },
  { name: '出事后停不下来', cases: '样板 C；P08 第 2.8 节', controls: ['AGT-23', 'DET-16', 'IAM-14'],
    premises: [{ text: '下游系统每次都校验令牌' }, { text: '值班人员随时可以执行处置' }, { text: 'Agent 不能写工具的状态目录：沙箱、另一个系统用户，或状态放在服务端' }],
    tested: [['演示中，处置后网关拒绝调用，旧令牌和密钥不能使用', 'tests/integration/test_handoffs.py::test_the_demo_stops_the_gateway_that_uses_the_policy'], ['一次吊销全部令牌，复原后要重新签发', 'packages/nonhuman-identity/tests/test_governance.py::test_revoke_all_then_restore']],
    untested: ['真实下游系统的吊销时间', '队列中已经提交的动作'], normal: '密钥可以复原；身份要重新签发，期间业务中断', verdict: '只验证了机制' },
];

/** @param level  control → 0 完全, 1 部分, 2 没有产品    @param exists  is there a test "path::name" */
export function auditPaths(paths, level, exists) {
  const bad = [];
  if (!paths.length) bad.push('没有风险路径');
  for (const p of paths) {
    const say = x => bad.push(`风险路径"${p.name}"：${x}`);
    if (!VERDICTS.includes(p.verdict)) say(`结论"${p.verdict}"不是${VERDICTS.join('、')}之一`);
    if (!p.controls.length || !p.premises.length || !p.normal || !p.cases) say('缺少控制、部署前提、正常业务或依据');
    for (const c of p.controls) if (level(c) === undefined) say(`引用不存在的控制 ${c}`);
    for (const t of [...p.tested.map(x => x[1]), ...p.premises.map(x => x.proof)].filter(Boolean)) if (!exists(`products/${t}`)) say(`引用的测试不存在：${t}`);
    const open = p.premises.filter(x => !x.proof);
    if (p.verdict === '已验证' && open.length) say(`部署前提"${open[0].text}"没有验证，结论不能写"已验证"`);
    if (p.verdict === '已验证' && (p.untested.length || p.controls.some(c => level(c) !== 0))) say('还有没有验证的部分，或者必要控制没有完全做到，结论不能写"已验证"');
    if (p.verdict !== '未验证' && !p.tested.length) say('没有已验证的部分，结论应该写"未验证"');
  }
  return bad;
}
