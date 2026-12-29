// What a control in ROOTS (layers.mjs) really changes. One control may have several effects, each with its object and its condition.
//   消除条件  the consequence cannot happen while the premise holds. Needs the consequence, the premise and a counterexample test in products/.
//   限制影响  it still happens, but the damage is bounded.   降低概率  it happens less often; nothing is guaranteed.   发现与恢复  somebody sees it, or it can be undone.
// layers.mjs decides which list a control is in: a control that only lowers a probability is never 根本的办法, and one that removes a condition is never 只能减轻.
export const KINDS = ['消除条件', '限制影响', '降低概率', '发现与恢复'];
const T = 'products/';
const gone = (consequence, premise, test) => ['消除条件', { consequence, premise, test: T + test }];
const cap = what => ['限制影响', what], less = what => ['降低概率', what], see = what => ['发现与恢复', what];

export const EFFECTS = {
  'AGT-07': [cap('模型被骗后，只能提出动作，由网关决定。条件：没有绕过网关的路径和凭证')],
  'AGT-08': [gone('读过不可信内容（T4）的会话，自动执行 R2 及以上的操作', '全部工具调用经过网关；来源和操作等级登记正确', 'packages/tool-gateway/tests/test_handoffs.py::test_the_gateway_follows_chapter_07_for_every_combination')],
  'AGT-09': [cap('不可信内容经过摘要或翻译后，仍按最低等级决定动作。条件：派生的内容带着来源标记')],
  'APP-07': [less('模型把数据当作指令的机会。模型仍然可能照做')],
  'APP-08': [cap('模型编造的价格和承诺不成为业务结果。条件：业务系统重新计算，输出前校验')],
  'APP-11': [cap('系统提示泄露时，不带出密钥、地址和权限逻辑')],
  'APP-12': [cap('费用、调用次数和抓取数量。条件：上限在服务端执行；换账号和 IP 仍能增加总量')],
  'APP-09': [less('已知的攻击和违规内容通过的机会')],
  'APP-16': [see('注入和滥用的早期信号')],
  'DEV-05': [less('恶意指令文件被加载的机会')],
  'SCM-13': [less('恶意的工具描述被加载的机会')],
  'MDL-05': [less('选用容易被越狱的模型的机会')],
  'BIZ-06': [gone('S3 且不可逆的决定没有人看过就生效', '决定都提交到决策平台；等级和是否可逆填写属实', 'packages/decision-review/tests/test_operations.py::test_decision_routing')],
  'BIZ-08': [cap('超出规则的承诺不发出。条件：承诺的类型已写成规则')],
  'OUT-02': [cap('模式以外的字段和取值不进入程序。模式内的错误值仍会通过')],
  'OUT-04': [cap('模型的文字不成为 SQL、命令或代码。条件：每个使用输出的位置都参数化')],
  'OUT-08': [see('编译、类型检查和测试发现编造的函数和接口')],
  'SCM-10': [less('安装编造或仿冒的包的机会')],
  'PDL-10': [gone('发起人一个人批准并合并自己的 AI 变更', '代码平台把这项检查设为合并的必要条件；一个人的多个账号已登记', 'packages/development-review/tests/test_change_checks.py::test_author_cannot_approve_under_another_spelling'), less('评审人因变更太大而看漏')],
  'AUD-07': [cap('没有人工验证的发现不进入报告。条件：验证人自己复现，不照抄 AI 的结论')],
  'AUD-25': [cap('AI 自己不能关闭告警，由代码按条件决定'), see('每周抽查发现错误的关闭')],
  'BIZ-04': [less('准确率不够的系统上线的机会')],
  'AUD-10': [less('单个模型漏报和误报的机会')],
  'BIZ-12': [see('已经生效的错误决定')],
  'APP-05': [gone('检索结果中出现提问者无权看的文档', '身份来自登录会话；文档权限与源系统已同步', 'packages/content-protection/tests/test_data.py::test_rag_permission_and_tenant'), cap('工具调用不超过发起人的权限')],
  'IAM-05': [cap('凭证泄露后可用的时间')],
  'IAM-06': [gone('签发给一个资源的令牌被另一个资源接受', '每个资源都校验受众；网关不透传令牌', 'packages/nonhuman-identity/tests/test_governance.py::test_token_exchange')],
  'AGT-02': [gone('Agent 调用白名单以外的工具', '全部工具调用经过网关', 'packages/tool-gateway/tests/test_call_gateway.py::test_budget_kill_whitelist_and_call_limit')],
  'AGT-11': [cap('一次、一天和一个会话的金额、记录数和次数')],
  'CLD-10': [cap('数据只能发到白名单中的地址。白名单中的服务仍可能被用来外传')],
  'CLD-14': [cap('被骗的 Agent 只能碰到隔离环境中的文件。条件：环境中没有日常凭证')],
  'DEV-12': [cap('研发 Agent 出错时，不影响生产环境')],
  'AGT-21': [see('正在发生的异常行为')],
  'AGT-22': [see('多余的工具和偏低的等级')],
  'IAM-13': [see('没有负责人或过期的身份')],
  'USE-14': [see('长期不用的授权')],
  'DAT-01': [cap('高等级数据不进入低控制的部署。条件：数据等级标对，调用经过检查')],
  'DAT-06': [cap('模型和副本中只有必要的个人信息。识别会漏掉一部分')],
  'DAT-11': [cap('派生的数据和模型保留来源的最高等级'), see('按血缘找到受影响的下游')],
  'DAT-14': [cap('每类副本存在的时间'), see('删除请求能覆盖全部副本')],
  'USE-01': [less('员工用错工具的机会'), cap('每个工具可以处理的最高数据等级。条件：由技术手段执行')],
  'USE-07': [cap('检测到的敏感数据不离开企业。改写过的内容会漏过')],
  'APP-10': [cap('渲染输出时，不向白名单以外的地址自动发送数据')],
  'IAM-09': [cap('上下文泄露时，不带出密钥')],
  'CMP-06': [cap('没有完成判定的数据不出境。条件：出境的接口都在清单中')],
  'SCM-22': [less('组件把密钥和内网细节带出去的机会')],
  'OUT-09': [less('敏感数据随输出返回的机会')],
  'DAT-13': [see('模型会复述哪些训练数据')],
  'CLD-19': [see('核心代码经过出口')],
  'CLD-21': [see('诱饵凭证被使用')],
  'GOV-04': [cap('L3 及以上数据只交给评估过的供应商。条件：网络和网关按清单执行')],
  'SCM-03': [less('恶意组件上架的机会。人工审查会漏')],
  'SCM-05': [cap('可以安装的来源只有内部仓库。条件：终端策略不能被使用者关闭')],
  'SCM-06': [gone('批准之后被替换的内容仍能安装', '只用校验哈希和签名的安装入口；签名密钥没有泄露', 'packages/component-trust/tests/test_posture.py::test_registry_rejects_and_detects_tampering')],
  'SCM-07': [cap('加载模型文件时，恶意代码碰不到网络和凭证')],
  'SCM-11': [cap('恶意插件能读到的文件、凭证和能到达的地址')],
  'SCM-12': [less('恶意更新进入内部仓库的机会')],
  'SCM-14': [cap('安装依赖时不运行包中的脚本。导入以后仍会运行')],
  'SCM-21': [gone('不在适用范围内的人从内部市场装上组件', '只能从内部市场安装；安装人的身份属实', 'packages/component-trust/tests/test_posture.py::test_registry_audience_limits_who_installs')],
  'SCM-01': [see('出事时查到受影响的系统')],
  'SCM-18': [see('下架组件，并撤销已安装的副本')],
  'SCM-15': [see('准入以后才暴露的恶意组件')],
  'SCM-16': [see('组件运行时偏离测试结果')],
  'SCM-19': [see('外部先发现的漏洞和恶意包')],
  'DEV-17': [see('研发工具被恶意程序调用')],
  'MDL-12': [less('模型在没有人知道时换版本的机会'), see('提供方返回另一个版本时告警。条件：提供方如实返回版本标识')],
  'MDL-13': [less('新版本变差后仍然上线的机会')],
  'PDL-22': [cap('灰度期间，只影响一部分用户'), see('回滚到上一版本')],
  'APP-03': [see('查到谁改了提示，并回滚')],
  'GOV-12': [less('用旧的等级和评审管理新的行为')],
  'CMP-11': [less('法规变化后遗漏义务的机会')],
  'MDL-16': [see('同一版本内的行为变化')],
  'BIZ-13': [see('质量下降和群体差异')],
  'MDL-17': [less('被迫匆忙切换模型的机会')],
  'DAT-12': [see('知识库更新造成的退步')],
  'GOV-01': [see('查到有哪些 AI、影响到谁')],
  'GOV-02': [see('出事时找到可以决定的人')],
  'GOV-03': [gone('没有批准的资产取得运行身份', '身份只由登记平台签发，没有别的凭证', 'packages/nonhuman-identity/tests/test_governance.py::test_wildcard_and_unapproved')],
  'DET-01': [see('上线后的活动有记录可查')],
  'DET-05': [see('把一次攻击的各步关联起来')],
  'AGT-20': [see('还原每次工具调用')],
  'DET-02': [see('需要时能停下来')],
  'DET-16': [cap('事件继续扩大的时间'), see('先停止，再调查')],
  'IAM-14': [cap('泄露的身份在吊销后不能继续使用'), see('一次吊销全部凭证')],
  'GOV-10': [see('没有登记的 AI')],
  'USE-12': [see('没有登记的 AI 和使用者')],
  'DET-11': [see('日志中断')],
  'GOV-11': [see('过时的定级和风险记录')],
  'PPL-04': [gone('只凭一条来信，就完成付款、改账户或重置凭证', '执行系统只接受核验过的请求；登记的号码正确', 'packages/action-verification/tests/test_out_of_band_verification.py::test_callback_rules')],
  'PPL-05': [gone('一个人就完成付款或收款账户变更', '付款系统强制核对两个批准人；两人不共用账号', 'packages/action-verification/tests/test_out_of_band_verification.py::test_approvals')],
  'AGT-13': [gone('一次批准被用于第二个或参数不同的 R3 操作', '批准只在网关中记录和使用', 'packages/tool-gateway/tests/test_call_gateway.py::test_approval_is_single_use_and_bound_to_arguments')],
  'BIZ-09': [less('复核人照抄 AI 结论的机会'), see('驳回理由可以分析')],
  'AGT-12': [less('审批人没有看清就批准的机会')],
  'CMP-05': [less('读者把生成内容当作真实记录的机会')],
  'PPL-01': [less('员工上当和误用的机会')],
  'PPL-08': [less('员工上当的机会'), see('哪些岗位需要加强')],
  'USE-10': [less('没有核对就使用错误输出的机会')],
};

/** Problems as text. `exists` tells whether a test "path::name" is really there. */
export function auditEffects(roots, exists) {
  const bad = [], used = new Set(roots.flatMap(r => [...r.cuts, ...r.eases]));
  for (const c of used) if (!EFFECTS[c]?.length) bad.push(`根因的措施 ${c} 没有写效果（handbook/site/build/effects.mjs）`);
  for (const [c, list] of Object.entries(EFFECTS)) {
    if (!used.has(c)) bad.push(`效果表中的 ${c} 不是任何根因的措施`);
    for (const [kind, x] of list) {
      if (!KINDS.includes(kind)) bad.push(`${c} 的效果"${kind}"不在四类之中`);
      else if (kind !== '消除条件') { if (typeof x !== 'string' || !x.trim()) bad.push(`${c} 的"${kind}"没有写对象和条件`); }
      else {
        for (const [k, n] of [['consequence', '不可能发生的后果'], ['premise', '前提'], ['test', '反例测试']]) if (!String(x?.[k] ?? '').trim()) bad.push(`${c} 写了"消除条件"，但没有写${n}`);
        if (x?.test && !exists(x.test)) bad.push(`${c} 的反例测试不存在：${x.test}`);
      }
    }
  }
  for (const r of roots) {
    const kinds = c => (EFFECTS[c] ?? []).map(x => x[0]);
    for (const c of r.cuts) if (kinds(c).length && kinds(c).every(k => k === '降低概率')) bad.push(`根因 ${r.n} 把 ${c} 写成"根本的办法"，但它只降低概率`);
    for (const c of r.eases) if (kinds(c).includes('消除条件')) bad.push(`根因 ${r.n} 把 ${c} 写成"只能减轻"，但它消除条件`);
  }
  return bad;
}
