// The layers of chapter 01 section 2: the only source of "layer → risk → control → external framework".
// Derived by sync.mjs: the tables in chapter 01, the summary in README.md, the map in interactive/governance-map.html.
// audit() fails when a control or a numbered risk is in no topic or in two, when a topic has no root cause or two, or when a framework item has neither a topic nor a reason to be out of scope.
import { readFileSync } from 'node:fs';
import { FRAMEWORKS, OUTSIDE } from './frameworks.mjs';

/** A topic: [title, what we do about it, numbered risks, controls, framework keys]. Each risk and each control belongs to one topic. */
export const LAYERS = [
  { n: 1, name: '人员', ask: '谁在用 AI，谁会被 AI 骗', icon: 'people', chapters: ['04', '16'], topics: [
    ['员工把机密交给外部 AI', '批准清单写明数据等级；公司账号登录；出口检查并脱敏；误输入 24 小时内处理', 'USE-R1 USE-R3 PR-06 CLD-R12', 'USE-01 USE-02 USE-06 USE-07 USE-09 USE-15 CLD-22 CLD-41 CLD-42', 'leakuse'],
    ['影子 AI', '阻断页直接给出批准的工具；每月比对上网日志和报销；2 个工作日内答复例外申请', 'USE-R2 USE-R9 GR-01', 'USE-08 USE-12 CLD-45 GOV-10 GOV-13', 'shadow'],
    ['浏览器助手、会议机器人和连接器越界', '用白名单管理；连接器单独审批；会议机器人先告知', 'USE-R4 USE-R5 USE-R6 USE-R10 CLD-R13', 'USE-04 USE-05 USE-11 USE-14', 'endpoint'],
    ['过度依赖 AI，缺少辨别能力', '对外内容由本人复核；入职和每年培训；只从公司渠道安装工具', 'USE-R7 PR-04', 'USE-10 PPL-01 PPL-02 PPL-03 PPL-06', 'people'],
    ['深度伪造和 AI 钓鱼', '高风险请求回拨核实；付款双人复核；每季度演练；30 分钟内冻结', 'PR-01 PR-02 PR-03 PR-05', 'PPL-04 PPL-05 PPL-07 PPL-08 PPL-09 PPL-10 PPL-11', 'aiattack'],
    ['离职后仍能访问，监控侵犯隐私', '离职当天停用；启用检查前告知员工并做影响评估', 'USE-R8', 'USE-13 USE-16 USE-17', ''],
  ] },
  { n: 2, name: '业务', ask: 'AI 的结论影响谁', icon: 'decision', chapters: ['08'], topics: [
    ['编造和错误信息进入决策', '只用经审批的知识源回答；附依据，置信度由模型之外的方法计算；承诺类输出由规则校验', 'BIZ-R1 BIZ-R2 PDL-R2', 'BIZ-04 BIZ-05 BIZ-07 BIZ-08 PDL-03 OUT-13', 'halluc'],
    ['偏见和歧视', '上线前做偏差评估；受影响的人可以申诉', 'BIZ-R3', 'BIZ-03 BIZ-14', 'bias'],
    ['人工复核流于形式', '登记自主等级和决策责任人；先看证据，再看 AI 结论；不可逆的决定不能全自动', 'BIZ-R4', 'BIZ-01 BIZ-02 BIZ-06 BIZ-09', 'hitl'],
    ['漂移和批量错误', '监控漂移；每月抽样质检；15 分钟内切回人工；回溯并纠正', 'BIZ-R5 BIZ-R7', 'BIZ-10 BIZ-12 BIZ-13 BIZ-15', 'robust misfit'],
    ['决定无法解释', '保存每个决定的输入、版本和依据', 'BIZ-R6', 'BIZ-11', 'robust'],
  ] },
  { n: 3, name: '应用', ask: '应用读了什么，又说出什么', icon: 'app', chapters: ['06', '12'], topics: [
    ['提示注入', '按作者给内容定信任等级；外部内容只当数据；价格、权限和动作由业务代码决定', 'APP-RS-01 APP-RS-02 APP-RS-04 APP-RS-13 BIZ-R8', 'APP-01 APP-02 APP-04 APP-06 APP-07 APP-08 APP-09 APP-15 APP-16 APP-19', 'dpi ipi'],
    ['输出有害内容，服务被用来作恶', '对外输出做内容安全检查', 'APP-RS-05 OR-08', 'OUT-10', 'harmful abuse'],
    ['越权检索和跨租户串漏', '用提问者本人的权限检索和调用工具；按租户隔离全部数据面', 'APP-RS-03 APP-RS-08 APP-RS-11 DAT-R2', 'APP-05 APP-13', 'bleed dataaccess'],
    ['系统提示泄露或被篡改', '提示中不放密钥和权限逻辑；模板进版本控制', 'APP-RS-06 APP-RS-10', 'APP-03 APP-11', 'hidden'],
    ['输出被当作代码执行', '登记输出去向；用固定结构；禁止拼接进 SQL 和命令', 'OR-01 OR-02 OR-03 OR-10', 'OUT-01 OUT-02 OUT-03 OUT-04 OUT-06', 'outhand'],
    ['数据随输出外泄', '只加载允许的图片和链接；返回前检测敏感数据；泄露后撤回', 'OR-04 OR-07', 'APP-10 OUT-05 OUT-09 OUT-14 OUT-15 OUT-16 OUT-17', 'disclose'],
    ['费用滥用和服务中断', '限制速率、长度和费用；能快速回滚和降级', 'APP-RS-07 APP-RS-12 APP-RS-14 APP-RS-15 OR-11', 'APP-12 APP-18 OUT-12', 'cost avail'],
  ] },
  { n: 4, name: 'Agent', ask: 'AI 能动手做什么', icon: 'agent', chapters: ['07', '21'], topics: [
    ['注入变成动作', '所有工具调用经过策略网关；按信任 × 风险矩阵决定；会话带污点标记', 'AGT-RS-01', 'AGT-07 AGT-08 AGT-09', 'goal ipi'],
    ['越权和不可逆操作', '工具白名单并定级；先模拟后执行；执行前备份；一键停止', 'AGT-RS-02 AGT-RS-11', 'AGT-01 AGT-02 AGT-03 AGT-06 AGT-15 AGT-16 AGT-23', 'agency toolmis'],
    ['审批疲劳', '审批界面写全信息；禁止批量批准不可逆操作；减少不必要的确认', 'AGT-RS-06', 'AGT-12 AGT-13 AGT-14', 'hitl'],
    ['工具描述投毒和 MCP 缺陷', '只装审查过的 MCP；远程要认证，本地要隔离；检查描述中的指令', 'AGT-RS-03 AGT-RS-04 AGT-RS-08 SR-03', 'AGT-04 AGT-05 AGT-18 SCM-13', 'toolpoison protocol'],
    ['多 Agent 之间错误传递', '其他 Agent 的消息按外部内容处理', 'AGT-RS-07 AGT-RS-12', 'AGT-17', 'multi cascade'],
    ['记忆和上下文被污染', '控制谁能写入长期记忆；能按来源下线内容', 'APP-RS-09', 'APP-14 APP-17', 'memory'],
    ['失控循环和异常行为', '设预算和影响上限；检测异常；定期复核工具和等级', 'AGT-RS-09 MR-13', 'AGT-11 AGT-21 AGT-22 AGT-25', 'rogue cost'],
    ['行为无法追查', '每次工具调用都写审计日志', 'AGT-RS-10', 'AGT-20', 'log'],
    ['编排平台的漏洞和错误流程', '流程导出后评审；不可信输入之后的高风险节点按信任 × 风险矩阵处理；平台放内网', 'CLD-R9', 'CLD-31 CLD-32 CLD-33 CLD-34', 'vuln'],
  ] },
  { n: 5, name: '模型', ask: '模型从哪来，会不会变', icon: 'model', chapters: ['09'], topics: [
    ['越狱和对抗输入', '不把模型的拒答当作安全边界，后果由模型之外的控制限制；每个版本先做安全评估，高风险场景做红队测试', 'MR-02', 'MDL-05 MDL-06 MDL-16', 'align evade'],
    ['恶意模型文件和数据集', '加载前校验来源并扫描；优先用不可执行的格式，不运行附带的代码', 'MR-03 SR-06 SR-10', 'MDL-04 SCM-07', 'supply'],
    ['微调投毒、后门和安全退化', '审查训练数据来源，保留数据集哈希；微调后的模型重新做安全评估', 'MR-04 MR-11', 'MDL-07', 'backdoor'],
    ['模型被窃取', '权重按机密保护；限制对外接口的速率和输出字段；退役时删除', 'MR-05 MR-08', 'MDL-10 MDL-11 MDL-19', 'theft'],
    ['静默更新和单一依赖', '固定版本；变更前回归；准备备用模型和回滚', 'MR-09 MR-10 MR-12', 'MDL-12 MDL-13 MDL-14 MDL-17 MDL-18', 'change vendor'],
    ['提供方条款不满足要求', '登记模型；做尽职调查；按结论限定数据等级', 'MR-01', 'MDL-01 MDL-02 MDL-03 MDL-15', 'vendor'],
  ] },
  { n: 6, name: '数据', ask: '什么数据进了 AI，能不能删掉', icon: 'data', chapters: ['10'], topics: [
    ['高等级数据进入低控制的模型', '按数据等级 × 部署类型矩阵放行；先最小化和脱敏；合同写明不训练', 'DAT-R1', 'DAT-01 DAT-04 DAT-06', 'privacy'],
    ['数据和知识库投毒，质量不足', '登记来源和许可；入库前审查；更新后跑回归', 'DAT-R4 SR-08', 'DAT-02 DAT-03 DAT-12 SCM-09', 'poison rag dataqual ip'],
    ['数据集共享错误', '用最小范围、只读、短期的令牌；记录血缘；泄露后隔离并通知', 'DAT-R3 IAM-RS-01', 'DAT-10 DAT-11 DAT-15', 'dataaccess'],
    ['训练数据被复述', '训练前去重并剔除个人信息；定期做提取测试', 'MR-06 DAT-R5', 'DAT-09 DAT-13 DAT-16', 'disclose'],
    ['留存过久，删除不彻底', '每类副本都有保留期；删除请求覆盖全部副本', 'DAT-R6 DAT-R9', 'DAT-14', 'datagov'],
    ['日志成为新的敏感数据', '写入前脱敏；限制访问；设保留期', 'DAT-R8 USE-R11 MO-02', 'DET-06 DET-07 DET-08', 'obs'],
    ['源代码外泄', '仓库分级；用抓包验证数据流；放诱饵凭证', 'CLD-R7', 'CLD-18 CLD-19 CLD-20 CLD-21', 'leakuse'],
  ] },
  { n: 7, name: '运行环境', ask: 'AI 跑在哪里，能连到哪里', icon: 'runtime', chapters: ['21'], topics: [
    ['服务暴露在公网，组件有漏洞', '绑定内网并启用鉴权；最小权限运行；锁定版本并限期打补丁', 'MR-07 CLD-R5 MO-06', 'MDL-09 CLD-09 CLD-11 CLD-13 CLD-44', 'vuln auth'],
    ['沙箱逃逸和非预期代码执行', '一次性隔离环境；用前体检；沙箱不可用就停止', 'CLD-R6', 'DEV-07 CLD-14 CLD-15 CLD-16 CLD-17', 'rce'],
    ['外联和横向移动', '出站默认拒绝；声明行为基线并比对；会话中不放长期凭证', 'CLD-R1', 'CLD-02 CLD-05 CLD-07 CLD-10 CLD-12', 'lateral'],
    ['AI 网关成为单点', '按关键系统管理；密钥放密钥库；演练故障', 'CLD-R10', 'CLD-35 CLD-36 CLD-37 CLD-39 CLD-46', 'avail'],
  ] },
  { n: 8, name: '治理与合规', ask: '谁负责，要守哪些规则', icon: 'govern', chapters: ['02', '03'], across: true, topics: [
    ['资产不清，没有责任人', '登记全部 AI 资产，每项写明业务和技术责任人', 'GR-02', 'GOV-01 GOV-02', 'shadow'],
    ['定级缺失或过时', '上线前定级；变更后 10 个工作日内重新定级；定期复审', 'GR-03', 'GOV-03 GOV-11 GOV-12', 'govern'],
    ['制度只在纸上', '委员会和书面审批权限；例外和风险接受都有到期日；每年做差距评估', 'GR-04 GR-06', 'GOV-05 GOV-06 GOV-07 GOV-08 GOV-09 CMP-09', 'govern'],
    ['法规义务遗漏', '维护法规清单；把义务对应到控制和责任人；确认备案；跟踪修订', 'CR-01 CR-04 CR-07', 'CMP-01 CMP-02 CMP-04 CMP-07 CMP-11', 'comply'],
    ['生成内容没有标识', '按标识办法和国家标准加显式和隐式标识', 'CR-02 OR-09', 'CMP-05', 'comply'],
    ['个人信息未评估，违规出境', '上线前做影响评估；传输前判定出境路径', 'CR-05 CR-06 DAT-R7', 'CMP-03 CMP-06', 'privacy'],
    ['记录和报告不足', '按期限保存记录；写明报告时限、对象和批准人', 'CR-03', 'CMP-08 CMP-10', 'comply log'],
  ] },
  { n: 9, name: '身份与密钥', ask: '以谁的名义，拿着什么钥匙', icon: 'identity', chapters: ['13'], across: true, topics: [
    ['权限过大的长期凭证', '短期凭证；逐项审查授权范围；高风险权限临时申请', 'IAM-RS-02 AGT-RS-05', 'IAM-02 IAM-03 IAM-05 IAM-07 AGT-10', 'priv'],
    ['混淆代理和令牌透传', '每个令牌只能用于一个下游资源', 'IAM-RS-03 IAM-RS-08', 'IAM-06', 'delegate'],
    ['共享身份，操作人不明', '每个 Agent 有独立身份；委托链中保留发起人', 'IAM-RS-04 IAM-RS-14', 'IAM-01 IAM-04 IAM-12 IAM-23', 'auth delegate'],
    ['密钥进入模型、日志或客户端', '密钥不进上下文；扫描全部载体；不发给客户端', 'IAM-RS-05 IAM-RS-10 IAM-RS-11 IAM-RS-12', 'IAM-09 IAM-11 IAM-16 IAM-17 IAM-18 IAM-20 DAT-07', 'secret'],
    ['密钥被盗用', '在提供商处限制用途和消费；用量与网关日志对账；突增告警', 'IAM-RS-06 MO-03', 'IAM-19 IAM-22 DET-12', 'secret cost'],
    ['Agent 自己批准自己', '执行和审批分开', 'IAM-RS-07', 'IAM-08', 'priv'],
    ['停用后没有回收', '每季度复核；一次吊销全部凭证；泄露时先吊销后调查', 'IAM-RS-09 IAM-RS-13', 'IAM-10 IAM-13 IAM-14 IAM-15 IAM-21', 'retire'],
  ] },
  { n: 10, name: '供应链', ask: '装了谁做的东西', icon: 'supply', chapters: ['11', '21'], across: true, topics: [
    ['供应商未经评估', '维护批准清单；用安全问卷评估', 'GR-05', 'GOV-04 USE-03', 'vendor'],
    ['恶意 Skill、插件和 MCP', '首次安装前人工审查并动态测试；只从内部仓库安装；最小权限运行', 'SR-01 SR-04 CLD-R8', 'SCM-02 SCM-03 SCM-04 SCM-05 SCM-11 SCM-16', 'toolpoison'],
    ['更新后变成恶意', '锁定版本并签名；更新等于重新准入；持续复扫', 'SR-02', 'SCM-06 SCM-12 SCM-15', 'change'],
    ['依赖包被劫持', '默认禁用安装脚本；订阅恶意包情报', 'SR-05', 'SCM-14 SCM-19', 'supply'],
    ['安装 AI 编造的包', '确认包真实存在并过冷静期；只从企业镜像安装', 'SR-07 DR-08 OR-06 PDL-R10', 'SCM-10 OUT-08', 'aicode'],
    ['出事时找不到受影响的系统', '维护 AI 物料清单；确认恶意后下架并推送撤销', 'SR-09', 'SCM-01 SCM-17 SCM-18 PDL-18', 'supply'],
    ['外部 Agent 和中转接口不可信', '准入评估；沙箱试运行并比对声明；禁止未授权中转', 'CLD-R11', 'CLD-23 CLD-24 CLD-25 CLD-26 CLD-38', 'supply'],
    ['内部市场的组件谁都能装，没人负责', '按权限和数据等级限定谁能安装；登记负责人和复审日期；先发一个团队', 'SR-11', 'SCM-21', 'supply'],
    ['组件把内部信息带出去', '上架前扫描密钥、内网地址和个人信息；对外发布要审批', 'SR-12', 'SCM-22', 'supply'],
  ] },
  { n: 11, name: '研发与交付', ask: 'AI 怎样写代码、上线和下线', icon: 'build', chapters: ['05', '20'], across: true, topics: [
    ['需求、设计和原型没有安全要求', '需求写明滥用场景和兜底；设计做威胁建模；原型不连生产数据', 'PDL-R1 PDL-R3 PDL-R5', 'PDL-01 PDL-02 PDL-04 PDL-05 PDL-06 PDL-07 PDL-15', 'design'],
    ['仓库和设计稿中的注入', '外部仓库用受限模式打开；禁止自动运行；扫描隐藏字符', 'DR-01 DR-02 DR-03 CLD-R3 PDL-R4', 'DEV-03 DEV-04 DEV-05 PDL-08 CLD-06', 'ipi'],
    ['研发 Agent 权限过大', '统一下发并锁定配置；禁止读密钥和连生产；出站只开白名单', 'DR-04 DR-05 CLD-R2', 'DEV-01 DEV-02 DEV-06 DEV-08 DEV-09 DEV-10 DEV-11 DEV-12 DEV-16', 'agency priv'],
    ['流水线中的 Agent 被利用', '处理外部输入的 Agent 不接触密钥；发布权限分开', 'DR-07 PDL-R7 PDL-R9', 'DEV-13 PDL-13 PDL-14 PDL-17 PDL-19 CLD-04', 'change priv'],
    ['生成代码有漏洞，测试被弱化', '规范写进 AI 的上下文；每个合并请求人工评审并扫描；发起人不能批准自己；弱化测试单独审批', 'DR-09 DR-10 OR-05 PDL-R6 PDL-R8', 'DEV-14 OUT-07 PDL-09 PDL-10 PDL-11 PDL-16', 'aicode'],
    ['研发工具自身被投毒', '扩展用白名单；24 小时内全员排查和卸载', 'DR-06 CLD-R4', 'CLD-08 DEV-17 DEV-19 DEV-20 DEV-21', 'supply'],
    ['运维误操作，下线不彻底', '运维 Agent 默认只读；备份用另一套权限；按清单下线', 'PDL-R11 PDL-R12', 'PDL-20 PDL-21 PDL-22 PDL-23', 'change retire'],
  ] },
  { n: 12, name: '观测与响应', ask: '能不能看见、停下和证明', icon: 'observe', chapters: ['14', '15'], across: true, topics: [
    ['没有日志，或者无法关联', '统一字段和会话标识；防篡改', 'MO-01', 'DET-01 DET-04 DET-05 DET-09', 'log'],
    ['攻击没有被发现', '部署必选检测用例；监控日志是否中断；持续做对抗测试；用隔离的诱饵发现入侵', 'MO-04 MO-05 MO-07 MO-09', 'DET-03 DET-10 DET-11 DET-13 DET-14 DET-19 DET-20', 'eval obs'],
    ['出事时停不下来', '上线前确认止损手段；先止损再调查；复盘写回规则', 'MO-08', 'DET-02 DET-15 DET-16 DET-17 DET-18', 'respond'],
    ['AI 审计误报、漏报和误关闭告警', '高危发现要有证据；人签字；写明没有检查的部分；由代码决定能否关闭告警', 'AR-01 AR-02 AR-05', 'AUD-03 AUD-04 AUD-06 AUD-07 AUD-09 AUD-10 AUD-12 AUD-13 AUD-15 AUD-16 AUD-17 AUD-25', 'eval'],
    ['安全 AI 自身泄密或被注入', '只用批准的模型读源码；被审计材料只当数据', 'AR-03 AR-04 AR-06', 'AUD-01 AUD-02 AUD-05 AUD-11 AUD-14', 'obs'],
    ['渗透测试 Agent 越界', '书面授权；在 Agent 之外限制范围和速率；1 分钟内停止', 'AR-07 AR-08 AR-09 AR-10', 'AUD-08 AUD-18 AUD-19 AUD-20 AUD-21 AUD-22 AUD-23 AUD-24', 'agency'],
  ] },
].map(l => ({ ...l, topics: l.topics.map(([name, plan, risks, controls, keys], i) => ({ id: `${l.n}-${i + 1}`, name, plan, risks: risks.split(' ').filter(Boolean), controls: controls.split(' ').filter(Boolean), keys: keys.split(' ').filter(Boolean) })) }));

/** Products and projects that show how others treat a layer: [maker, name, link, what to take from it]. Opened 2026-12. Not a recommendation. */
export const REFS = {
  1: [['微软', 'Defender for Cloud Apps', 'https://learn.microsoft.com/en-us/defender-cloud-apps/set-up-cloud-discovery', '用上网日志发现影子 AI'], ['Google', 'Workspace 账号限制', 'https://support.google.com/a/answer/1668854', '只允许登录公司账号'], ['FBI', 'IC3 付款诈骗提醒', 'https://www.ic3.gov/PSA/2023/PSA230324', '回拨已知的号码核实']],
  2: [['Evidently', 'evidently', 'https://github.com/evidentlyai/evidently', '漂移指标'], ['Fairlearn 社区', 'fairlearn', 'https://github.com/fairlearn/fairlearn', '分组比较偏差'], ['AWS', 'Bedrock 自动推理检查', 'https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-automated-reasoning-checks.html', '用规则核对回答']],
  3: [['Google', 'Model Armor', 'https://docs.cloud.google.com/model-armor/overview', '提示和回答分别检查'], ['NVIDIA', 'NeMo Guardrails', 'https://github.com/NVIDIA-NeMo/Guardrails', '输入和输出护栏'], ['微软', 'Prompt Shields', 'https://learn.microsoft.com/en-us/azure/ai-services/content-safety/concepts/jailbreak-detection', '标出外部内容的边界'], ['微软', 'Azure AI Search 文档级权限', 'https://learn.microsoft.com/en-us/azure/search/search-document-level-access-overview', '检索时按用户权限过滤']],
  4: [['Google', 'CaMeL（研究代码）', 'https://github.com/google-research/camel-prompt-injection', '控制流和不可信数据分开'], ['慢雾科技', 'MCP 安全检查清单', 'https://github.com/slowmist/MCP-Security-Checklist', '服务端、客户端和多 MCP 的检查项'], ['慢雾科技', 'OpenClaw 安全实践指南', 'https://github.com/slowmist/openclaw-security-practice-guide', '事前、事中、事后三道防线'], ['Cloudflare', 'MCP 服务门户', 'https://developers.cloudflare.com/cloudflare-one/access-controls/ai-controls/mcp-portals/', '一个入口，逐个开关工具并记录'], ['CNCF', 'Open Policy Agent', 'https://github.com/open-policy-agent/opa', '决策和执行分开']],
  5: [['NVIDIA', 'garak', 'https://github.com/NVIDIA/garak', '用探针批量测试模型'], ['微软', 'PyRIT', 'https://github.com/microsoft/PyRIT', '多轮红队测试'], ['Protect AI', 'modelscan', 'https://github.com/protectai/modelscan', '加载前扫描模型文件'], ['Sigstore', 'model-transparency', 'https://github.com/sigstore/model-transparency', '给模型签名']],
  6: [['微软', 'Purview 文档指纹', 'https://learn.microsoft.com/en-us/purview/document-fingerprinting', '用指纹识别机密文件'], ['Grab', '大模型数据分级', 'https://engineering.grab.com/llm-powered-data-classification', '按列定级，由负责人确认'], ['Cloudflare', 'AI Gateway DLP', 'https://developers.cloudflare.com/ai-gateway/features/dlp/', '在网关检查提示和回答'], ['Databricks', 'DASF', 'https://www.databricks.com/resources/whitepaper/databricks-ai-security-framework-dasf', '按组件列出数据风险']],
  7: [['Google', 'gVisor', 'https://github.com/google/gvisor', '用独立的内核层隔离'], ['AWS', 'Firecracker', 'https://github.com/firecracker-microvm/firecracker', '微型虚拟机'], ['Anthropic', 'sandbox-runtime', 'https://github.com/anthropics/sandbox-runtime', '同时限制文件和网络'], ['NVIDIA', 'AI 红队沙箱指南', 'https://developer.nvidia.com/blog/practical-security-guidance-for-sandboxing-agentic-workflows-and-managing-execution-risk', '必须有的沙箱限制']],
  8: [['云安全联盟', 'AI 控制矩阵', 'https://cloudsecurityalliance.org/artifacts/ai-controls-matrix', '控制和标准的映射'], ['VerifyWise', 'verifywise', 'https://github.com/verifywise-ai/verifywise', '登记、评审和变更记录'], ['网安标委', '人工智能安全治理框架 3.0', 'https://www.cac.gov.cn/2026-09/14/c_1791137092283345.htm', '风险分类']],
  9: [['微软', 'Entra Agent ID', 'https://learn.microsoft.com/en-us/entra/agent-id/what-is-microsoft-entra-agent-id', 'Agent 有自己的身份'], ['CNCF', 'SPIRE', 'https://github.com/spiffe/spire', '给工作负载发短期身份'], ['HashiCorp', 'Vault', 'https://github.com/hashicorp/vault', '凭证有租期，可以吊销'], ['Truffle Security', 'TruffleHog', 'https://github.com/trufflesecurity/trufflehog', '找到密钥后确认是否有效']],
  10: [['慢雾科技', 'Agent 安全审查 Skill', 'https://github.com/slowmist/slowmist-agent-security', '安装前审查来源、文件和代码'], ['腾讯朱雀实验室', 'AI-Infra-Guard', 'https://github.com/Tencent/AI-Infra-Guard', '扫描 MCP、Skill 和 AI 组件'], ['思科', 'skill-scanner', 'https://github.com/cisco-ai-defense/skill-scanner', '规则、数据流和模型一起判断'], ['Snyk', 'agent-scan', 'https://github.com/snyk/agent-scan', '盘点本机的 Agent 组件']],
  11: [['Cloudflare', 'security-audit-skill', 'https://github.com/cloudflare/security-audit-skill', '覆盖账本和独立反驳'], ['Google', 'CodeMender', 'https://deepmind.google/blog/introducing-codemender-an-ai-agent-for-code-security/', '先证明漏洞，再检查修复'], ['Trail of Bits', 'skills', 'https://github.com/trailofbits/skills', '审计、误报检查和补丁验证的 Skill'], ['GitHub', 'Copilot Agent 的限制', 'https://docs.github.com/en/copilot/concepts/agents/coding-agent/risks-and-mitigations', 'Agent 不能批准和合并'], ['AWS', 'Threat Composer', 'https://github.com/awslabs/threat-composer', '结构化的威胁建模']],
  12: [['Cloudflare', '漏洞发现流水线', 'https://blog.cloudflare.com/build-your-own-vulnerability-harness', '去重、反驳和可达性检查分开'], ['Elastic', '分诊流程的费用分析', 'https://www.elastic.co/security-labs/agentic-soc-token-budget-architecture', '每类告警一条专用流程'], ['OpenTelemetry', 'GenAI 约定', 'https://github.com/open-telemetry/semantic-conventions-genai', '统一的日志字段'], ['OASIS', 'CACAO 2.0', 'https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html', '止损剧本的格式']],
};

/** Risks that have a stock: topic → [stop the new and the updated, clear the stock, patrol, the number to watch]. A topic without a stock is not here. */
export const TRACKS = {
  '1-2': ['按类别阻断，阻断页给出批准的工具；新工具先申请，2 个工作日内答复（USE-08、CLD-45）', '用 90 天的上网日志和报销记录列出在用的工具（K02）。每个工具三选一：登记、替换、停用，30 天内处理完（GOV-13）', '每月比对日志和清单（USE-12、GOV-10）', '没有登记的工具和它们的用户数'],
  '1-3': ['扩展用白名单安装；连接器逐个审批（USE-04、USE-05）', '检查电脑上已装的扩展（K30）；连接器授权从 Google Workspace 和 Entra 导出后用工具比较（K12），其他系统从管理后台导出后由人检查。先撤销能读邮件、网盘和客户系统的', '每季度复核授权和扩展清单（USE-14）', '白名单之外的扩展数；没有人使用的授权数'],
  '2-4': ['模型、提示和阈值的变更走变更流程，保留上一版本，能回滚（PDL-22）', '给已经上线的自动决定补登记自主等级（BIZ-01）。抽查过去 3 个月的决定，影响客户和资金的先做', '每月抽样质检，持续监控漂移（BIZ-12、BIZ-13）', '抽样错误率；没有登记等级的场景数'],
  '3-1': ['上线前定级，跑一遍攻击样本；改提示、换模型、加工具后重跑（APP-01、APP-19；K05）', '列出已经上线的应用。先测同时满足三个条件的：读外部内容、能碰敏感数据、能对外发送', '每月加入新的攻击样本并重跑（DET-13）', '没有测试过的应用数；攻击成功率'],
  '3-3': ['文档入库时带上等级和权限；没有数据所有者不入库（DAT-03、APP-05；K09）', '逐个知识库比对源系统的权限。找不到所有者的先下线', '每周用低权限账号提问一组问题；检查权限同步的延迟', '越权命中的问题数；没有所有者的知识库数'],
  '4-2': ['新 Agent 先登记；新工具先定 R 等级，再进白名单（AGT-01 至 AGT-03；K07）', '导出 90 天的工具调用。没有用过的工具先去掉；R3 操作按矩阵补上人工确认或改为拒绝', '每季度复核工具清单、等级和审批记录（AGT-22）', '没有登记的 Agent 数；闲置的工具数'],
  '5-5': ['生产调用固定到具体版本；换版本前做回归（MDL-12、MDL-13）', '从网关日志找出使用别名、没有登记和即将下线的模型，逐个替换（MDL-01；K06）', '持续跑评估集；订阅下线通知（MDL-16、MDL-17）', '没有固定版本的调用比例'],
  '6-1': ['新表和新字段定级后才能接入 AI；网关按等级放行（DAT-01；K06、K10）', '先做客户域和对外系统，按列定级。没有定级的临时按 L3 处理，做法见 [26 章](26-ai-for-data-security.md)', '表结构变化时重新定级；每月用带标签的诱饵文件测试每个执行点', '没有定级的字段比例；诱饵被放行的次数'],
  '6-5': ['新建副本时写明保留期和删除方法（DAT-14）', '列出全部副本：向量库、日志、缓存、微调数据、评测集。先删除过期和没有用途的', '每季度随机抽 5 个删除请求，核对全部副本', '没有保留期的副本数；删除不彻底的次数'],
  '7-1': ['部署前检查：只绑定内网，启用鉴权，锁定版本（CLD-09、CLD-13；K26）', '从公网扫描自己的地址段，找模型服务、向量库、网关和编排平台。先关闭公网入口，再补丁', '每周从公网再扫一次；每天比对新公布的漏洞', '暴露在公网的 AI 服务数；超过补丁时限的数量'],
  '8-1': ['没有登记就不发密钥、不开网络、不进生产（GOV-01、GOV-03；K01）', '从四处反查：账单、网关日志、代码仓库、云账号。补登记责任人；没有人认领的停用', '按等级复审：S3 每季度，S2 每半年，S1 每年（GOV-11）', '没有责任人的资产数；反查和清单的差额'],
  '9-4': ['提交前和流水线中扫描，命中就阻断（IAM-11；K11）', '扫描仓库的全部历史、日志、知识库和提示模板。找到后先吊销，再清理（IAM-15）', '每天扫描新提交和新日志；每月对账（IAM-22）', '仍然有效的泄露密钥数；从发现到吊销的时间'],
  '9-7': ['新身份必须有负责人和到期日（IAM-01；K12）', '列出 90 天没有使用、没有负责人、负责人已离职的身份。先停用，观察一个业务周期，再删除', '每季度复核全部非人类身份（IAM-13）', '没有负责人的身份数；停用后仍能使用的数量'],
  '10-1': ['不在批准清单中的供应商，不处理 L3 以上数据（GOV-04）', '从合同、报销和网关日志列出在用的 AI 供应商。按数据等级排序，先补 L3 以上的评估', '每年复评；供应商出事或者改条款时立即重评', '没有评估的供应商数，按数据等级'],
  '10-2': ['安装前扫描和人工审查，只从内部市场安装（SCM-03、SCM-05；K03、K04）。**更新按新组件重新审查**（SCM-12）', '收集全部电脑和仓库中的 Skill、插件和 MCP。全部重新扫描；来源不明的先停用', '持续复扫；比对内容和工具描述的哈希（SCM-15、SCM-13）', '内部市场之外的组件数；哈希改变却没有审查的数量'],
  '10-4': ['新依赖先过冷静期；默认禁用安装脚本；锁定版本（SCM-10、SCM-14）', '为 S2、S3 系统生成组件清单，与公开的恶意包和漏洞比对（SCM-01）', '每天比对新的情报（SCM-19）', '确认一个恶意包影响谁，需要多长时间'],
  '11-3': ['统一下发并锁定配置；只有登记的工具能接入代码库（DEV-01、DEV-02；K13）', '检查全部电脑和仓库的 Agent 配置。先处理跳过确认、能读密钥、能连生产的', '每天检查配置漂移（K13）', '配置不符合基线的电脑数'],
  '11-4': ['工作流文件的改动由指定的人评审（CLD-06；K32）', '扫描全部仓库的工作流。先改"读外部输入，又持有密钥"的（PDL-17）', '每周重扫；检查令牌权限和没有使用的密钥', '同时读外部输入和持有密钥的工作流数'],
  '11-5': ['合并前扫描和评审，只看这次的改动；新的高危不合并（OUT-07、DEV-14；K23）', '做一次全仓库深度扫描。按可达性和数据等级排队，每周固定处理的数量，做法见 [25 章](25-ai-for-code-security.md)', '每月重扫；抽查被过滤的告警；重复出现的漏洞写成规则（AUD-15）', '超期的高危漏洞数；同类漏洞的复发率'],
  '12-1': ['S2、S3 系统接入日志后才能上线（DET-01）', '列出没有接入日志的系统。按 S 等级补接，字段统一（DET-04）', '每天检查日志有没有中断；每季度从头追查一次真实会话（DET-11）', '没有接入日志的系统数；追查不到的会话数'],
};

/** Root causes: why the risks of the topics exist, and what removes the condition. Each topic has one root cause.
 *  [name, why, the question to ask in a review, what removes the cause, its controls (必须, at least one in the baseline of chapter 18), what only lowers the odds, its controls, topics]. */
// 根本的办法 (cuts) removes a condition, bounds the damage, or makes it visible and reversible. A control that only lowers a probability belongs to 只能减轻 (eases). effects.mjs says which.
export const ROOTS = [
  ['模型会被读到的文字说服', '模型把指令和数据放在同一段文字里处理，分不清谁在下命令。系统提示、护栏和训练只能降低成功率，不能保证', '模型被骗以后，最多能做什么？',
    '不让模型的判断决定后果。动作由模型之外的网关按来源和风险放行；不可信内容派生的结果也保留原来的等级；权限和价格由业务系统决定，密钥不放进提示', 'AGT-07 AGT-08 AGT-09 APP-08 APP-11',
    '把不可信内容与指令隔开、输入和输出护栏、注入检测、扫描隐藏字符、红队测试', 'APP-07 APP-09 APP-16 DEV-05 SCM-13 MDL-05', '3-1 3-2 3-4 4-1 4-5 4-6 4-9 5-1 6-2 11-2 12-5',
    '输出本身就是后果时，没有动作可以拦，例如面向公众生成的文字。这时只能保证上下文中只有读者有权看的内容；有害内容靠护栏减轻，剩下的由责任人作为残余风险接受'],
  ['输出没有被证明是对的', '模型的回答很流畅，但可能是编的。它对自己有多大把握，也是它说的。没有核对的结论一旦生效，就成了事实', '输出生效之前，谁或哪个程序核对过？',
    'AI 的输出只是提议。生效之前由程序核对（规则、结构、测试），或者由负责的人看证据后决定。越不可逆，核对越严', 'BIZ-06 BIZ-08 OUT-02 OUT-04 OUT-08 PDL-10 AUD-07 AUD-25',
    '提高准确率、两个模型交叉检查、安装前核对依赖包、抽样质检', 'SCM-10 BIZ-04 AUD-10 BIZ-12', '2-1 2-2 3-5 9-6 10-5 11-1 11-5 12-4',
    '程序只能核对说出来的结论，核对不了没有说出来的。漏报和偏见无法逐条证明：漏报靠抽样复核已关闭的告警和漏报复盘（AUD-16），偏见靠按群体统计结果（BIZ-13）'],
  ['权限和资源比任务大', 'AI 常用服务账号或长期密钥运行，能做的事远多于这次任务。被骗或出错时，损失取决于它手里有什么，不取决于它想做什么', '它的权限比这次任务需要的多吗？',
    '权限等于发起人的权限、任务需要的范围和时限三者的交集。凭证短期，只对一个资源有效；出站默认拒绝；费用、次数和预算有上限；危险的事在隔离环境中做', 'APP-05 APP-12 IAM-05 IAM-06 AGT-02 AGT-11 CLD-10 CLD-14 DEV-12',
    '检测异常行为、定期复核权限', 'AGT-21 AGT-22 IAM-13 USE-14', '1-3 3-3 3-7 4-2 4-7 6-3 7-1 7-2 7-3 7-4 9-1 9-2 9-5 11-3 11-4 11-7 12-6',
    '交集的上限是发起人的权限。发起人本人就是攻击者时，交集不会变小。内部人滥用靠职责分离、两人批准和日志发现（PPL-05、DET-01）'],
  ['数据复制以后丢了原来的锁', '数据进了 AI 就会被复制：粘贴到外部服务，切片进向量库，写进日志和缓存，学进模型。原来的权限、等级和保留期不会自动跟着走', '数据被复制到了哪里，每个副本有没有等级和保留期？',
    '等级和权限跟着数据走。派生物继承来源的最高等级，检索按源系统的权限过滤；每类副本有保留期；数据离开时按等级和去向放行；不需要的数据不交给 AI', 'DAT-01 DAT-06 DAT-11 DAT-14 USE-01 USE-07 APP-10 IAM-09 CMP-06',
    '检测输出和组件中的敏感数据、提取测试、诱饵和指纹', 'SCM-22 OUT-09 DAT-13 CLD-19 CLD-21', '1-1 3-6 5-4 5-6 6-1 6-4 6-5 6-6 6-7 8-6 9-4 10-9',
    '学进模型的数据删不掉，只能重新训练或停用模型。脱敏也挡不住模型复述少见的字符串，所以微调模型降级之前要做提取测试（DAT-11、DAT-13）'],
  ['用的东西是别人做的，而且会变', '模型文件、插件、MCP、依赖包、扩展和 AI 服务都来自外部。很多装上就能运行代码，更新时还会换内容。公共市场的扫描会漏掉恶意内容', '用到的组件从哪里来，更新时谁审查？',
    '只从内部仓库获取，锁定版本和哈希，批准只对一个哈希有效；默认不运行安装脚本；只发给需要的人，以最小权限运行；登记用在哪里，出事时一次下架', 'GOV-04 SCM-05 SCM-06 SCM-07 SCM-11 SCM-14 SCM-21 SCM-01 SCM-18',
    '首次使用和每次更新的审查、自动复扫、情报订阅、运行时监控', 'SCM-03 SCM-12 SCM-15 SCM-16 SCM-19 DEV-17', '4-4 5-2 5-3 10-1 10-2 10-3 10-4 10-6 10-7 10-8 11-6',
    '内部仓库只管得住企业自己下载的东西。SaaS 服务端用的模型和插件由供应商控制，企业锁不住版本，只能靠准入评估、合同和监控（GOV-04）'],
  ['行为会在没有人改代码时改变', '模型版本、提示、知识库、供应商条款和法规都会变。变了以后，上线时的评估就失效了，但没有人收到通知', '模型、提示或数据变了，谁会知道？',
    '能固定的都固定。模型版本、提示和工具进版本控制。每次变更当作一次发布，先给一部分用户，并保留上一版本', 'MDL-12 PDL-22 APP-03',
    '变更前回归、变更后重新定级、跟踪法规、持续评估、漂移监控、订阅变更通知', 'MDL-13 GOV-12 CMP-11 MDL-16 BIZ-13 MDL-17 DAT-12', '2-4 5-5 8-2 8-4',
    '固定名称不等于固定行为。提供方可能在同一个版本下调整安全过滤、量化或路由；员工用的 SaaS 助手通常不能固定版本。这些情况只能靠持续评估发现变化（MDL-16、BIZ-13）'],
  ['看不见，也停不下来', '没有登记的 AI、没有日志的调用、没有负责人的身份，不会出现在任何检查中。出事时不知道影响到谁，也找不到开关', '它在清单里吗？出事时能查到，并且停下来吗？',
    '把资源和登记绑在一起。没有登记就不发密钥、不开网络、不进生产。每个资产有负责人。每次调用写可关联的日志。上线前确认能停下来', 'GOV-01 GOV-02 GOV-03 DET-01 DET-05 AGT-20 DET-02 DET-16 IAM-14',
    '发现影子 AI、监控日志是否中断、定期复审', 'GOV-10 USE-12 DET-11 GOV-11', '1-2 1-6 2-5 4-8 8-1 8-3 8-7 9-3 9-7 12-1 12-2 12-3',
    '登记只覆盖愿意登记的人。绕过登记的影子 AI，只能从出口流量、费用和浏览器扩展中发现（GOV-10、USE-12）'],
  ['人会相信看起来真的东西', '逼真的声音、流畅的回答和一连串审批请求，都会让人跳过核对。培训能提高警觉，改变不了这个习惯', '人做决定时，依据的是另一条渠道核实过的事实吗？',
    '重要的决定不只靠一个人的眼睛。通过另一条渠道回拨核实；付款由系统强制两个人批准；一次批准只对一个动作有效', 'PPL-04 PPL-05 AGT-13',
    '审批界面先给证据，再给 AI 的结论；完整显示要批准的动作；AI 生成的内容加标识；培训、钓鱼演练、提醒员工复核', 'BIZ-09 AGT-12 CMP-05 PPL-01 PPL-08 USE-10', '1-4 1-5 2-3 4-3 8-5',
    '两个人看的是同一份伪造材料时，两人批准也会失效。所以复核人要看原始证据和事先登记的联系方式，不能只看请求中给的材料（PPL-04、BIZ-09）'],
].map(([name, why, ask, cut, cutIds, ease, easeIds, ts, limit], i) => ({ n: i + 1, name, why, ask, cut, cuts: cutIds.split(' '), ease, eases: easeIds.split(' '), topics: ts.split(' '), limit }));

export const topics = LAYERS.flatMap(l => l.topics.map(t => ({ ...t, layer: l })));
/** Framework items with the topics that hold them. An item whose keys are all outside gets the reasons instead. */
export const items = FRAMEWORKS.flatMap(f => f.items.map(([id, name, keys]) => {
  const ks = keys.split(' ');
  return { f: f.key, id, name, topics: topics.filter(t => t.keys.some(k => ks.includes(k))).map(t => t.id), out: ks.filter(k => k in OUTSIDE), unknown: ks.filter(k => !(k in OUTSIDE) && !topics.some(t => t.keys.includes(k))) };
}));

/** Problems as text. `controls` and `risks` are all numbers defined in the chapters. */
export function audit(controls, risks) {
  const bad = [], once = (all, pick, what) => {
    const n = {}; for (const t of topics) for (const x of pick(t)) (n[x] ??= []).push(t.id);
    for (const x of all) if (!n[x]) bad.push(`分层：${what} ${x} 没有归入任何主题（handbook/site/build/layers.mjs）`);
    for (const [x, ts] of Object.entries(n)) { if (ts.length > 1) bad.push(`分层：${what} ${x} 同时在主题 ${ts.join('、')}`); if (![...all].includes(x)) bad.push(`分层：主题 ${ts} 引用不存在的${what} ${x}`); }
  };
  for (const l of LAYERS) { const r = REFS[l.n] ?? []; if (r.length < 3) bad.push(`分层：第 ${l.n} 层 ${l.name} 的参考产品少于 3 个`); for (const x of r) if (x.length !== 4 || !x.every(Boolean) || !x[2].startsWith('https://')) bad.push(`分层：第 ${l.n} 层的参考 ${x[1]} 缺少名称、链接或说明`); }
  for (const [id, x] of Object.entries(TRACKS)) { if (!topics.some(t => t.id === id)) bad.push(`分层：三条线引用不存在的主题 ${id}`); if (x.length !== 4 || !x.every(Boolean)) bad.push(`分层：主题 ${id} 的三条线没有写全`); for (const c of x.join().match(/[A-Z]{3}-\d\d/g) ?? []) if (![...controls].includes(c)) bad.push(`分层：主题 ${id} 的三条线引用不存在的控制 ${c}`); }
  for (const l of LAYERS) if (!l.topics.some(t => TRACKS[t.id])) bad.push(`分层：第 ${l.n} 层 ${l.name} 没有一个场景写明三条线`);
  once(controls, t => t.controls, '控制'); once(risks, t => t.risks, '风险');
  const rootOf = {}; for (const r of ROOTS) for (const t of r.topics) (rootOf[t] ??= []).push(r.n);
  for (const t of topics) if ((rootOf[t.id] ?? []).length !== 1) bad.push(`根因：风险 ${t.id} ${t.name} 应该只有一个根本原因，现在是 ${rootOf[t.id] ?? '没有'}`);
  for (const r of ROOTS) if (!r.limit) bad.push(`根因 ${r.n} ${r.name} 没有写边界：根本的办法在什么情况下不够`);
  for (const r of ROOTS) { for (const t of r.topics) if (!topics.some(x => x.id === t)) bad.push(`根因 ${r.n} 引用不存在的风险 ${t}`); for (const c of [...r.cuts, ...r.eases]) if (![...controls].includes(c)) bad.push(`根因 ${r.n} 引用不存在的控制 ${c}`); }
  for (const i of items) { if (i.unknown.length) bad.push(`分层：${i.f} 的 ${i.id} 用了没有主题的类别 ${i.unknown}`); if (!i.topics.length && !i.out.length) bad.push(`分层：${i.f} 的 ${i.id} ${i.name} 没有归入主题，也没有写明范围外的原因`); }
  return bad;
}
