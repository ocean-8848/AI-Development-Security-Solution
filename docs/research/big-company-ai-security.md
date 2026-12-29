# 腾讯、阿里、字节、微软的 AI 基础设施和安全能力：我们缺什么

> 调研快照，截至 2026-12-26，不再更新。

截至 2026 年 12 月 26 日。本报告回答一个问题：**如果我们是这样的公司，会有哪些 AI 基础设施和安全产品，本方案缺哪些，已经补上哪些？**

> ⚠️ 警告：四家公司的商业产品大多标为〔二手〕。原因：本次检索的环境打不开它们的产品文档。开源项目读的是源代码。写进采购材料之前，先打开原始页面。

原始笔记：[腾讯](notes-company-tencent.md)、[阿里和蚂蚁](notes-company-alibaba.md)、[字节](notes-company-bytedance.md)、[微软](notes-company-microsoft.md)、[开源网关](notes-open-source-gateways.md)。

## 1. 它们有什么

| 层 | 腾讯 | 阿里、蚂蚁 | 字节 | 微软 | 本方案的组件 |
|---|---|---|---|---|---|
| 模型平台 | TokenHub〔二手〕 | 百炼、PAI〔二手〕 | 火山方舟 | Foundry〔二手〕 | 不做，采购 |
| 模型网关 | 云原生智能网关〔二手〕 | Higress（开源） | AgentKit Model Gateway | API Management 的 AI 网关 | K06 |
| 安全网关 | AI Agent 安全网关、LLM-WAF〔二手〕 | AI 安全护栏〔二手〕 | 大模型应用防火墙、AI 安全网关〔二手〕 | Prompt Shields；Global Secure Access | K06、K07、K08 |
| Agent 平台 | ADP〔二手〕 | AgentScope、AgentTeams（开源） | AgentKit、Coze Studio、DeerFlow | Agent Framework（开源） | K07 用插件接入 |
| 插件登记 | ADP 企业 Skill 专区、SkillHub〔二手〕 | Nacos AI Registry（开源） | Skill Space | API Center | K03、K04 |
| 沙箱 | CubeSandbox（开源） | OpenSandbox（开源） | AIO Sandbox（开源） | Windows Agent 会话（预览） | K14 |
| 出站和凭证 | CubeEgress（开源） | OpenSandbox 的凭证注入 | vArmor（开源） | Global Secure Access | K11、K15 |
| Agent 身份 | Agent Runtime 的身份凭证〔二手〕 | Agent Identity〔二手〕 | 智能体身份和权限管理平台 | Entra Agent ID | K12 |
| 终端 | iOA〔二手〕 | 没有找到 | 飞连〔二手〕 | Defender、Purview | K02、K13，执行部分采购 |
| 漏洞和红队 | AI-Infra-Guard（开源） | 没有找到专门工具 | Agent Miner〔二手〕 | PyRIT（开源） | K05、K26、K29 |

同一个结论在四家都成立：**模型网关管调用，安全网关管内容，Agent 网关管动作，身份管谁在做。** 没有一家用一个产品做完四件事。

公众号文章[《AI Security Gateway —— AI 安全网关》](https://mp.weixin.qq.com/s/BacZuFDmo0FIzPwDbivOig)（Path Forward AI，2026-12-01，个人观点）把安全网关的能力分成五组：提示安全、数据安全、内容安全、AI 应用安全、策略和监控。对照后，本方案缺四项：系统提示泄露检测、自定义的内容策略、普通链接检查，以及按用户、部门、应用和模型统一绑定的策略。

## 2. 缺什么，补了什么

"已补"表示代码已经写好并有自动化测试。做到的程度和局限写在产品页。

| 缺少的能力 | 谁有 | 怎样补 | 状态 |
|---|---|---|---|
| 读过敏感数据后，限制能调用的工具 | 微软 FIDES、字节 AgentSentry〔二手〕 | 自研，扩展 [K07](../../handbook/content/capabilities/runtime/P04-runtime.md#k07)：数据等级和去向 | 已补 |
| 系统提示泄露、内容策略、链接检查 | 上文的文章；各家安全网关 | 自研，扩展 [K08](../../handbook/content/capabilities/runtime/P04-runtime.md#k08) 和 K06：`content_policy` | 已补 |
| Agent 不持有真实凭证 | 腾讯 CubeEgress、阿里 OpenSandbox、字节 vArmor | 自研，扩展 [K15](../../handbook/content/capabilities/runtime/P04-runtime.md#k15)：`credential-proxy` | 已补 |
| 多个 Agent 之间的委托链；用户和 Agent 都有权才放行；负责人离职后停止 | 字节、阿里〔二手〕、微软 | 自研，扩展 [K12](../../handbook/content/capabilities/runtime/P04-runtime.md#k12) | 已补 |
| AI 组件的已知漏洞 | 腾讯 AI-Infra-Guard | 自研匹配，数据用公开的 OSV，扩展 [K26](../../handbook/content/capabilities/posture/P05-posture.md#k26) | 已补 |
| 中转服务改写内容的检测 | 腾讯 AI-Infra-Guard | 自研，扩展 [K29](../../handbook/content/capabilities/posture/P05-posture.md#k29)：`--probe --content` | 已补 |
| Higress 配置检查 | 没有找到专门工具 | 自研，扩展 K29 | 已补 |
| 写入长期记忆的检查 | 腾讯、阿里的开源项目 | 自研，扩展 [K03](../../handbook/content/capabilities/supply-chain/P03-supply-chain.md#k03)：规则 T009 和 Hook | 已补 |
| 在 LiteLLM、agentgateway、Portkey、Higress 中使用我们的检查 | 四个网关都留了接口 | 补充开源产品：`content-protection gateway-guardrails` | 已补 |
| 在 ContextForge 和 DeerFlow 中使用我们的裁决 | 两个平台都留了插件接口 | 补充开源产品：`tool-gateway platform-decisions` | 已补 |
| 没有攻击者时的失控、多轮攻击 | 腾讯、微软 PyRIT | 接入 PyRIT，扩展 K05 | 没有做 |
| 把不可信内容放进变量，由没有工具的模型处理 | 微软 FIDES | 扩展 K07 | 没有做 |
| Coze Studio、AIO Sandbox 和 DeerFlow 的默认口令检查 | — | 扩展 K26 | 没有做 |
| 在 Nacos 的发布流水线中使用 K03 | 阿里 Nacos | 兼容它的扫描命令 | 没有做 |

## 3. 不做什么

| 能力 | 不做的原因 | 建议 |
|---|---|---|
| 自己训练护栏模型 | 差的是数据和算力。规则版已有，仍会漏过没有攻击用语的注入 | 用 K08 的接口接入开源或商业模型，再用 K05 测量 |
| 机密推理和远程证明 | 需要专用硬件。离线只能测假的证明，会给人错误的安全感 | 向云厂商采购 |
| 终端上拦截进程和文件 | 需要终端驱动 | 采购 EDR 或终端管理产品 |
| 解密 TLS 的网络代理 | 需要向全部电脑下发证书 | 采购 SASE 产品。凭证代理不解密 TLS 也能工作 |
| eBPF 观测 | 需要 root 权限和特定内核 | 导入现有工具的事件 |
| 又一个登记中心 | K01 和 K04 已有 | — |

## 4. 检索和实测中得到的教训

1. **网关的护栏默认常常不拦截。** 在真实的 LiteLLM、Portkey 和 agentgateway 上测过：不改默认设置，流式回答先到达用户，或者完全不检查。K29 现在检查 LiteLLM 和 Higress 的这类设置。
2. **多数护栏只看文字，不看工具调用。** agentgateway 的 webhook 和 Higress 的护栏插件都不送工具调用。只依赖它们时，Agent 仍能执行危险操作。
3. **插件加载失败时，平台可能照常运行。** ContextForge 的默认值就是这样。上线前要测一次"插件坏掉时会怎样"。
4. **信任等级只管坏内容进来，不管敏感数据出去。** 实测：会话读过薪资数据后，原来的 K07 仍允许把它换个说法写进网页搜索。两个方向要分别跟踪。

## 5. 没有验证

- 没有试用四家公司的任何商业产品。
- 已补的能力没有在真实企业环境运行过。每项的验证范围见产品页的"验证"一栏。
- 商业产品的功能更新快。本报告的"谁有"一栏只代表检索日期的公开资料。
