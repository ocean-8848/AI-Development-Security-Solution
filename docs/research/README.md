# 调研资料

这个目录有两类文件，读法不同：

- **持续维护的文件**：随产品一起更新，内容代表现在。
- **调研快照**：记录某一天查到的公开资料，写明截止日期，以后不再更新。它用来追溯结论从哪里来，不代表现在的情况。事实变了，就写一份新的快照，或者收录到[研究动态](../../handbook/data/radar/items.json)，不改旧的快照。失效的链接和错字可以改。

## 目录（持续维护）

| 文件 | 内容 |
|---|---|
| [components.md](components.md) | 34 个组件：参考产品、借鉴点、不采用的部分、来源 |

## 调研快照

| 文件 | 截至 | 内容 |
|---|---|---|
| [findings-2026-12-08.md](findings-2026-12-08.md) | 2026-12-08 | 自研组件之前的调研结论：主要结论、对设计的影响、没有覆盖的内容 |
| [risk-points.md](risk-points.md) | 2026-12-07 | 11 个新增关注点：事实、公开事件、对应的控制和组件 |
| [app-secrets.md](app-secrets.md) | 2026-12-07 | AI 应用的密钥管理：提供商能力、客户端令牌、事件和交付方式 |
| [product-risks.md](product-risks.md) | 2026-12-07 | 产品自身的风险和行业难点：检索范围、采用的事实、没有采用的数字 |
| [agent-payments.md](agent-payments.md) | 2026-12-15 | 交易和支付 Agent：八个方向的评审结论、协议对照和无人值守的边界 |
| [scenario-coverage.md](scenario-coverage.md) | 2026-12-26 | 12 个企业场景的覆盖情况、实测发现的 33 个缺陷和它们现在的状态、分阶段的建设方案 |
| [gap-analysis-2026-12-26.md](gap-analysis-2026-12-26.md) | 2026-12-26 | 57 个候选差距的核对结果：误报的通过、四项平台服务、没有办法的场景、可用的开源工具和建议的顺序 |
| [agentic-acceptance-2026-12-26.md](agentic-acceptance-2026-12-26.md) | 2026-12-26 | 智能体系统的安全验收和测评：现有方案、工具，ADSS 的补齐设计和分步 |
| [axivow.md](axivow.md) | 2026-12-15 | Axivow 的源码对照：哪些设计值得采用，哪些不采用 |
| [big-company-ai-security.md](big-company-ai-security.md) | 2026-12-26 | 腾讯、阿里、字节、微软的 AI 基础设施和安全能力，与本方案的差距和补充 |
| [market-acquisitions.md](market-acquisitions.md) | 2026-12-08 | 2024 至 2026 年 AI 安全市场的主要并购事件 |
| [notes-cloud-and-external-agents.md](notes-cloud-and-external-agents.md) | 2026-12-07 | 检索笔记原文（英文）：云端 Agent、部署、云 IDE、外部 Agent、Skill 市场、工作流 |
| [notes-gateway-and-accounts.md](notes-gateway-and-accounts.md) | 2026-12-07 | 检索笔记原文（英文）：模型网关、公司账号、浏览器 AI、运行环境 |
| [notes-ai-for-security.md](notes-ai-for-security.md) | 2026-12-08 | 检索笔记原文（英文）：AI 用于安全运营、代码安全、终端安全 |
| [notes-company-tencent.md](notes-company-tencent.md) | 2026-12-26 | 检索笔记：腾讯 |
| [notes-company-alibaba.md](notes-company-alibaba.md) | 2026-12-26 | 检索笔记：阿里、蚂蚁 |
| [notes-company-bytedance.md](notes-company-bytedance.md) | 2026-12-26 | 检索笔记：字节、火山引擎 |
| [notes-company-microsoft.md](notes-company-microsoft.md) | 2026-12-26 | 检索笔记：微软 |
| [notes-open-source-gateways.md](notes-open-source-gateways.md) | 2026-12-26 | 检索笔记：开源 AI 网关的扩展接口和默认行为 |
| [ai-attack-agents-2026-12-27.md](ai-attack-agents-2026-12-27.md) | 2026-12-27 | 防范 AI 自主入侵：攻击怎样变了、五层办法、不做反向入侵的理由、诱饵工具的设计和验收标准 |
| [artexpot-2026-12-27.md](artexpot-2026-12-27.md) | 2026-12-27 | ArtexPot 的方案和原理，为什么不采用，可以借鉴什么 |
| [notes-products-pentest.md](notes-products-pentest.md) | 2026-12-08 | 检索笔记原文（英文）：AI 渗透测试产品的设计、效果和局限 |
| [notes-products-soc.md](notes-products-soc.md) | 2026-12-08 | 检索笔记原文（英文）：安全运营产品的设计、效果和局限 |
| [notes-products-code.md](notes-products-code.md) | 2026-12-08 | 检索笔记原文（英文）：代码安全产品的设计、效果和局限 |
| [notes-products-data.md](notes-products-data.md) | 2026-12-08 | 检索笔记原文（英文）：数据安全和合规产品的设计、效果和局限 |
| [notes-products-domains.md](notes-products-domains.md) | 2026-12-08 | 检索笔记原文（英文）：终端、云、身份、网络、情报、响应、反欺诈、意识和供应商的设计、效果和局限 |

## 1. 方法和可信度

检索在写对应组件之前完成。各份资料由检索笔记整理，成文在组件之后。大部分资料由检索代理读取并汇总，没有逐条由人复核。

| 标记 | 含义 |
|---|---|
| 无标记 | 检索时打开过原始页面：厂商文档、源代码、安全公告或论文摘要 |
| 〔二手〕 | 只见于新闻、转述或搜索摘要 |
| 〔自报〕 | 数字来自厂商自己的产品或研究，没有独立验证 |
| 〔未核实〕 | 来源互相矛盾，或者没有找到原始来源 |

使用这些资料中的数字做决定之前，先打开原始来源。版本号、许可证和漏洞状态变化很快。
