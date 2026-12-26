# 调研报告

截至 2026 年 12 月 8 日的公开资料。本报告回答一个问题：**自己写每个组件之前，已有的产品是怎样做的，哪些做法值得借鉴？**

| 文件 | 内容 |
|---|---|
| [components.md](components.md) | 33 个组件：参考产品、借鉴点、不采用的部分、来源 |
| [risk-points.md](risk-points.md) | 11 个新增关注点：事实、公开事件、对应的控制和组件 |
| [app-secrets.md](app-secrets.md) | AI 应用的密钥管理：提供商能力、客户端令牌、事件和交付方式 |
| [product-risks.md](product-risks.md) | 产品自身的风险和行业难点：检索范围、采用的事实、没有采用的数字 |
| [big-company-ai-security.md](big-company-ai-security.md) | 腾讯、阿里、字节、微软的 AI 基础设施和安全能力，与本方案的差距和补充 |
| [market-acquisitions.md](market-acquisitions.md) | 2024 至 2026 年 AI 安全市场的主要并购事件 |
| [notes-cloud-and-external-agents.md](notes-cloud-and-external-agents.md) | 检索笔记原文（英文）：云端 Agent、部署、云 IDE、外部 Agent、Skill 市场、工作流 |
| [notes-gateway-and-accounts.md](notes-gateway-and-accounts.md) | 检索笔记原文（英文）：模型网关、公司账号、浏览器 AI、运行环境 |
| [notes-ai-for-security.md](notes-ai-for-security.md) | 检索笔记原文（英文）：AI 用于安全运营、代码安全、终端安全 |
| [notes-company-tencent.md](notes-company-tencent.md) | 检索笔记：腾讯 |
| [notes-company-alibaba.md](notes-company-alibaba.md) | 检索笔记：阿里、蚂蚁 |
| [notes-company-bytedance.md](notes-company-bytedance.md) | 检索笔记：字节、火山引擎 |
| [notes-company-microsoft.md](notes-company-microsoft.md) | 检索笔记：微软 |
| [notes-open-source-gateways.md](notes-open-source-gateways.md) | 检索笔记：开源 AI 网关的扩展接口和默认行为 |
| [notes-products-pentest.md](notes-products-pentest.md) | 检索笔记原文（英文）：AI 渗透测试产品的设计、效果和局限 |
| [notes-products-soc.md](notes-products-soc.md) | 检索笔记原文（英文）：安全运营产品的设计、效果和局限 |
| [notes-products-code.md](notes-products-code.md) | 检索笔记原文（英文）：代码安全产品的设计、效果和局限 |
| [notes-products-data.md](notes-products-data.md) | 检索笔记原文（英文）：数据安全和合规产品的设计、效果和局限 |
| [notes-products-domains.md](notes-products-domains.md) | 检索笔记原文（英文）：终端、云、身份、网络、情报、响应、反欺诈、意识和供应商的设计、效果和局限 |

## 1. 方法和可信度

检索在写对应组件之前完成。本报告由检索笔记整理，成文在组件之后。大部分资料由检索代理读取并汇总，没有逐条由人复核。

| 标记 | 含义 |
|---|---|
| 无标记 | 检索时打开过原始页面：厂商文档、源代码、安全公告或论文摘要 |
| 〔二手〕 | 只见于新闻、转述或搜索摘要 |
| 〔自报〕 | 数字来自厂商自己的产品或研究，没有独立验证 |
| 〔未核实〕 | 来源互相矛盾，或者没有找到原始来源 |

使用本报告的数字做决定之前，先打开原始来源。版本号、许可证和漏洞状态变化很快。

## 2. 主要结论

1. **没有一个产品覆盖全流程。** 模型网关、护栏、扫描器和治理平台各管一段。缺少的是把它们连起来的两样东西：同一个资产编号，同一条事件日志。本方案的 MVP 从这里开始做。
2. **识别攻击是概率性的，限制后果是确定性的。** 护栏、注入分类器和 spotlighting 都会漏报。工具权限、出站白名单和凭证隔离不依赖识别。MVP 把阻断放在后者，把前者当作信号。
3. **黑名单反复失败。** pickle 扫描器在 2025 至 2026 年多次被绕过。MVP 对 pickle 使用白名单。
4. **隐私开关和忽略文件不是控制。** ZCode 事件中，界面开关没有停止上传。Cursor 的文档说明终端和 MCP 工具不遵守忽略文件。只有抓包和出站控制能验证。
5. **安全组件本身是高价值目标。** LiteLLM 在 2026 年两次被投毒，并有多个漏洞进入 CISA KEV。网关要锁定摘要、不暴露公网、及时更新。
6. **沙箱逃逸有共同模式。** 沙箱内的进程写下一个文件，沙箱外的可信进程随后执行它。所以 Agent 不能写自己的配置文件、Hook 和 Git 配置。
7. **同一个身份既写代码又部署，是最贵的错误。** Replit、PocketOS 和 Cline 三个事件都有这个条件。
8. **审计的瓶颈从发现变成验证和修复。** AI 让发现变得便宜，没有让验证变得便宜。没有任何公开研究能证明一次 AI 审计已经找全漏洞。
9. **有效的安全 AI 有相近的结构。** 规则先过滤，代码取证，范围很窄的模型判断，独立核对，最后由代码或人决定。见第 22 至 29 章。

## 3. 调研对设计的影响

| 常见做法 | 调研后采用的做法 | 组件 |
|---|---|---|
| 阻断 AI 域名就能管住个人账号 | 公司账号和个人账号使用相同域名，改用租户限制请求头和客户端强制登录 | K30 |
| `forceLoginOrgUUID` 足够限制 Claude Code | 它不限制其他模型提供方，增加 `allowedProviders` | K13、K30 |
| Bedrock 只需拒绝 `bedrock:CallWithBearerToken` | 新端点有独立的动作，同时拒绝 `bedrock-mantle:CallWithBearerToken` | K30 |
| 模型文件扫描使用危险函数黑名单 | 改为白名单 | K03 |
| 设置代理变量就能限制出站 | 程序可以忽略变量；沙箱在系统层只允许连接代理 | K14、K15 |
| 新组件扫描通过就可用 | 增加冷静期；恶意包常在数小时到数天内被发现 | K04 |
| 红队只报告攻击成功率 | 同时报告过度拒答率，否则"全部拒绝"得满分 | K05 |
| AI 审计结果按位置计分 | 同时要求弱点类型一致 | K20 |

## 4. 没有覆盖的内容

- 没有试用任何商业产品。对它们的描述来自公开文档。
- Jules、Devin、v0、Bolt、Coze、Firebase Studio 和 Cloud Studio 没有找到足够的原始资料。
- 没有读到 GB 45438-2025 的标准原文。字段来自云厂商文档。
- DSH 的 `SAFETY.md` 没有打开成功。它的沙箱和遥测行为没有核实。
- 没有找到经过核实的 AI 运维 Agent 事故复盘。
