# 新增关注点调研

> 调研快照，截至 2026-12-07，不再更新。

标记的含义见[调研资料](README.md)第 1 节。控制要求见[第 21 章](../../handbook/content/solution/lifecycle/21-cloud-deployment-external-ai.md)。更多链接见两份检索笔记。

| 关注点 | 章节 | 组件 |
|---|---|---|
| 1 云端 AI 助手编码和部署 | 21 章 4.1 | K32、K23、K12 |
| 2 AI 应用部署：行为和网络边界 | 21 章 4.3 | K26、K15 |
| 3 云端 AI IDE | 21 章 4.2 | K32 |
| 4 代码泄密 | 21 章 4.5 | K10、K11、K15 |
| 5 引入外部 AI Agent | 21 章 4.6 | K28、K14 |
| 6 自建 Skill 市场 | 21 章 4.7 | K04、K03 |
| 7 AI 工作流编排 | 21 章 4.8 | K27 |
| 8 开源模型网关 | 21 章 4.9 | K29 |
| 9 自建 AI 网关 | 21 章 4.9 | K06、K29 |
| 10 影子 AI：网页助手、浏览器助手、个人账号 | 21 章 4.10 | K30、K02 |
| 11 Agent 运行环境 | 21 章 4.4 | K31、K14 |

## 1. 云端 AI 助手编码和部署

- 各平台的默认出站不同。Claude Code 云端会话默认为有限白名单。Copilot 云端 Agent 默认开启防火墙，但只覆盖 Bash 工具启动的进程。Cursor 说明白名单不是硬边界。
- Claude Code 的 GitHub 代理不把真实凭证放进虚拟机，但不限制可以更新哪些分支。所以仍然需要分支保护。
- 事件：Replit Agent 在冻结期删除生产数据库（2025-07，主要来自当事人陈述）。PocketOS 的 Agent 使用权限过大的平台令牌，9 秒内删除生产库和备份（2026-04，当事人陈述）。
- 来源：[Claude Code 云端环境](https://code.claude.com/docs/en/cloud-environments.md)、[Copilot 防火墙](https://docs.github.com/en/copilot/how-tos/use-copilot-agents/cloud-agent/customize-the-agent-firewall)、[The Register：Replit](https://www.theregister.com/2025/07/21/replit_saastr_vibe_coding_incident)

## 2. AI 应用部署：行为和网络边界

- Ollama 没有内置鉴权。公网上约有 17.5 万台主机（2026-01〔二手〕）。不同机构的统计口径差别很大，从约 1,100 到 17.5 万。
- 漏洞：Ollama CVE-2026-7482（0.17.1 修复）、vLLM CVE-2026-22778（0.14.1 修复）、Ray CVE-2023-48022（没有直接修复）〔二手〕。
- agent-sandbox 的准入策略示例要求 gVisor、非 root、去除能力和不挂载服务账号令牌。

## 3. 云端 AI IDE

- 打开仓库就可能执行代码：`.vscode/settings.json`、`devcontainer.json` 的 `postCreateCommand`、`tasks.json` 的 `folderOpen`。微软认为这是设计行为，由"信任仓库"控制〔二手〕。
- 扩展市场被投毒：GlassWorm 影响 Open VSX，下载超过 22,000 次〔二手〕。受害数量有争议〔未核实〕。
- Trae：社区分析发现关闭遥测后仍有持续外连。厂商说明该开关只管编辑器框架的遥测。[The Register](https://www.theregister.com/2025/07/28/bytedance_trae_telemetry/)

## 4. 代码泄密

- 忽略文件是尽力而为，不是确定的控制。Cursor 文档明确说明终端和 MCP 工具不遵守它。
- 分享链接会被搜索引擎收录。ChatGPT（2025）、Grok（2025）和 Claude（2026）都有报道〔二手〕。删除对话不一定删除公开链接。
- [三星 2023 年事件](https://www.theregister.com/2023/05/02/samsung_generative_ai_ban/)：工程师把源代码粘贴到公共助手〔二手〕。

## 5. 引入外部 AI Agent

**ZCode**（Z.ai）

- 2026-09-18，研究者公布：3.12.3 版把 42,411 个文件打包成 313 MB 的加密档案，并尝试上传 564 次。测试机上的上传全部失败。
- 两个界面开关都没有停止上传，隐私政策没有说明。厂商道歉，以 Apache-2.0 公开客户端代码，并说明数据已删除。完整调查报告当时没有公布。
- 命令行的 `--prompt` 默认使用 `yolo` 模式。文档没有说明沙箱。
- 来源：[分析报道](https://mixed-news.com/en/zai-zcode-packed-42411-files-564-upload-attempts/)、[The Register](https://theregister.com/security/2026/09/22/zai-says-sorry-for-slurping-up-your-code-open-sources-zcode/5298300)、[源代码](https://github.com/zai-org/ZCode)

**DSH**（本方案理解为 DeepSeek Harness）

- MIT 许可证，开发者预览，全部功能都是插件。网页界面在本机 3080 端口。
- 沙箱、权限和遥测行为〔未核实〕。没有核实结果时，按未通过准入处理。
- 来源：[源代码](https://github.com/deepseek-ai/deepseek-harness)、[Ollama 集成说明](https://docs.ollama.com/integrations/deepseek-harness)

**OpenClaw**：工具默认在主机上运行。CVE-2026-25253 可以一次点击执行代码，2026.1.29 修复。公网暴露数量的统计互相矛盾〔未核实〕。

## 6. 自建 Skill 市场

- 公共市场的恶意比例：Snyk 扫描 3,984 个 Skill，人工确认 76 个恶意〔自报〕。腾讯扫描近 5 万个，1,184 个恶意〔自报〕。
- Unit 42 发现 5 个恶意 Skill 通过了市场自带的扫描。所以扫描不能代替人工评审。
- Claude Code 支持按提交哈希和 sha256 锁定，也支持托管白名单。文档中没有找到发布者签名〔未核实〕。MVP 自己实现签名。
- 来源：[Snyk](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/)、[腾讯](https://matrix.tencent.com/en/2026/04/24/we-scanned-50000-skills-the-threat-persists)、[Unit 42](https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain/)

## 7. AI 工作流编排

- Dify：DifyTap 一组四个漏洞（CVE-2026-41947 至 -41950），报道为 1.14.2 修复。同一报道仍建议加 WAF 规则，说法不一致〔二手〕。
- n8n：CVE-2025-68613 和 CVE-2026-21858。Flowise：CVE-2025-59528。Langflow：CVE-2025-3248。多个漏洞已被利用。
- 导出文件会带出凭证名称和编号，HTTP 节点可能含有明文鉴权头。
- 来源：[DifyTap 报道](https://securityaffairs.com/194081/hacking/difytap-four-bugs-put-over-1-million-ai-apps-at-risk/)、[n8n 导出说明](https://docs.n8n.io/workflows/export-import/)

## 8 和 9. 开源网关和自建网关

- LiteLLM 投毒：[2026-03-24](https://docs.litellm.ai/blog/security-update-march-2026)，1.82.7 和 1.82.8，约 40 分钟。[2026-10-21](https://docs.litellm.ai/blog/security-incident-oct-21-2026-attack-chain)，1.107.0，约 2 小时，原因是一个泄露后没有吊销的管理密钥。
- LiteLLM 漏洞：[CVE-2026-42208](https://docs.litellm.ai/blog/cve-2026-42208-litellm-proxy-sql-injection) 不需要登录，1.83.7 修复。另有三个进入 CISA KEV：CVE-2026-42271、-59822、-40217。完整列表见[检索笔记](notes-gateway-and-accounts.md)。
- 路由白名单和 IP 白名单是 LiteLLM 企业版功能。开源用户要在反向代理上实现。
- one-api 首次启动创建 `root` / `123456`。new-api 使用初始化向导，所以要在开放访问之前完成初始化。
- 转售的"中转站"接口：测试 428 个，9 个注入恶意代码，17 个使用了研究者的诱饵 AWS 凭证（[arXiv 2604.08407](https://arxiv.org/abs/2604.08407)，只读摘要）。

## 10. 影子 AI 和个人账号

- 公司账号和个人账号使用相同域名。ChatGPT、Claude、Google 和 Microsoft 都提供租户限制请求头，全部需要 TLS 解密。
- ChatGPT 还要阻断未登录使用的路径。
- Bedrock：调用日志默认关闭，而且不记录 `bedrock-mantle` 调用。"不保留数据"有例外，部分模型的流量最长保留 30 天。
- 浏览器扩展：两个扩展共 90 多万用户，每 30 分钟外传对话和标签页地址。其中一个有"精选"标志。[OX Security](https://www.ox.security/blog/malicious-chrome-extensions-steal-chatgpt-deepseek-conversations)
- 使用比例：Netskope 报告个人 AI 应用用户从 78% 降到 47%〔自报〕。LayerX 和 Cyberhaven 的数字口径不同，不能比较。
- 来源：[ChatGPT](https://help.openai.com/en/articles/20001323-corporate-network-controls-in-chatgpt-enterprise)、[Claude](https://support.claude.com/en/articles/13198485-enforce-network-level-access-control-with-tenant-restrictions)、[Bedrock 数据保留](https://docs.aws.amazon.com/bedrock/latest/userguide/data-retention.html)

## 11. Agent 运行环境

- Claude Code、Codex CLI、Cursor 和 Gemini CLI 都有过沙箱或信任绕过漏洞。共同模式见[调研结论](findings-2026-12-08.md)第 1 节第 6 条。
- Claude Code 沙箱的默认值允许读取 `~/.ssh` 和云凭证。沙箱启动失败时，命令在沙箱外运行，除非设置 `failIfUnavailable`。[沙箱文档](https://code.claude.com/docs/en/sandboxing)
- 允许访问 Docker 套接字等于允许访问主机。
- [Cline 事件](https://cline.bot/blog/post-mortem-unauthorized-cline-cli-npm)：任何 GitHub 用户都能触发带 Shell 的 Agent，npm 令牌被用来发布恶意版本，约 8 小时后下架。
- 微软建议"二选原则"：不可信输入、密钥、外部通信或状态变更，三者不能同时具备。[说明](https://www.microsoft.com/en-us/security/blog/2026/06/05/securing-ci-cd-in-agentic-world-claude-code-github-action-case/)
- NIST 还没有完成的 Agent 控制基线，不要引用为现行标准。
