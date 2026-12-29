# AI 应用密钥管理调研

> 调研快照，截至 2026-12-07，不再更新。

截至 2026 年 12 月 7 日。标记的含义见[调研资料](README.md)第 1 节。控制要求见[第 13 章](../../handbook/content/solution/security-domains/13-identity-access-secrets.md)第 4.5 节。

## 1. 对设计的影响

| 发现 | 采用的做法 |
|---|---|
| 把密钥移到服务端后，没有鉴权的代理仍然泄露模型能力 | 检查代理接口的登录；网关增加用户级限额（IAM-17） |
| OpenAI 和 Anthropic 已支持工作负载身份联合 | 把"没有密钥"列为第一选择（IAM-18） |
| 加密保存不能防住有解密权限的组件 | 解密服务与对外接口分开；每个客户独立密钥（IAM-20） |
| 删除不等于吊销 | 轮换在提供商吊销后才算完成；MVP 持续列出未吊销的旧值（IAM-10） |
| 被盗的密钥不经过网关 | 用提供商的用量和网关日志对账（IAM-22） |

## 2. 提供商能力

- **OpenAI**：[项目服务账号](https://developers.openai.com/api/docs/guides/api-keys)用于部署；[接口级权限](https://help.openai.com/en/articles/8867743-assign-api-key-permissions)；[地址白名单](https://developers.openai.com/api/docs/guides/ip-allowlist.md)；[组织、项目和密钥级硬上限](https://developers.openai.com/api/docs/guides/spend-limits.md)，执行略有延迟；[工作负载身份联合](https://developers.openai.com/api/docs/guides/workload-identity-federation.md)。
- **Anthropic**：[创建时设置到期时间](https://platform.claude.com/docs/en/manage-claude/api-keys)；[工作区消费上限](https://platform.claude.com/docs/en/manage-claude/workspaces)；[组织级地址白名单](https://platform.claude.com/docs/en/manage-claude/ip-allowlist)（Beta，不覆盖经 Bedrock 等平台的调用）；[工作负载身份联合](https://platform.claude.com/docs/en/manage-claude/workload-identity-federation)，遗留的 `ANTHROPIC_API_KEY` 会覆盖它。
- **Google Gemini**：[新密钥默认只用于 Gemini](https://aistudio.google.com/docs/api-key)，没有限制的标准密钥被拒绝。此前，在项目中启用 Gemini 会让[已有的公开密钥获得权限](https://trufflesecurity.com/blog/google-api-keys-werent-secrets-but-then-gemini-changed-the-rules)。
- **AWS Bedrock**：[短期密钥最长 12 小时](https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys.html)，长期密钥只用于试验。
- **Azure OpenAI**：[关闭本地认证](https://learn.microsoft.com/en-us/azure/ai-services/disable-local-auth)，旧密钥可能还有效数小时；使用[托管身份](https://learn.microsoft.com/en-us/azure/developer/ai/keyless-connections)。
- **阿里云百炼**：[地址白名单、模型范围和预算](https://help.aliyun.com/en/model-studio/api-key-leak-prevention)；[临时密钥](https://help.aliyun.com/zh/model-studio/generate-temporary-api-key)为 1 至 1,800 秒，继承父密钥的全部权限，不能提前吊销。
- **火山方舟**：[临时密钥](https://docs.volcengine.com/docs/82379/1262825)绑定接入点，最长 3,600 秒。部分搜索摘要仍写 30 天〔未核实〕。
- **DeepSeek**：没有找到按密钥限制地址、范围或消费的官方说明。

## 3. 客户端临时令牌

- OpenAI 实时接口：[默认 600 秒，范围 10 至 7,200 秒](https://developers.openai.com/api/reference/resources/realtime/subresources/client_secrets/methods/create)。到期前可重复使用，客户端可以覆盖会话配置。所以不要把会话配置当作安全边界。
- Gemini Live：[默认 1 分钟内开始会话，30 分钟内发送消息，使用一次](https://aistudio.google.com/docs/live-api/ephemeral-tokens)，可以锁定配置。
- 两家 SDK 都默认禁止在浏览器中使用密钥，开关名为 `dangerouslyAllowBrowser`（[OpenAI](https://github.com/openai/openai-node)、[Anthropic](https://github.com/anthropics/anthropic-sdk-typescript)）。

## 4. 事件和测量

| 时间 | 来源 | 内容 |
|---|---|---|
| 2024-05 | [Sysdig](https://www.sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack) | 首次报告盗用云模型凭证；最坏情况估算每天 4.6 万美元〔自报〕 |
| 2024-05 | [Hugging Face](https://huggingface.co/blog/space-secrets-disclosure) | Spaces 中的密钥被未授权访问 |
| 2025-12 | [Flare](https://flare.io/learn/resources/docker-hub-secrets-exposed) | 10,456 个公开镜像含密钥，近 4,000 个是 AI 密钥；移除密钥的开发者约 75% 没有吊销〔自报〕 |
| 2026-02 | [Truffle Security](https://trufflesecurity.com/blog/google-api-keys-werent-secrets-but-then-gemini-changed-the-rules) | 2,863 个公开的 Google 密钥可以调用 Gemini〔自报〕 |
| 2026-03 | [GitGuardian](https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/) | 2025 年泄露 127.5 万个 AI 服务密钥，增长 81%；MCP 配置中 24,008 个密钥，2,117 个有效〔自报〕 |
| 2026-06 | [arXiv 2606.12212](https://arxiv.org/abs/2606.12212) | 444 个 iOS 应用中 282 个暴露模型凭证：48% 是 JWT，33% 是开放代理，19% 是明文密钥。预印本 |
| 2026-10 | [Northflank](https://northflank.com/blog/incident-report-october-30-security-incident) | 被入侵的接口组件能访问数据库和解密密钥；影响 1.5% 的客户团队 |
| 2026-10 | [Fireworks AI](https://fireworks.ai/security/bulletins/october-2026-security-incident) | 评估任务环境变量中的客户密钥暴露 |
| 2026-11 | [Google 威胁情报](https://cloud.google.com/blog/topics/threat-intelligence/llmjacking-monetizing-compromised-cloud-models) | 一天费用超过 10 万美元；攻击者用 `max_tokens=1` 测试密钥 |

框架也会泄露密钥：MLflow 的 CrewAI 自动记录把提供商密钥写进追踪，3.17.0 修复（[公告](https://github.com/mlflow/mlflow/security/advisories/GHSA-j7qq-vr8c-xvw3)）。

## 5. 运行时交付

- [OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html) 建议只在其他方法不可行时使用环境变量。意见并不一致：Google 的 Gemini 文档推荐环境变量，生产环境再加密钥库。
- [Kubernetes](https://kubernetes.io/docs/concepts/security/secrets-good-practices/) 的 Secret 默认不加密；挂载文件使用内存文件系统并自动更新，环境变量要重启容器才更新。
- [Docker](https://docs.docker.com/build/building/secrets/) 说明构建参数和环境变量不适合传递构建密钥。
- [OpenTelemetry GenAI 约定](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/gen-ai-spans.md)说明默认不应采集提示和输出。

## 6. 自动吊销

GitHub 只通知合作方，由合作方决定是否吊销。官方说明会自动停用的有 [Anthropic](https://support.claude.com/en/articles/9767949-api-key-best-practices-keeping-your-keys-safe-and-secure) 和 [OpenAI](https://help.openai.com/en/articles/8304786-how-can-i-keep-my-openai-accounts-secure)。DeepSeek 不在[合作方清单](https://docs.github.com/en/code-security/secret-scanning/introduction/supported-secret-scanning-patterns)中，只有仓库告警。所以不能依赖提供商自动处理。

## 7. 没有确认的内容

- 没有找到专门说明怎样保存客户模型密钥的官方指南。多租户设计参考 [Azure](https://learn.microsoft.com/en-us/azure/architecture/guide/multitenant/service/key-vault) 和 [AWS](https://aws.amazon.com/blogs/architecture/simplify-multi-tenant-encryption-with-a-cost-conscious-aws-kms-key-strategy/) 的通用密钥库文档。
- 没有找到网页前端中模型密钥数量的测量。
