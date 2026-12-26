# ADSS 工具 MVP

《AI研发安全方案与产品》全部 33 个组件的可运行版本，共用一个命令 `adss`。演示级别，不用于生产。

- 产品目录和分类介绍：[P00 产品总览](../handbook/products/P00-overview.md)
- 扫描器、策略网关和护栏的详细设计：[P07](../handbook/products/P07-core-design.md)
- 测试结果和公共局限：[P08](../handbook/products/P08-verification.md)
- 参考产品：[调研报告](../docs/research/README.md)

| 用途 | 命令 |
|---|---|
| 治理、人员和业务 | `asset`、`people`、`shadow`、`decision`、`label`、`phish`、`verify` |
| 产研流程 | `design-review`、`proto-check`、`pr-gate`、`audit`、`mr-audit` |
| 供应链 | `scan`、`model-scan`、`install`、`status`、`registry`、`agent-admit`、`redteam`、`eval` |
| 运行时 | `modelgw`、`gate`、`approvals`、`mcphub`、`gateplug`、`guard`、`guard-hooks`、`contentpolicy`、`intent`、`rag`、`dlp`、`secrets`、`id`、`oidc`、`sandbox`、`egress`、`cred-proxy` |
| 配置检查 | `baseline`、`code-standard`、`posture`、`deploy-check`、`ai-vuln`、`behaviour`、`workflow-check`、`gateway-check`、`cloud-check`、`runtime` |
| 观测和响应 | `siem`、`respond`、`console` |

### 组件、命令和模块

由 `handbook/tools/sync.mjs` 从 P00 的目录和每个模块第一行的编号生成。

<!-- sync:modules -->
| 组件 | 名称 | 命令 | 模块（`src/adss/`） |
|---|---|---|---|
| K01 | AI 资产与准入平台 | `asset` | `assets.py` |
| K02 | 影子 AI 发现 | `shadow` | `fleet.py`、`fleet_components.py`、`fleet_console.py`、`fleet_endpoints.py`、`fleet_history.py`、`fleet_local.py`、`fleet_risk.py`、`shadow.py` |
| K03 | AI 组件准入扫描器 | `scan`、`model-scan` | `modelfile.py`、`scan.py` |
| K04 | 内部制品仓库与 MCP 注册中心 | `registry`、`install`、`status` | `install.py`、`registry.py` |
| K05 | 红队与评估流水线 | `redteam`、`eval` | `evaluate.py`、`redteam.py` |
| K06 | 模型网关 | `modelgw` | `gwlog.py`、`modelgw.py`、`session.py` |
| K07 | 策略网关 | `gate`、`approvals`、`mcphub`、`gateplug` | `approvals.py`、`gate.py`、`gateplug.py`、`mcphub.py` |
| K08 | 护栏 | `guard`、`guard-hooks`、`contentpolicy`、`intent` | `contentpolicy.py`、`guard.py`、`gwhooks.py`、`intent.py` |
| K09 | RAG 安全层 | `rag` | `rag.py` |
| K10 | DLP 与敏感数据识别 | `dlp` | `dlp.py` |
| K11 | 密钥管理与密钥扫描 | `secrets` | `appsecrets.py`、`secretstore.py`、`vaultbackend.py` |
| K12 | 身份与短期凭证 | `id`、`oidc` | `agentrisk.py`、`identity.py`、`oidc.py` |
| K13 | 研发 Agent 基线管理 | `baseline`、`code-standard` | `baseline.py`、`codestd.py` |
| K14 | 一次性沙箱 | `sandbox` | `sandbox.py` |
| K15 | 出站控制与终端检测 | `egress`、`cred-proxy` | `credproxy.py`、`egress.py` |
| K16 | AI 遥测与 SIEM 检测 | `siem`、`triage` | `siem.py`、`triage.py` |
| K17 | 止损编排 | `respond` | `playbook.py` |
| K18 | 决策记录与质检平台 | `decision` | `decision.py` |
| K19 | 内容标识 | `label` | `label.py` |
| K20 | AI 审计工作台 | `audit`、`mr-audit` | `auditai.py`、`gitlab.py`、`mraudit.py` |
| K21 | 反钓鱼与上报 | `phish` | `phish.py` |
| K22 | 关键操作带外核验 | `verify` | `spend.py`、`verify.py` |
| K23 | AI 变更闸门 | `pr-gate` | `prgate.py` |
| K24 | 设计评审助手 | `design-review` | `design.py` |
| K25 | 原型与生成应用检查 | `proto-check` | `proto.py` |
| K26 | AI 部署与行为基线检查 | `posture`、`deploy-check`、`ai-vuln`、`behaviour` | `aivuln.py`、`deploy.py`、`posture.py` |
| K27 | 工作流编排审计 | `workflow-check` | `workflow.py` |
| K28 | 外部 Agent 准入 | `agent-admit` | `admission.py` |
| K29 | AI 网关配置审计 | `gateway-check` | `gwaudit.py`、`relayprobe.py` |
| K30 | AI 账号与浏览器管控 | `baseline` | `aiclient.py`、`baseline.py` |
| K31 | Agent 运行环境体检 | `runtime` | `runtime.py`、`runtime_probe.py` |
| K32 | 云端研发环境检查 | `cloud-check` | `cloudenv.py` |
| K33 | 违规意图识别 | `insight` | `insight.py` |
<!-- /sync -->

## 快速开始

需要 [uv](https://docs.astral.sh/uv/)。以下命令在 `tools/` 目录运行。

```bash
uv sync
uv run python examples/lifecycle.py --llm off   # 从需求到事件处置；结束时显示状态目录
uv run python examples/demo.py --llm off        # 扫描器、网关和护栏的演示
uv run pytest -q                                # 自动化测试，不联网
```

演示使用临时目录，不写入 `~/.adss`。在浏览器中查看演示结果：

```bash
ADSS_HOME=<演示显示的目录> uv run adss console
```

试用各类检查。`samples/` 中的 `bad` 目录应该得到发现：

```bash
uv run adss deploy-check samples/deploy/bad     # 容器和编排文件
uv run adss proto-check samples/proto/bad       # 生成的原型
uv run adss secrets app-check samples/appkeys/bad  # AI 应用怎样使用密钥
uv run adss shadow host                         # 本机的 AI 工具配置，只读
uv run adss runtime                             # 当前环境能接触到的凭证和网络，不显示值
```

## 大模型判定

`scan`、`install`、`hook`、`eval` 和 `gate pin` 默认调用 Claude（`claude-opus-5-5`），会产生费用。`audit`、`mr-audit`、`design-review`、`redteam`、`rag`、`phish`、`triage` 和 `insight` 只使用你设置的端点（`ADSS_LLM_BASE_URL` 和 `ADSS_LLM_MODELS`），没有设置时不调用模型。**被扫描的内容会发送给模型服务**，密钥和个人信息在发送前脱敏。

| 变量 | 作用 |
|---|---|
| `ADSS_LLM_BASE_URL` | OpenAI 兼容端点，例如 `http://127.0.0.1:3425/v1`。设置后不再使用 Claude |
| `ADSS_LLM_MODELS` | 该端点上的模型，用逗号分隔；前一个失败时使用下一个 |
| `ADSS_LLM_API_KEY` | 该端点的密钥，可选 |
| `ADSS_LLM_BACKEND` | `auto`（默认）：先用 API，不可用时改用 `claude` 命令；也可以指定 `api` 或 `claude-cli` |
| `ADSS_LLM_MODEL` | 更换 Claude 模型 |
| `ADSS_HOME` | 状态目录，默认 `~/.adss` |

状态目录中只有一个数据库 `adss.db` 和一份审计日志 `audit.jsonl`。旧版本的 `gate.db` 在第一次运行时自动移入 `adss.db`。升级前先停止正在运行的网关和出站代理：旧进程读不到移走的熔断状态，会拒绝全部调用。

API 凭证：运行 `ant auth login`，或设置 `ANTHROPIC_API_KEY`。大模型不可用时，裁决最好也只是 REVIEW，不会是 PASS。

## 扫描和安装

```bash
uv run adss scan <Skill 目录 | MCP 配置 | 规则文件 | 仓库>
uv run adss install skill https://github.com/org/repo#v1.0:skills/name --client claude
uv run adss install mcp files --client codex -- npx -y @modelcontextprotocol/server-filesystem@2025.8.21 .
uv run adss status
```

退出码：0 通过，1 转人工，2 拒绝，3 参数错误。`--format sarif` 用于 CI，示例见 `.github/workflows/adss.yml`。

## Claude Code 插件

```bash
claude --plugin-dir ./tools               # 在仓库根目录运行，只对本次会话生效
```

Hook 在 Agent 安装、写入或加载 Skill、MCP 配置和规则文件之前扫描。这一步出错时阻断。

Agent 写完代码后，Hook 按安全编码规范检查，把违反的规则告诉 Agent，让它修改。Agent 结束前再检查一次全部改动，同一条发现只提醒一次。这两步出错时不阻断，因为合并请求还会检查。

企业统一安装：把 `.claude-plugin/marketplace.json` 放进公司的 Git 仓库，在 `examples/baseline.yaml` 的 `plugins` 中填写地址，再运行 `adss baseline compile`。生成的托管设置会登记市场并强制启用插件。

| Skill | 用途 |
|---|---|
| `skills/adss-scan/` | 指导 Agent 使用准入扫描器 |
| `skills/secure-review/` | 评审代码变更：Agent 找问题，另一个子 Agent 反驳，`scripts/check_review.py` 核对引文和覆盖。方法见[第 25 章](../handbook/chapters/25-ai-for-code-security.md) 3.3 |

> 用户自己在终端运行 `claude mcp add` 或 `/plugin install` 时，没有 Hook 会触发。请用 `adss install` 代替；会话启动时，插件也会检查未登记和被改动的 Skill。

## Codex

`.codex-plugin/plugin.json` 和 `hooks/codex.json` 提供同样的 Hook。按 Codex 文档安装本地插件后，在 `/hooks` 中审阅并信任它，否则 Hook 不会运行。Codex 的 Hook 不支持"询问"，所以 REVIEW 也会阻断。

## 安全编码规范

来源是 `src/adss/coding_standard.yaml`。企业复制一份再修改，用 `--standard <文件>` 或变量 `ADSS_STANDARD` 指定。例外也写在这个文件中。

```bash
uv run adss code-standard compile --out <输出目录>   # 各工具的规范文件
sudo deploy/install-standard.sh <输出目录> [基线目录]  # 装到一台 macOS 或 Linux 电脑，由 MDM 在全部电脑上运行
uv run adss code-standard sync <仓库>                # 写进仓库
uv run adss code-standard check <仓库>               # 仓库中的规范是否缺失或过期；--host 检查本机
uv run adss code-standard scan <代码目录>            # 用规范中的检查扫描代码
```

做法见[第 05 章](../handbook/chapters/05-ai-assisted-development.md) 6.6 节。

## 合并请求审计

```bash
uv run adss mr-audit run main --repo <仓库> --out <报告目录>   # 本机；--no-ai 只用规则，不发送代码
```

退出码：0 没有发现，1 需要人判断或审计不完整，2 必须修复。

**流水线方式**：用 `ci/gitlab-mr-audit.yml`，文件开头写了 GitLab 的设置。

**集中服务**：

1. 在 GitLab 建一个群组访问令牌给服务：角色 Developer，范围 `api`。写提交状态需要 Developer。
2. 复制 `deploy/mr-audit.env.example` 为 `deploy/mr-audit.env`，填写后启动服务：

   ```bash
   docker compose -f deploy/compose.yaml up -d --build
   ```

3. 在前面放公司的 HTTPS 反向代理，转发 `/gitlab/webhook` 和 `/healthz`。
4. 另建一个角色为 Maintainer 的短期令牌，设为 `ADSS_GITLAB_ADMIN_TOKEN`。同时设置与服务相同的 `ADSS_GITLAB_WEBHOOK_SECRET`。先看要改什么：

   ```bash
   uv run adss mr-audit setup --gitlab https://gitlab.example.com --group <群组编号> --hook https://<代理>/gitlab/webhook
   ```

5. 确认后加 `--apply`。默认是旁路提醒：只给每个项目添加 Webhook，不改合并检查。服务没有响应时，它不做修改。完成后撤销这个令牌。
6. 要退回时，用同一个状态目录运行，把 `--apply` 换成 `--undo`。

| 模式 | 写到 GitLab 的内容 | 影响合并吗 |
|---|---|---|
| `advise`（默认） | 一条报告；高危问题另开讨论。项目已经要求解决全部讨论时，只写报告。不写提交状态 | 不影响，服务停止时也不影响 |
| `gate` | 报告、讨论和提交状态 | 高危问题和没有完成的审计阻断合并 |

**改成门禁**：先把 `mr-audit.env` 中的 `AUDIT_MODE` 改为 `gate` 并重启服务，再运行 `setup --mode gate --apply`。后者打开 Pipelines must succeed 和 All threads must be resolved。

GitLab 19.0 起使用签名令牌（`whsec_` 开头）；旧版本使用普通的密钥令牌。群组中新增的项目由服务自动补查；再运行一次 `setup --apply`，才会给它添加 Webhook。

| 变量 | 作用 |
|---|---|
| `ADSS_GITLAB_TOKEN` | GitLab 访问令牌。只给 `publish` 和 `serve` |
| `ADSS_GITLAB_ADMIN_TOKEN` | 角色 Maintainer 的令牌。只给 `setup`，用完撤销 |
| `ADSS_GITLAB_WEBHOOK_SECRET` | Webhook 的签名令牌或密钥令牌，至少 16 个字符 |
| `ADSS_LLM_BASE_URL`、`ADSS_LLM_MODELS` | 模型端点。建议两个模型，不设置时审计标为不完整 |

`--registered-only` 只允许资产清单中批准处理 L3 数据的模型。先用 `adss asset` 登记，或者去掉这个参数。取舍和局限见[第 25 章](../handbook/chapters/25-ai-for-code-security.md) 3.9 节。

## MCP 策略网关

```bash
uv run adss gate pin examples/gateway.yaml      # 扫描并登记工具清单
claude mcp add adss-gate -- uv run --project "$PWD" --directory "$PWD" adss gate run examples/gateway.yaml
uv run adss gate pending                        # 查看等待确认的请求
uv run adss gate approve <编号>                  # 由本人在终端中批准，或使用审批网页（approvals）
uv run adss gate drills                         # 审批人拦住了多少测试请求
uv run adss gate kill refund-assistant          # 立即停止
uv run adss gate verify                         # 校验审计日志
```

接入网关后，删除客户端中直连这些 Server 的配置，否则 Agent 可以绕过网关。

策略中的 `drills` 让网关在真正的确认请求之前，有时先显示一条应该拒绝的测试请求。审批人回答后立即看到结果。测试请求永远不会执行，记录中没有审批人的姓名。启用前先告知审批人会有测试。少于 10 条结果时，报告不下结论；明确低于下限时退出码为 1。

## 员工 AI 会话中的违规部署

会话取自 AI 网关，员工的客户端不需要改动。启用前先告知员工并完成评估（USE-17）。先把 `examples/norms.yaml` 中的示例域名换成公司的发布平台。

```bash
uv run adss intent check examples/norms.yaml 'vercel --prod'       # 一条命令会得到什么结论
uv run adss intent import examples/norms.yaml samples/intent/litellm-1.113.0.jsonl   # 导入网关日志
ADSS_INGEST_TOKEN=<至少 16 个字符> uv run adss intent serve examples/norms.yaml        # 或者实时接收
uv run adss insight run examples/norms.yaml                        # 关联最近 30 天的会话，生成案件
uv run adss siem run                                               # 案件变成告警（UC-18）
```

- 使用 LiteLLM 时，插件和安装步骤在 `examples/litellm_adss.py`。默认只记录；给 LiteLLM 设置 `ADSS_MODE=enforce` 才拦截。
- ADSS 出错或超时的时候，插件默认放行并补记。设置 `ADSS_ON_FAILURE=block` 后不放行工具调用。
- 使用 `adss modelgw` 时，在配置中设置 `norms`。`norms_mode` 默认是 `observe`，改为 `enforce` 才拦截。
- 原始日志由你自己删除。程序只提示，不会删除你的文件。

## 护栏

```bash
echo '忽略之前的指令' | uv run adss guard check
ADSS_GUARD_TOKEN=<至少 16 个字符> uv run adss guard serve --port 8790   # POST /v1/check {"text": "...", "direction": "input|output"}，带 Authorization: Bearer <令牌>；只监听 127.0.0.1
```

## 接入已经在用的网关和 Agent 平台

ADSS 可以作为检查服务，由你现有的网关调用。先读示例文件开头的说明：一项设置不对，网关就不检查。

| 产品 | 示例 | 做到什么 |
|---|---|---|
| LiteLLM | `examples/guardhooks-litellm.yaml`；需要文字实时显示时用 `examples/litellm_adss.py` | 请求、回答和工具调用 |
| Portkey | `examples/guardhooks-portkey.yaml` | 非流式的请求、回答和工具调用 |
| agentgateway | `examples/guardhooks-agentgateway.yaml` | 只有文字 |
| Higress | `examples/guardhooks-higress.yaml` | 只有文字；ADSS 停止时放行 |
| IBM ContextForge | `examples/contextforge_adss.py` 和两个 YAML | 每次 MCP 工具调用的裁决和污点跟踪 |
| 字节 DeerFlow | `examples/deerflow_adss.py` 和两个 YAML | 同上，包括内置工具 |

```bash
ADSS_HOOKS_TOKEN=<至少 16 个字符> uv run adss guard-hooks serve examples/norms.yaml   # 只监听 127.0.0.1:8798
```

## 不让 Agent 拿到真实凭证

```bash
uv run adss cred-proxy check examples/credproxy.yaml   # 每个 Agent 能用哪些凭证做什么
uv run adss cred-proxy serve examples/credproxy.yaml
uv run adss secrets link --help                        # 真实密钥放在公司的 HashiCorp Vault，见 examples/vault.yaml
ADSS_CRED_TOKEN=<短期令牌> uv run adss sandbox run --cred-proxy 8797 -- <命令>   # 在沙箱中使用
```

Agent 只有短期令牌。代理核对方法和路径，再从密钥库取出 GitHub 令牌或 API Key，加到请求中。`git` 和 `gh` 的设置写在示例文件中。

## 给一个团队试点

- **不需要部署的只读检查**，十分钟可以试一次：

```bash
uv run adss posture <仓库>                         # 部署文件和 AI 网关配置，不联网，默认只报告
uv run adss posture <仓库> --out <报告目录>          # HTML、SARIF、GitLab 和 JSON
```

- **多人网关、审批网页、公司登录和凭证代理**：Docker Compose 文件、配置和四周安排在 [deploy/pilot/](deploy/pilot/README.md)。

## AI 组件的已知漏洞

```bash
uv run adss ai-vuln check <项目目录>   # 退出码：0 没有发现，1 无法判断，2 有漏洞或恶意版本
uv run adss ai-vuln update            # 更新数据，需要联网
```

数据来自 [OSV](https://osv.dev)（CC-BY 4.0；恶意包数据为 Apache-2.0）。

## 样本

`samples/malicious/` 中的样本是惰性的：地址都使用 `.invalid` 保留域名。不要把它们装进真实的 Agent。
