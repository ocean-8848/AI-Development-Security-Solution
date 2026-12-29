# 研发安全评审 `development-review`

评审需求、设计、原型、代码变更和合并请求，并把公司的安全编码规范下发给 AI 编码工具。

<!-- sync:tool -->
演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。

| 命令 | 做什么 | 产品说明和局限 |
|---|---|---|
| `development-review coding-standard` | 安全编码规范：下发到 AI 编码工具的上下文，并检查代码 | [研发 Agent 基线管理（K13）](../../../handbook/content/capabilities/posture/P05-posture.md#k13) |
| `development-review changes` | AI 变更闸门 | [AI 变更安全闸门（K23）](../../../handbook/content/capabilities/development/P02-development.md#k23) |
| `development-review design` | 需求和设计安全评审 | [需求与设计安全评审（K24）](../../../handbook/content/capabilities/development/P02-development.md#k24) |
| `development-review prototype` | 原型和 AI 生成应用检查（行级安全、浏览器中的密钥、公开规则） | [原型与生成应用检查（K25）](../../../handbook/content/capabilities/development/P02-development.md#k25) |
| `development-review code` | AI 代码审计工作台 | [AI 代码审计工作台（K20）](../../../handbook/content/capabilities/development/P02-development.md#k20) |
| `development-review merge-request` | 合并请求代码审计：本机、流水线或常驻服务 | [AI 代码审计工作台（K20）](../../../handbook/content/capabilities/development/P02-development.md#k20) |

## 单独安装

需要 [uv](https://docs.astral.sh/uv/)。在 `tools/` 目录运行，本页的其他命令也在这里运行：

```bash
uv venv
source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境
uv pip install ./packages/development-review
```

已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。

可选的工具写在方括号中，例如 `uv pip install "./packages/development-review[registry]"`：

| 方括号中的名称 | 安装的工具 | 用在哪里 |
|---|---|---|
| `registry` | [`ai-asset-registry`](../ai-asset-registry/README.md) | design：定级；code 和 merge-request 的 --registered-only |
| `content` | [`content-protection`](../content-protection/README.md) | design、code 和 merge-request：代码和文档送给模型之前的数据分级 |

写有 `--by <人员>` 的命令要本人在终端登录。先用 [`reviewer-directory`](../reviewer-directory/README.md) 登记人员。

[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。
<!-- /sync -->

## 第一条命令

```bash
development-review prototype samples/proto/bad
```

预期退出码是 2，列出原型中的问题，例如公开的存储桶。这条命令不使用模型。

## 常用任务

```bash
development-review design samples/docs/prd-risky.md                                                      # 需求和设计
development-review changes main HEAD --repo <仓库> --requester <发起人> --approver <批准人>               # 变更闸门，只用规则
development-review code run <代码目录>                                                                    # 审计一个目录，需要模型端点
```

### 安全编码规范

来源是 `frameworks/security-policies/src/security_policies/resources/secure_coding_standard.yaml`。企业复制一份再修改，用 `--standard <文件>` 或变量 `ADSS_STANDARD` 指定。安装到系统目录后自动使用，不用设置变量；查找的顺序是参数、变量、系统目录、自带的示例。从公司文档写规则的例子在 `examples/company-standard/`。例外也写在这个文件中。

```bash
development-review coding-standard compile --out <输出目录>   # 各工具的规范文件
sudo deploy/workstation/coding-standard/install-standard.sh <输出目录> [基线目录]                # 装到一台 macOS 或 Linux 电脑；用 Jamf Pro 下发见 deploy/workstation/jamf/
development-review coding-standard sync <仓库>                # 写进仓库
development-review coding-standard check <仓库>               # 仓库中的规范是否缺失或过期；--host 检查本机
development-review coding-standard scan <代码目录>            # 用规范中的检查扫描代码
development-review coding-standard repositories               # 每个仓库用的是哪个版本；来自合并请求审计
```

做法见[第 05 章](../../../handbook/content/solution/scenarios/05-ai-assisted-development.md) 6.6 节。

### 合并请求审计

```bash
development-review merge-request run main --repo <仓库> --out <报告目录>   # 本机；--no-ai 只用规则，不发送代码，不算完成审计
```

退出码：0 审计完成，没有发现；1 需要人判断、审计不完整，或只做了规则检查（`--no-ai`）；2 必须修复。只想在流水线中运行规则时，用 `deploy/pipelines/gitlab/gitlab-change-checks.yml`。

**流水线方式**：用 `deploy/pipelines/gitlab/gitlab-mr-audit.yml`，文件开头写了 GitLab 的设置。

受保护分支再加 `deploy/pipelines/gitlab/gitlab-change-checks.yml`，它只用固定规则，不用模型和令牌。

**增加检查**：`--skill <目录>` 加载公司的审计 Skill，`--requirement <文件>` 对照需求。两者只增加发现。目录中有可执行文件 `audit` 时，按下面的约定运行它：

| 方向 | JSON |
|---|---|
| 标准输入 | `contract_version`（1）、`change`（`project`、`base`、`head`、`files`）、`standard`（`version`、`sha256`、`text`）、`requirement`（`source`、`text` 的列表） |
| 标准输出 | `contract_version`（1）、`findings`：每条有 `rule`、`severity`、`title`、`file`、`quote`、`trigger` |

`quote` 逐字复制改动中的一行，否则丢弃。程序在空目录中运行，拿不到审计服务的令牌；它不在沙箱中，所以只加载自己审查过的 Skill。

**集中服务**：

1. 在 GitLab 建一个群组访问令牌给服务：角色 Developer，范围 `api`。写提交状态需要 Developer。
2. 复制 `deploy/services/merge-request-audit/mr-audit.env.example` 为 `deploy/services/merge-request-audit/mr-audit.env`，填写后启动服务：

   ```bash
   docker compose -f deploy/services/merge-request-audit/compose.yaml up -d --build
   ```

3. 在前面放公司的 HTTPS 反向代理，转发 `/gitlab/webhook` 和 `/healthz`。
4. 另建一个角色为 Maintainer 的短期令牌，设为 `ADSS_GITLAB_ADMIN_TOKEN`。同时设置与服务相同的 `ADSS_GITLAB_WEBHOOK_SECRET`。先看要改什么：

   ```bash
   development-review merge-request setup --gitlab https://gitlab.example.com --group <群组编号> --hook https://<代理>/gitlab/webhook
   ```

5. 确认后加 `--apply --by <人员>`，由安全人员或管理员登录。人员目录为空时可以省略 `--by`。默认是旁路提醒：只给每个项目添加 Webhook，不改合并检查。服务没有响应时，它不做修改。处理多个项目时，逐个输出结果。中途失败就停止，列出已处理、失败和未处理的项目，退出码为 3；排除原因后用同一条命令再运行一次。完成后撤销这个令牌。
6. 要退回时，用同一个状态目录运行，把 `--apply` 换成 `--undo`。它只恢复自己改过的合并检查；安装后有人改过的设置保留现在的值。旧版本留下的记录没有写明改过什么，这时它不修改，列出差异，退出码为 1。在 GitLab 中逐项处理后，再加 `--keep-checks` 运行一次。

| 模式 | 写到 GitLab 的内容 | 影响合并吗 |
|---|---|---|
| `advise`（默认） | 一条报告；高危问题另开讨论。项目已经要求解决全部讨论时，只写报告。不写提交状态 | 不影响，服务停止时也不影响 |
| `gate` | 报告、讨论和提交状态 | 高危问题和没有完成的审计阻断合并 |

**审计没有完成时**：门禁模式的提交状态是失败，并写明原因和找谁。

| 原因 | 告警 | 怎样继续 |
|---|---|---|
| 模型不可用，或没有设置模型 | UC-46，全部合并请求合成一条 | 恢复模型。服务每 5 分钟检查一次，恢复后自动重跑，不用重新推送 |
| 改动本身读不完 | UC-40 | 拆小改动再推送，或者由安全人员补审 |

急需合并时，由安全人员补审，再在服务所在的机器上运行 `development-review merge-request accept-gaps <审计编号> --project <项目编号> --by <人员> --note <怎样补审的>`。门禁模式必须配置模型，否则每个合并请求都不能完成。

普通风险的项目可以在规则检查通过后先合并。复制 `examples/merge-request-policy.yaml`，写明项目和联系人，用 `serve --policy <绝对路径>` 加载；容器中设置 `AUDIT_POLICY`。先合并的改动登记为待补审；补审发现问题时开保密工单并告警（UC-47），那时改动可能已经合并。修改策略后重启服务。流水线中的 `publish` 总是用默认策略。

```bash
development-review merge-request follow-ups                                                          # 等待补审的合并请求
development-review merge-request show <审计编号>                                                     # 完整报告，包括评论中写不下的发现
development-review merge-request objections                                                          # 开发者的异议，最先到期的在前
development-review merge-request answer-objection <异议编号> reject --by <安全人员> --note <依据>    # 成立时写 accept
```

**开发者不同意一条发现时**：在合并请求中回复 `异议 编号：理由`，编号在报告中。安全团队在 3 天内答复（建议值），超时告警（UC-49）。答复之前，合并请求的状态不变。以前安装的 Webhook 不接收评论，要再运行一次 `setup --apply`。

**改成门禁**：先把 `mr-audit.env` 中的 `AUDIT_MODE` 改为 `gate` 并重启服务，再运行第 4 步的命令，加上 `--mode gate --apply`。后者打开 Pipelines must succeed 和 All threads must be resolved。

GitLab 19.0 起使用签名令牌（`whsec_` 开头）；旧版本使用普通的密钥令牌。群组中新增的项目由服务自动补查；再运行一次 `setup --apply`，才会给它添加 Webhook。

| 变量 | 作用 |
|---|---|
| `ADSS_GITLAB_TOKEN` | GitLab 访问令牌。只给 `publish` 和 `serve` |
| `ADSS_GITLAB_ADMIN_TOKEN` | 角色 Maintainer 的令牌。只给 `setup`，用完撤销 |
| `ADSS_GITLAB_WEBHOOK_SECRET` | Webhook 的签名令牌或密钥令牌，至少 16 个字符 |
| `ADSS_LLM_BASE_URL`、`ADSS_LLM_MODELS` | 模型端点。建议两个模型，不设置时审计标为不完整 |

`--registered-only` 只允许资产清单中批准处理 L3 数据的模型。先用 `ai-asset-registry` 登记，或者去掉这个参数。取舍和局限见[第 25 章](../../../handbook/content/solution/ai-for-security/25-ai-for-code-security.md) 3.9 节。

其他子命令和参数用 `development-review --help` 查看。全部工具见 [`tools/README.md`](../../README.md)。
