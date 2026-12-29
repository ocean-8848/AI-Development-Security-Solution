# 部署目录

先按要做的事选一行，再读那一行的说明。全部是 MVP，只适合试点，没有在真实的企业中验证。每一项验证过什么、没有验证什么，写在"读哪一份"一栏的说明中。

场景和工具的对照见 [P00 产品总览](../../handbook/content/capabilities/overview/P00-overview.md)第 4 节。

目录按运行的地方分：服务器上是 `services/`，员工电脑上是 `workstation/`，业务仓库的流水线中是 `pipelines/`。

## 服务器：`services/`

| 目录 | 得到什么 | 先准备什么 | 读哪一份 |
|---|---|---|---|
| `services/litellm-gateway/` | 员工用公司账号登录，经一个入口使用模型 | Docker、身份提供方和模型密钥 | [services/litellm-gateway/README.md](services/litellm-gateway/README.md) |
| `services/model-gateway/` | 自研模型网关：按资产批准、调用方和数据等级放行模型请求 | Docker；已登记并批准的模型和调用方 | [services/model-gateway/README.md](services/model-gateway/README.md) |
| `services/shared-mcp-gateway/` | 给一个团队用 4 周的多人 MCP 网关试点 | Docker、三个内网域名和审批人 | [services/shared-mcp-gateway/README.md](services/shared-mcp-gateway/README.md) |
| `services/merge-request-audit/` | 集中的合并请求审计服务，把结果写回 GitLab。不运行服务时，用[流水线模板](pipelines/gitlab/gitlab-mr-audit.yml) | Docker、GitLab 群组访问令牌、模型端点和 HTTPS 反向代理 | [合并请求审计启动步骤](../packages/development-review/README.md#合并请求审计)；[审计工作台的局限（P02）](../../handbook/content/capabilities/development/P02-development.md#k20) |
| `services/package-proxy/` | npm 包代理，阻断过新的或禁用的包 | Docker 和 Verdaccio 配置 | [services/package-proxy/README.md](services/package-proxy/README.md) |
| `services/intrusion-decoys/` | 网页诱饵和无权限凭证，触碰即告警 | 隔离虚拟机、Docker 和审计日志 | [services/intrusion-decoys/README.md](services/intrusion-decoys/README.md) |
| `services/conversation-purge/` | 定时删除到期的会话记录。它是定时任务，不是常驻的服务 | 已经运行的 `content-protection`，和它使用同一个状态目录 | [员工 AI 会话中的违规部署](../packages/content-protection/README.md#员工-ai-会话中的违规部署) |

- **共用的镜像**：`Dockerfile`。除了包代理和诱饵，上面用 Compose 启动的部署和流水线都用它。构建命令在文件开头。
- **公司规范**：审计合并请求之前，把 `secure_coding_standard.yaml` 放进 `company-standard/`，它会进入镜像。见 [company-standard/README.md](company-standard/README.md)。

> **数据卷按 Compose 的项目名查找，不按目录名。** 每个 `compose.yaml` 都写明了项目名。其中三个沿用目录改名之前的名称，不要改：LiteLLM 网关是 `ai-gateway`，多人 MCP 网关是 `pilot`，合并请求审计是 `deploy`。改了以后会挂载新的空卷。自己指定过 `-p` 或 `COMPOSE_PROJECT_NAME` 时，继续用同一个名称。
>
> 从旧目录升级时，先把本机的 `.env`、`mr-audit.env`、`certs/`、`secrets/`、改过的 `config/` 和公司规范移到新目录，再启动。

## 员工电脑：`workstation/`

| 目录 | 得到什么 | 先准备什么 | 读哪一份 |
|---|---|---|---|
| `workstation/jamf/` | 用 Jamf Pro 下发 Agent 设置、编码规范和终端采集器 | Jamf Pro 或同类设备管理产品 | [workstation/jamf/README.md](workstation/jamf/README.md) |
| `workstation/coding-standard/` | 把编码规范和托管设置装到一台 macOS 或 Linux 电脑 | 编译好的规范目录和基线目录 | [安全编码规范](../packages/development-review/README.md#安全编码规范) |
| `workstation/collector/` | 在员工的 Mac 上安装和卸载盘点的采集器 | 采集器文件、设备凭证和 Python 3.11 | [jamf/README.md](workstation/jamf/README.md) 第 4 节 |

后两个目录是安装脚本，`jamf/` 会用到它们。用其他设备管理产品时，直接运行这些脚本。

## 流水线：`pipelines/`

复制到业务仓库或安全团队的项目中使用。设置方法写在每个文件的开头。

| 做什么 | GitHub | GitLab |
|---|---|---|
| 扫描 Skill、MCP 配置和指令文件 | [github-component-scan.yml](pipelines/github/github-component-scan.yml) | [gitlab-component-scan.yml](pipelines/gitlab/gitlab-component-scan.yml) |
| 检查 AI 部署文件和网关配置 | [github-configuration-checks.yml](pipelines/github/github-configuration-checks.yml) | [gitlab-configuration-checks.yml](pipelines/gitlab/gitlab-configuration-checks.yml) |
| 受保护分支的变更闸门，只用固定规则 | 没有 | [gitlab-change-checks.yml](pipelines/gitlab/gitlab-change-checks.yml) |
| 用模型审计合并请求 | 没有 | [gitlab-mr-audit.yml](pipelines/gitlab/gitlab-mr-audit.yml) |

## 用哪一个 AI 网关

仓库中有两个，是两种部署，请求只经过其中一个。

| | LiteLLM 网关（`services/litellm-gateway/`） | 自研的 `model-gateway` |
|---|---|---|
| 什么时候用 | 员工用公司账号登录后使用模型，需要一套能直接启动的部署 | 自建的应用和 Agent 调用模型，需要按应用、数据等级和模型的批准来控制 |
| 谁能调用 | 员工，用公司登录换来的 1 小时以内的令牌 | 已登记的调用方，用 `nonhuman-identity` 签发的短期令牌 |
| 提供方的密钥放在哪里 | 这套部署的 `.env` | 密钥库 `credential-management` |
| 怎样启动 | Docker Compose，步骤在它的说明中 | Docker Compose，步骤在 [`model-gateway/README.md`](services/model-gateway/README.md)。先登记并批准模型。调用方的令牌只能用 Python 接口取得，步骤见 `examples/model-gateway.yaml` 的开头 |
| 能力和局限 | [litellm-gateway/README.md](services/litellm-gateway/README.md) 第 4 节和第 7 节 | [P04 的模型网关](../../handbook/content/capabilities/runtime/P04-runtime.md#k06) |
