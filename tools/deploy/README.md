# 部署目录

先按要做的事选一行，再读那一行的说明。全部是 MVP，只适合试点，没有在真实的企业中验证。每一项验证过什么、没有验证什么，写在"读哪一份"一栏的说明中。

场景和工具的对照见 [P00 产品总览](../../handbook/products/P00-overview.md)第 4 节。

## 部署什么

| 目录 | 得到什么 | 先准备什么 | 读哪一份 |
|---|---|---|---|
| `ai-gateway/` | 员工用公司账号登录，经一个入口使用模型。包含 LiteLLM、数据库、反向代理和护栏 | 一台装有 Docker 的内网 Linux 主机；内网域名和证书；身份提供方中的一个公开客户端；模型提供方的一个密钥 | [ai-gateway/README.md](ai-gateway/README.md) |
| `model-gateway/` | 自研模型网关：按资产批准、调用方和数据等级放行模型请求 | Docker；已登记并批准的模型和调用方；企业内部模型提供方地址 | [model-gateway/README.md](model-gateway/README.md) |
| `pilot/` | 给一个团队用 4 周：多人 MCP 网关、审批网页、公司登录和凭证代理 | 一台装有 Docker 的内网 Linux 主机；三个内网域名和证书；身份提供方中的一个应用；至少 2 名安全审批人 | [pilot/README.md](pilot/README.md) |
| `package-proxy/` | npm 包代理。发布不满 7 天的版本和禁用的包装不到 | Docker；能运行 `component-trust` 的环境，用它生成配置；公司的 HTTPS 反向代理；出口防火墙禁止直接访问公共仓库 | [package-proxy/README.md](package-proxy/README.md) |
| `intrusion-decoys/` | 一个只有假内容的网页系统，和没有权限的诱饵凭证。有人碰它就告警 | 一台单独隔离的虚拟机，装有 Docker；带 sha256 摘要的 nginx 镜像；一台保存审计日志的登记机器；证书；法务的书面确认 | [intrusion-decoys/README.md](intrusion-decoys/README.md) |
| `jamf/` | 用 Jamf Pro 下发三样东西：Agent 和浏览器（Chrome、Edge）的托管设置、编码规范、终端盘点的采集器 | Jamf Pro 或同类的设备管理产品；一台运行盘点中心服务的主机和证书；员工电脑上的 Python 3.11 或更新版本 | [jamf/README.md](jamf/README.md) |
| 本目录的 `compose.yaml` | 集中的合并请求审计服务，把结果写回 GitLab。不想运行服务时，用流水线模板 [`../ci/gitlab-mr-audit.yml`](../ci/gitlab-mr-audit.yml) | Docker；GitLab 的群组访问令牌；模型端点，建议两个模型；公司的 HTTPS 反向代理 | 启动步骤：[tools/README.md 的"合并请求审计"](../README.md#合并请求审计)。没有验证的部分：[P02 的审计工作台](../../handbook/products/P02-development.md#k20)，"局限"一行 |
| `standard/` | 不单独部署。公司的编码规范放在这里，构建镜像时放进合并请求审计服务 | 公司的 `secure_coding_standard.yaml` | [standard/README.md](standard/README.md) |

> 不要给已经部署的目录改名。Docker Compose 默认用目录名给数据卷命名。改名以后，它会使用新的空卷，原来的数据看起来就不见了。`intrusion-decoys/` 写了固定的项目名，不受这一点影响。

## 用哪一个 AI 网关

仓库中有两个，是两种部署，请求只经过其中一个。

| | LiteLLM 网关（`ai-gateway/`） | 自研的 `model-gateway` |
|---|---|---|
| 什么时候用 | 员工用公司账号登录后使用模型，需要一套能直接启动的部署 | 自建的应用和 Agent 调用模型，需要按应用、数据等级和模型的批准来控制 |
| 谁能调用 | 员工，用公司登录换来的 1 小时以内的令牌 | 已登记的调用方，用 `nonhuman-identity` 签发的短期令牌 |
| 提供方的密钥放在哪里 | 这套部署的 `.env` | 密钥库 `credential-management` |
| 怎样启动 | Docker Compose，步骤在它的说明中 | Docker Compose，步骤在 [`model-gateway/README.md`](model-gateway/README.md)。先登记并批准模型。调用方的令牌只能用 Python 接口取得，步骤见 `examples/model-gateway.yaml` 的开头 |
| 能力和局限 | [ai-gateway/README.md](ai-gateway/README.md) 第 4 节和第 7 节 | [P04 的模型网关](../../handbook/products/P04-runtime.md#k06) |

## 流水线模板和脚本

| 文件 | 用途 | 说明在哪里 |
|---|---|---|
| `deploy/github-component-scan.yml`、`deploy/gitlab-component-scan.yml` | 在业务仓库的流水线中扫描 Skill、MCP 配置和指令文件 | 文件开头 |
| `deploy/install-standard.sh` | 把编码规范和托管设置装到一台 macOS 或 Linux 电脑 | [安全编码规范](../README.md#安全编码规范) |
| `deploy/install-collector.sh`、`deploy/uninstall-collector.sh`、`deploy/endpoint-collector.plist` | 在员工的 Mac 上安装和卸载盘点的采集器 | [jamf/README.md](jamf/README.md) 第 4 节 |
| `deploy/conversation-purge.cron`、`deploy/conversation-purge.plist` | 定时删除到期的会话记录 | [员工 AI 会话中的违规部署](../README.md#员工-ai-会话中的违规部署) |
| `deploy/Dockerfile` | 合并请求审计、AI 网关、团队试点和流水线共用的镜像。诱饵用自己的 | 文件开头 |
