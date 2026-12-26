# AI 网关部署

员工用公司账号登录，取得 1 小时以内的令牌，再通过一个入口使用模型。提供方的密钥只在网关中。包含 LiteLLM、PostgreSQL、Caddy（TLS）、内容护栏（K08）和公司登录（K12）。

**这是 MVP，只适合试点。** 只能运行在一台主机上，没有高可用。

## 1. 准备

| 准备什么 | 说明 |
|---|---|
| 一台内网 Linux 主机 | Docker 和 Compose。员工不能登录它：能读数据卷或 `.env` 的人可以绕过全部规则 |
| 一个内网域名和证书 | 证书放到 `certs/cert.pem` 和 `certs/key.pem`。没有时用 Caddy 自己签发的，只用于试用 |
| 身份提供方中的一个公开客户端 | 授权码加 PKCE，没有密钥。回调地址是 `http://127.0.0.1:18400/callback`。ID 令牌有效期不超过 1 小时，包含 `groups`。这个客户端只给 AI 网关使用 |
| 提供方的一个密钥 | 只给这个网关使用，在提供方设置额度上限 |

## 2. 配置

1. `cp .env.example .env && chmod 600 .env`，填写全部空着的变量。缺少任何一个，`docker compose` 都不启动。
2. 修改 `config/company-login.yaml`：身份提供方的地址、人员和组。
3. 修改 `config/litellm.yaml` 的 `model_list`。
4. 复制 `examples/norms.yaml`，改成自己公司的规范，在 `.env` 中用 `GATEWAY_NORMS` 指向它。不改时使用示例规范，其中的域名都是示例。
5. 设置文件的权限。容器没有读取他人文件的特权，权限不对时不能启动：
   - 使用自己的证书时，`certs/key.pem` 属于 root，权限 600：`sudo chown root:root certs/key.pem && sudo chmod 600 certs/key.pem`。如果使用 rootless Docker，所有者是运行 Docker 的用户。
   - `certs/cert.pem`、`Caddyfile`、`config/` 中的文件和 `GATEWAY_NORMS` 指向的文件，所有用户可读（644），目录 755。其中没有密钥。
6. 检查：`configuration-checks model-gateway deploy/ai-gateway`，结果应该没有发现。

## 3. 启动

```bash
mkdir -p certs
docker compose build
docker compose run --rm admin reviewer-directory add root --name 管理员 --role admin --phone <回拨号码>
docker compose run --rm admin reviewer-directory add ann --name … --role employee --phone … --by root
docker compose run --rm admin nonhuman-identity company-login check
docker compose up -d --wait
```

先做四个应该失败的检查：

- 没有令牌时返回 401。
- 用 `LITELLM_MASTER_KEY` 调用时返回 401。
- `/key/generate` 返回 404。
- 用有效的令牌，`curl --path-as-is -X POST https://<域名>/anthropic/../v1/messages` 返回 404。没有 `--path-as-is` 时，curl 会先整理路径，检查不到问题。

然后在 `.env` 写 `GATEWAY_BIND=<内网地址>`，再启动一次。

## 4. 员工怎样使用

```bash
export ANTHROPIC_BASE_URL=https://ai.corp.example ANTHROPIC_MODEL=claude-sonnet
export ANTHROPIC_AUTH_TOKEN=$(nonhuman-identity company-login token --issuer https://login.corp.example/realms/staff --client-id ai-gateway-cli)
```

浏览器打开公司的登录页，登录后回到终端。令牌只写到标准输出，不保存到文件。到期后重新运行。

放行的接口：`/v1/messages`、`/v1/chat/completions`、`/v1/models`。路径必须逐字相同，查询参数只接受 `/v1/messages?beta=true` 和 `/v1/models?limit=<数字>`，其他写法一律返回 404，包括含有 `..`、`//`、`%2f`、`%2e`、反斜杠，或者末尾多一个 `/` 的路径。反向代理和登录插件各检查一次：LiteLLM 的 `/anthropic/*` 等接口用网关的密钥调用提供方，但不经过护栏，所以不能到达。

下面两个接口不放行，因为护栏检查不到：

- `/v1/responses`：LiteLLM 不把其中内置 shell 工具的调用交给护栏。只支持这个接口的客户端不能使用。
- `/v1/messages/count_tokens`：LiteLLM 不经过护栏，直接把提示词发给提供方计数。按 Claude Code 的文档，没有这个接口时它自己估算，`/context` 显示的是近似值。其他客户端没有核对。

在放行的接口中，护栏也不是全部看得到。LiteLLM 1.115.1 的源代码只把文字、图片、工具调用和工具结果交给护栏，本方案的护栏不检查图片。`/v1/messages` 中下面的内容不经检查就通过：

- 请求中的文件（`document`，例如 PDF），以及 `tool_result` 中的文件。
- 回答中的思考内容（`thinking`）。
- 提供方自己运行的工具的结果，例如代码执行。网页搜索的标题和地址除外。

这是没有解决的问题。告诉员工不要通过这个入口上传含有敏感数据的文件。

## 5. 停用一个人

两种办法都在下一次请求时生效，不等令牌到期：

```bash
docker compose run --rm admin model-gateway gateway-key block --user ann --by <安全人员> --reason <原因>    # 可以恢复
docker compose run --rm admin reviewer-directory deactivate ann --by root                                  # 离职
```

第一条命令会提示没有配置 LiteLLM。这里不需要配置：这套部署不接受 LiteLLM 自己的密钥。

## 6. 日常

- **登录服务或护栏停止时**：请求被拒绝，不会放行。登录的配置写错，或者连不上身份提供方时，也被拒绝，返回 503，原因在 `audit.jsonl`。数据库停止时会怎样，没有测试。
- **日志**：LiteLLM 的用量日志有人员编号、模型和 Token 数，没有提示词和回答，保留 30 天。登录被拒绝的记录在 `data` 卷的 `audit.jsonl`，护栏的记录在 `events` 卷。
- **备份**：`docker compose stop` 之后打包 `data` 和 `database` 卷，并另外保存 `LITELLM_SALT_KEY`。
- **升级 LiteLLM**：同时修改 `compose.yaml` 中的版本和摘要，运行第 2 节第 6 步，再运行一次真实容器的测试。

## 7. 已经验证和没有验证

- 已验证（2026-12-27）：第三方镜像的摘要与镜像仓库接口的回答相同；`docker compose config` 能读取，缺少密钥时拒绝；登录命令、登录服务和认证插件，用本机的假身份提供方测试；认证插件的接口对照了 LiteLLM 1.115.1 的文档和源代码；放行路径的规则用 40 多种写法测试，Caddy 比较请求行原文这一点来自 Caddy 2.11.9 的源代码。
- **没有验证：整套容器还没有启动过。** 测试已经写好：在 `tools/` 目录运行 `TEST_AI_GATEWAY=1 uv run pytest tests/integration/test_ai_gateway_deployment.py`。`.github/workflows/test-ai-gateway-weekly.yml` 每周运行它，跳过算失败。它用 TLS 连接逐字发送特殊写法的路径，并核对模型没有收到这些请求。
- 没有验证：真实的身份提供方、真实的模型提供方和员工的客户端。
- 已知问题：LiteLLM 可以访问任意外部地址。在主机防火墙上只开放身份提供方和模型提供方。
