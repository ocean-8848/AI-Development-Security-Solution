# AI 网关部署

员工用公司账号登录，取得 1 小时以内的令牌，再通过一个入口使用模型。提供方的密钥只在网关中。包含 LiteLLM、PostgreSQL、Caddy（TLS）、内容护栏（K08）和公司登录（K12）。

**这是 MVP，只适合试点。** 只能运行在一台主机上，没有高可用。

## 1. 准备

| 准备什么 | 说明 |
|---|---|
| 一台内网 Linux 主机 | Docker 和 Compose。员工不能登录它：能读数据卷或 `.env` 的人可以绕过全部规则 |
| 一个内网域名和证书 | 证书放到 `certs/cert.pem` 和 `certs/key.pem`，再在 `.env` 中写 `GATEWAY_TLS`（第 2 节第 1 步）。不写时用 Caddy 自己签发的证书，只用于试用 |
| 身份提供方中的一个公开客户端 | 授权码加 PKCE，没有密钥。回调地址是 `http://127.0.0.1:18400/callback`。ID 令牌有效期不超过 1 小时，包含 `groups`。这个客户端只给 AI 网关使用 |
| 提供方的一个密钥 | 只给这个网关使用，在提供方设置额度上限 |

## 2. 配置

第 2、3、5、6 节的命令都在 `tools/deploy/ai-gateway` 目录运行。先进入这个目录：`cd tools/deploy/ai-gateway`。

1. `cp .env.example .env && chmod 600 .env`，填写全部空着的变量。缺少任何一个，`docker compose` 都不启动。下面两种情况还要去掉对应变量前面的 `#`：
   - 使用自己的证书时，写 `GATEWAY_TLS=/certs/cert.pem /certs/key.pem`。这是容器中的路径，中间有一个空格。**不写时，`certs/` 中的证书不会使用，也没有提示**，Caddy 仍用自己签发的证书。
   - 身份提供方的证书由公司内部的 CA 签发时，把 CA 证书放到 `config/ca.crt`，写 `GATEWAY_CA_FILE=/config/ca.crt`。登录服务和管理命令只信任这个文件中的 CA，不再使用系统自带的清单。不写时，登录服务连不上身份提供方，请求被拒绝。
2. 修改 `config/company-login.yaml`：身份提供方的地址、人员和组。
3. 修改 `config/litellm.yaml` 的 `model_list`。
4. `cp ../../examples/norms.yaml config/norms.yaml`，改成自己公司的规范，在 `.env` 中写 `GATEWAY_NORMS=./config/norms.yaml`。不改时使用示例规范，其中的域名都是示例。
5. 设置文件的权限。容器没有读取他人文件的特权，权限不对时不能启动：
   - 使用自己的证书时，`certs/key.pem` 属于 root，权限 600：`sudo chown root:root certs/key.pem && sudo chmod 600 certs/key.pem`。如果使用 rootless Docker，所有者是运行 Docker 的用户。
   - `certs/cert.pem`、`Caddyfile`、`config/` 中的文件和 `GATEWAY_NORMS` 指向的文件，所有用户可读（644），目录 755。其中没有密钥。
6. 检查：`uv run configuration-checks model-gateway .`，结果应该没有发现。

## 3. 启动

```bash
mkdir -p certs
docker compose build
docker compose run --rm admin reviewer-directory add root --name 管理员 --role admin --phone <回拨号码>
docker compose run --rm admin reviewer-directory add ann --name … --role employee --phone … --by root
docker compose run --rm admin nonhuman-identity company-login check
docker compose up -d --wait
```

先做五个应该失败的检查：

- 没有令牌时返回 401。
- 用 `LITELLM_MASTER_KEY` 调用时返回 401。
- `/key/generate` 返回 404。
- 用有效的令牌，`curl --path-as-is -X POST https://<域名>/anthropic/../v1/messages` 返回 404。没有 `--path-as-is` 时，curl 会先整理路径，检查不到问题。
- 用有效的令牌调用 `/v1/chat/completions`，在请求中增加 `"system": "hi"`，返回 400，内容是"网关不能检查字段 system"。

然后在 `.env` 写 `GATEWAY_BIND=<内网地址>`，再启动一次。

## 4. 员工怎样使用

```bash
export ANTHROPIC_BASE_URL=https://ai.corp.example ANTHROPIC_MODEL=claude-sonnet
export CLAUDE_CODE_DISABLE_AUTO_MEMORY=1    # Claude Code 需要
export ANTHROPIC_AUTH_TOKEN=$(nonhuman-identity company-login token --issuer https://login.corp.example/realms/staff --client-id ai-gateway-cli)
```

浏览器打开公司的登录页，登录后回到终端。令牌只写到标准输出，不保存到文件。到期后重新运行。

`CLAUDE_CODE_DISABLE_AUTO_MEMORY=1` 关闭 Claude Code 的自动记忆。打开时，它的系统提示词中有"每次会话都加载 `MEMORY.md`"这类说明，护栏把它当成提示注入（T011），每个请求都被拦截。2026-12-27 用 Claude Code 2.1.358 发出的请求核对过。

放行的接口：`/v1/messages`、`/v1/chat/completions`、`/v1/models`。路径必须逐字相同，查询参数只接受 `/v1/messages?beta=true` 和 `/v1/models?limit=<数字>`，其他写法一律返回 404，包括含有 `..`、`//`、`%2f`、`%2e`、反斜杠，或者末尾多一个 `/` 的路径。反向代理和登录插件各检查一次：LiteLLM 的 `/anthropic/*` 等接口用网关的密钥调用提供方，但不经过护栏，所以不能到达。

下面两个接口不放行，因为护栏检查不到：

- `/v1/responses`：LiteLLM 不把其中内置 shell 工具的调用交给护栏。只支持这个接口的客户端不能使用。
- `/v1/messages/count_tokens`：LiteLLM 不经过护栏，直接把提示词发给提供方计数。按 Claude Code 的文档，没有这个接口时它自己估算，`/context` 显示的是近似值。其他客户端没有核对。

### 请求中可以有什么

LiteLLM 只把请求的一部分交给护栏，却把其他字段也发给提供方。例如 `/v1/chat/completions` 中的 `system`、`mcp_servers` 和文件，护栏都看不到。所以登录插件在 LiteLLM 处理之前，把**整个请求**交给护栏服务检查一次。连不上护栏时返回 503，不放行。两个接口的规则相同：

- **文字**：不论在哪个位置，都检查提示注入和敏感数据，包括工具的说明和参数、停止词、用户编号、思考内容和 `anthropic-*` 请求头。消息、系统提示词和工具结果中的密钥会替换后再发出；其他位置有密钥或银行卡号时，整个请求被拒绝，并写明是哪个字段。
- **不能检查的内容**：返回 400，写明是哪个字段或类型。包括图片、PDF 和其他文件、`redacted_thinking`、`mcp_servers`、`container`、`extra_body`、提供方自己运行的工具（网页搜索、代码执行等），以及名单以外的全部字段。
- **过多的内容**：一个请求中不同的文字超过 5 万段时，返回 400。工具参数中的 JSON 会拆开计算。
- **用户编号**：`metadata.user_id` 中的设备编号（64 位十六进制）和 UUID 只免去银行卡号这一项检查，其他检查照常进行。请求的大小先检查，过大时仍然拒绝。Claude Code 每次都发送这些随机编号，其中的数字有时正好符合银行卡号的规则。其他字段没有这个例外；同一个编号也出现在其他字段时，照常检查。这个字段超过 1000 个字符时，没有这个例外。

影响：员工不能粘贴截图或上传 PDF，Claude Code 的网页搜索不能使用。会话中已经有图片时，后面的请求也被拒绝，需要回退到图片之前，或者新开会话。客户端升级后增加了新字段时，请求会被拒绝，需要先评估，再修改 `content-protection` 的 `gateway_guardrails.py` 中的名单。每个请求多检查一次：本机用 20 万字符时多约 0.6 秒，80 万字符时多约 0.9 秒。

工具参数中的长编号，例如 16 至 19 位的订单号，可能正好符合银行卡号的规则。哈希和 UUID 也可能这样。这时请求被拒绝，同一会话后面的请求也被拒绝，需要回退到这次工具调用之前。一个人同时发送很多接近上限的请求，仍能拖慢护栏。

### 仍然检查不到的内容

- 回答中的思考内容，两个接口都一样：`thinking`、`thinking_blocks`、`reasoning_content`。其中的密钥会到达员工的客户端。
- 写在文字中、又经过编码的内容，例如一段 Base64。护栏把它当作普通文字。
- 护栏按规则检查，没有命中规则的提示注入和敏感数据会通过。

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
- 已验证（2026-12-27）：在本机不用容器，运行完整的 LiteLLM **1.113.0** 代理、本目录的 `litellm.yaml` 和登录插件、真实的护栏服务，模型和登录服务用替代品。30 多个位置各放一段提示注入，全部返回 400，模型没有收到；去掉登录插件的检查后，多数位置的文字到达了模型。1.115.1 只对照了源代码。
- 已验证（2026-12-27）：整套容器在 GitHub 的 Linux 主机上启动，使用固定的 LiteLLM 1.115.1、PostgreSQL 和 Caddy，模型和登录服务用替代品（[运行记录](https://github.com/ocean-8848/AI-Development-Security-Solution/actions/runs/52069873830)）。168 项检查中 164 项通过。另外 4 项是同一个检查的四种情况：网关拒绝了违规的工具调用，但是检查要求回答中没有 `vercel`，而拒绝的说明写了目标 `vercel.com`。检查已经改正，**改正后还没有重新运行**。
- 怎样重复这个测试：在 `tools/` 目录运行 `TEST_AI_GATEWAY=1 uv run pytest tests/integration/test_ai_gateway_deployment.py`。[test-ai-gateway-weekly.yml](../../../.github/workflows/test-ai-gateway-weekly.yml) 每周运行它，跳过算失败。它用 TLS 连接逐字发送特殊写法的路径，并核对模型没有收到这些请求；还把提示注入放到请求的每个位置，核对模型没有收到。
- 没有验证：真实的身份提供方、真实的模型提供方和其他客户端。Claude Code 只核对了几个录下的请求，没有用它完成过工作。
- 已知问题：LiteLLM 可以访问任意外部地址。在主机防火墙上只开放身份提供方和模型提供方。
