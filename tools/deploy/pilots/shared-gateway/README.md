# 试点部署

给一个团队用 4 周。包含多人 MCP 网关和审批网页（K07）、公司登录和 Agent 身份（K12）、凭证代理（K15）。只读检查（K26、K29）不需要部署，见第 6 节。

**这是 MVP，只适合试点。** 状态在一台主机的 SQLite 中，不支持多副本和高可用。不要接入生产的付款、删除和权限操作。

## 1. 准备

| 准备什么 | 说明 |
|---|---|
| 一台内网 Linux 主机 | Docker 和 Compose。员工和 Agent 不能登录它：能读状态卷的人可以绕过全部规则 |
| 三个内网域名 | `approve.`、`mcp.`、`cred.` 加上 `PILOT_DOMAIN`，都指向这台主机 |
| TLS 证书 | 三个域名的证书放到 `certs/cert.pem` 和 `certs/key.pem`。没有时用 Caddy 自己签发的，只用于试用 |
| 身份提供方中的一个应用 | 回调地址是 `https://approve.<域名>/login/callback`。令牌有效期不超过 1 小时 |
| 人 | 试点负责人 1 名，安全审批人至少 2 名（R3 不能由发起人批准） |

## 2. 配置

1. 修改 `config/` 的五个文件。把 `agents.corp.example` 换成自己的域名。
2. 选 2 到 3 个工具写进 `shared-mcp-gateway.yaml`，以只读为主。在其中写 `trial_until`，先试运行。
3. 写环境变量到 `.env`：

```bash
PILOT_DOMAIN=agents.corp.example
PILOT_TLS=/certs/cert.pem /certs/key.pem
# 有内部 CA 时：系统 CA 加上内部 CA，合成一个文件。它会代替系统的 CA 清单
# PILOT_CA_FILE=/config/ca.crt
```

## 3. 初始化

以下命令都在容器中运行：前面加 `docker compose run --rm admin`。口令由本人在终端输入。

```bash
mkdir -p secrets certs && touch secrets/mcp-hub && chmod 700 secrets
docker compose build admin

# 以下每一行前面加 docker compose run --rm admin
reviewer-directory add root --name 管理员 --role admin --phone <回拨号码>         # 第一个人必须是 admin
reviewer-directory add ann  --name … --role employee --phone … --by root        # 每个参加的人
credential-management put company-login/web --agent company-login         # 身份提供方给的 client_secret
nonhuman-identity company-login check /config/company-login.yaml
ai-asset-registry add /config/gateway-asset-card.yaml                    # 资产卡片，格式见 examples/agent-card.yaml
ai-asset-registry approve <编号> --by <安全人员>
nonhuman-identity agent create mcp-hub --asset <编号> --owner <人员> --grant https://release.corp.example=release:read
tool-gateway shared-mcp check /config/shared-mcp-gateway.yaml
tool-gateway approvals activate /config/approval-rules.yaml --by root   # 没有启用时，审批网页不启动
```

把 `agent create` 显示的凭证写入 `secrets/mcp-hub`。文件要能被容器用户 10001 读取，不能被其他人读取：`chown 10001 secrets/mcp-hub && chmod 400 secrets/mcp-hub`。

凭证代理：为 Agent 建立身份（`--mode service --grant adss-cred-proxy=use:github-api`），保存真实密钥（`credential-management put github/shop-bot --agent adss-cred-proxy`），运行 `credential-proxy check /config/credential-proxy.yaml`。

## 4. 启动

```bash
docker compose up -d --wait shared-mcp-gateway approvals credential-proxy    # 默认只在本机的 443 端口
```

在本机检查后，在 `.env` 写 `PILOT_BIND=<内网地址>` 再启动一次。先做两个应该失败的检查：没有登录的请求得到 401；发起人不能批准自己的 R3。

## 5. 四周的安排

| 时间 | 做什么 | 进入下一步的条件 |
|---|---|---|
| 第 1 周 | 试运行。R0–R2 只记录，R3 照常审批 | 登录和调用没有未解决的故障 |
| 第 2 周 | 看 `tool-gateway policy trial`：哪些工具会经常被拦。修改等级，或把工具拆开 | 预计的人工确认每人每天少于 5 次（建议值） |
| 第 3 周 | 删除 `trial_until`，重启网关，开始拦截 | 业务能完成，误拦有记录 |
| 第 4 周 | 演练：`tool-gateway policy kill mcp-hub`，恢复；停用一个人；恢复一次备份 | 停止在 1 分钟内生效；恢复成功 |

试运行期间仍然拦截：R3、白名单之外的工具、次数和金额上限、超过工具数据等级的内容、停止开关。没有写明是否写到外部、能否撤销等事实的工具按 R3 处理，也会拦截。**读过外部内容后的 R2 操作在试运行期间会真的执行。**

## 6. 只读检查

不需要部署，不访问网络，不改被检查的目录。

```bash
configuration-checks repository <仓库>   # 部署文件和 AI 网关配置，一份结果
```

流水线模板在 `ci/`。先只报告，两周后再拦截新增的问题。

## 7. 日常

- **R3 操作要两步**：先由员工申请、安全人员批准临时权限（`nonhuman-identity agent request-jit …`、`nonhuman-identity agent approve-jit …`），再调用工具并在网页批准这一次的参数。
- **停止**：`tool-gateway policy kill <Agent>` 停一个，`tool-gateway policy kill '*'` 停全部。`docker compose stop` 会让全部工具不可用，不会放行。
- **备份**：`docker compose stop` 之后打包 `data` 卷。它含有密钥库和签名密钥，按 L4 保管。
- **审计**：`tool-gateway policy verify` 检查日志的哈希链，以及上次校验时的最后一条在不在。有意轮换日志以后，加 `--accept <原因> --by <人员>` 运行一次，登录后核对上次和现在的条数，再输入 `accept`。日志在 `data` 卷的 `audit.jsonl`，每天复制到另一台主机。
- **退出试点**：把员工电脑上的 MCP 地址改回去，吊销 `mcp-hub` 的身份，在提供方吊销放进密钥库的全部密钥，再删除卷。

## 8. 已经验证和没有验证

- 已知问题：服务可以访问任意外部地址（`configuration-checks repository` 会报告 B017）。在主机防火墙上只开放身份提供方、内部系统和凭证代理的上游。
- 已验证（2026-12-26）：Docker Compose、Caddy 2.10、Dex 2.45.0。从员工登录、调用工具、R3 由另一人批准、凭证代理，到停止开关，见 `tests/integration/test_pilot_deployment.py`。
- 没有验证：用 `deploy/operations/compose/Dockerfile` 构建的镜像（测试镜像用同样的安装包，但不经过 uv 和 apt）；真实的企业身份提供方；真实的员工和业务系统；多台主机。
