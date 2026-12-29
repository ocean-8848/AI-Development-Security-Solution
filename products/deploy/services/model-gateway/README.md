# 自研模型网关部署

这是 `model-gateway` 的单主机 MVP 部署。它用登记过的调用方短期令牌、资产批准和数据等级限制模型调用；状态库保存在 Docker volume 中。生产环境要把状态目录放到独立主机或服务账号，不能让被保护的 Agent 读写它。

## 启动

在本目录执行：

```bash
cp .env.example .env && chmod 600 .env
# 修改 config/model-gateway.yaml，只写批准的模型、调用方和上游地址
docker compose config --quiet
docker compose build model-gateway
```

启动之前先登记。没有登记和批准的模型、调用方，网关全部拒绝。下面每一行前面加 `docker compose run --rm admin`，口令由本人在终端输入：

```bash
reviewer-directory add <管理员> --name <姓名> --role admin --phone <回拨号码>          # 再登记资产的负责人和批准人
ai-asset-registry add /config/<模型的卡片>.yaml --by <申报人>                           # 名称与配置中的模型 id 相同。写法见 examples/agent-card.yaml
ai-asset-registry approve <资产编号> --by <批准人>                                      # 先补齐卡片要求的检查。调用方也这样登记和批准
nonhuman-identity agent create <调用方> --asset <资产编号> --owner <负责人> --mode service --grant adss-model-gateway=model:invoke --by <办理人>
```

把卡片放进 `config/`，它在容器中是 `/config/`。最后启动：

```bash
docker compose up -d
docker compose ps        # 状态应当是 healthy
```

调用入口是 `http://127.0.0.1:8790`，生产环境前面必须放企业反向代理和 TLS。网关只接受本机的 Host，所以代理转发时把 Host 改写成 `127.0.0.1:8790`，否则返回 421。令牌由 `nonhuman-identity` 签发，不能把模型提供方密钥写进配置；需要密钥时使用 `credential-management` 的 `vault://` 引用。

## 检查

```bash
docker compose run --rm admin model-gateway check /config/model-gateway.yaml
uv run --project ../../.. configuration-checks deployment .
```

自动化测试检查启动参数、端口和健康检查。没有在 Docker 中完整启动过，没有验证真实模型提供方、真实身份提供方和多副本部署。多副本需要先设计远端状态库和停止状态同步，本目录不宣称支持。
