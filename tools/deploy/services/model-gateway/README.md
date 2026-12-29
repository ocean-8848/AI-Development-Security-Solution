# 自研模型网关部署

这是 `model-gateway` 的单主机 MVP 部署。它用登记过的调用方短期令牌、资产批准和数据等级限制模型调用；状态库保存在 Docker volume 中。生产环境要把状态目录放到独立主机或服务账号，不能让被保护的 Agent 读写它。

## 启动

在本目录执行：

```bash
cp .env.example .env && chmod 600 .env
# 修改 config/model-gateway.yaml，只写批准的模型、调用方和上游地址
docker compose config --quiet
docker compose up -d --build
```

调用入口是 `http://127.0.0.1:8790`，生产环境前面必须放企业反向代理和 TLS。令牌由 `nonhuman-identity` 签发，不能把模型提供方密钥写进配置；需要密钥时使用 `credential-management` 的 `vault://` 引用。

## 检查

```bash
docker compose run --rm --entrypoint=model-gateway model-gateway serve --help
uv run --project ../../.. configuration-checks deployment .
```

没有验证真实模型提供方、真实身份提供方和多副本部署。多副本需要先设计远端状态库和停止状态同步，本目录不宣称支持。
