# ADSS 待办

## 怎样维护

待办只写在本文件，而且只写没有做完的部分。做完一项就删除一行，做过什么从 Git 和组件小节（P01–P06）查。`docs/research/` 只放研究资料。

2026-12-29 逐项核对过代码。"已有"是代码中找到的部分，"还缺"是要做的部分。已有不等于在真实环境验证过，验证情况见组件小节。

## 待办

| 优先级 | 事项 | 已有 | 还缺 |
|---|---|---|---|
| P0 | 外部 AI 应用的授权 | 导入 Google 和 Microsoft 的授权，撤销后复查（`nonhuman-identity application-grants`） | 用真实的租户验证 |
| P0 | Windows 电脑和浏览器扩展的盘点 | 导入 Fleet 的结果（`endpoint-inventory`） | 用真实的 Fleet 和 Windows 电脑验证 |
| P1 | 组件市场 | 把批准的组件写成 Claude Code 的市场（`component-trust marketplace`） | 撤销后核对员工电脑；覆盖其他客户端 |
| P1 | 在提供方吊销模型密钥 | OpenAI 和 Anthropic 的吊销和读回，登记使用位置（`credential-management`） | 用真实的接口验证 |
| P1 | 自研模型网关的部署 | 部署文件和启动步骤（`products/deploy/services/model-gateway`） | 在 Docker 中完整启动并验证；命令行取得调用方令牌 |
| P1 | 公网 AI 服务的盘点 | 把 nuclei 和 httpx 的结果与资产登记比较（`ai-asset-registry public-services <结果文件>`） | 限定扫描范围的说明；用真实结果验证 |
| P1 | 平台上的 AI 资产 | — | Microsoft 365 Copilot、低代码 Agent 和自建 MCP Server 的导入与验收样板 |
| P1 | 智能问数 | — | 数据库行级权限和 SQL 检查的样板 |
| P1 | 图片、扫描件和 PDF | 读不了的内容转人工 | 在沙箱中取出文字，再送入现有检查；没有把握时仍转人工 |
| P1 | 上线前的应用红队测试 | — | 用 promptfoo 验证双用户越权 |
| P1 | Agent 出站和代码平台 | 出站代理和合并检查 | 部署样板；验证直连失败，以及追加提交后旧批准失效 |
| P1 | 中文敏感数据 | 有固定格式的字段 | 姓名、地址和金额的规则（2026-12-29 实测：两段样例都判为 L1） |
| P1 | Agent 式攻击的检测 | 诱饵的发放和告警（`intrusion-decoys`） | 检测用例和处置剧本 |
| P2 | 多副本和写操作 | — | 多副本状态库；写操作的预演和幂等参数 |
