# ADSS 待办与文档处置

## 放置决定

待办集中放在本文件。`docs/research/` 只保留研究资料和不可变快照；`docs/GOAL-violation-intent.md` 只记录该目标的验收结果，产品实现待办不再分散写在研究快照里。清单来自 2026-12-26 的差距分析、违规意图目标第 8 节和 P00 产品总览，并以当前代码和文档为准，按优先级排序。

## 待办

1. 建立公司 Git/MDM 可下发的组件市场，覆盖插件、MCP 和 Skill；撤销后核对终端是否消失（P1）。
2. 导出签名扫描结论，增加 GitHub/GitLab 模板和 SARIF 导入（P1）。
3. 接入两家模型提供方的密钥吊销和读回，登记密钥所在平台（P1）。
4. 提供 LiteLLM、PostgreSQL、反向代理和护栏的网关部署样板（P1）。
5. 部署包代理并导出 `component-trust` 禁用名单，锁定 Verdaccio 6.x（P1）。
6. 导入 Google/Microsoft 的 AI 应用授权，撤销后复查（P0）。
7. 导入 Fleet 的 Windows `ai_tools` 结果，补充浏览器扩展盘点（P0/P1）。
8. 为 Microsoft 365 Copilot、低代码 Agent 和自建 MCP Server 提供资产导入与验收样板（P1）。
9. 增加智能问数的数据库行级权限和 SQL 检查样板（P1）。
10. 用 subfinder/nuclei 盘点公网 AI 服务，并与资产登记比对（P1）。
11. 在沙箱中解析图片、扫描件和 PDF，再送入现有检查；不确定时转人工（P1）。
12. 用 promptfoo 验证上线前 AI 应用的双用户越权场景（P1）。
13. 给 Agent 出站和代码平台增加部署样板，验证直连失败和追加提交后旧批准失效（P1）。
14. 增加中文姓名、地址和金额规则，补齐诱饵凭证发放与登记（P1）。
15. 设计多副本状态库、写操作预演/幂等参数和 Agent 式攻击检测用例（P1/P2）。

## 历史文档处置清单

以下文件内容已被新的持续维护文档或 2026-12-26/27 快照覆盖，建议下次确认后删除；本次不删除，因为它们不是本次创建，且删除会改变研究追溯链：

- `docs/research/findings-2026-12-08.md`
- `docs/research/risk-points.md`
- `docs/research/app-secrets.md`
- `docs/research/product-risks.md`
- `docs/research/notes-cloud-and-external-agents.md`
- `docs/research/notes-gateway-and-accounts.md`
- `docs/research/notes-ai-for-security.md`
- `docs/research/notes-products-code.md`
- `docs/research/notes-products-data.md`
- `docs/research/notes-products-domains.md`
- `docs/research/notes-products-pentest.md`
- `docs/research/notes-products-soc.md`

不列入删除：`artexpot-2026-12-27.md`、`scenario-coverage.md`、`scenario-gaps-2026-12-25.md`，因为仍有当前页面引用或交接要求保留。真正删除时必须同步 `docs/research/README.md`、`handbook/site/checks/check.mjs` 的 `NOT_HERE` 和 `handbook/site/checks/check.selftest.mjs`。
