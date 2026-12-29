# 仓库地图

## 先按任务找入口

| 任务 | 先看 | 主要实现 |
|---|---|---|
| 了解风险模型和分级 | `handbook/content/solution/governance/01-landscape-threat-model.md` | `handbook/` 安全方案 |
| 治理 AI 资产和准入 | AI 资产与准入平台 | `tools/packages/ai-asset-registry` |
| 扫描 Skill、MCP 或模型文件 | AI 组件准入扫描器 | `tools/packages/component-trust` |
| 限制模型调用 | 模型调用网关 | `tools/packages/model-gateway` |
| 限制 Agent 调工具 | Agent 工具策略网关 | `tools/packages/tool-gateway` |
| 管理密钥和短期凭证 | 密钥管理、非人类身份 | `tools/packages/credential-management`、`nonhuman-identity` |
| 检查研发和部署配置 | 配置与部署基线检查 | `tools/packages/configuration-checks` |
| 检测和处置事件 | AI 遥测与事件止损 | `tools/packages/incident-response` |
| 修改安全要求 | 主责方案章节 | `handbook/content/solution/`，再运行 `handbook/site/build/sync.mjs` |
| 修改派生网页内容 | 对应源文件 | 不直接修改生成物 |

## 按职责找目录

接手时最费力的是在章节号、组件号、包名和部署名之间转换。不要按相同编号猜对应关系：先按任务选方案或工具，再用 `catalog/components.yaml` 和 `catalog/tools.yaml` 核对组件与实现。部署目录按运行方式选择，不要求与包一一对应。

```text
handbook/
  content/
    solution/       governance/ scenarios/ security-domains/ delivery/ lifecycle/ ai-for-security/
    capabilities/   overview/ governance/ development/ supply-chain/ runtime/ posture/
                    detection-response/ design/ verification/ market/ risks/
    industries/
    templates/
  data/radar/
  generated/figures/
  interactive/
  docs/
  site/
    build/          数据同步、内容索引和站点构建
    render/         Markdown 转换、插图和页面模板
    checks/         一致性检查与反例自测
tools/deploy/
  services/         ai-gateway/ model-gateway/ package-proxy/ intrusion-decoys/ standard/
  workstation/      jamf/
  pilots/           shared-gateway/
  integrations/     github/ gitlab/ merge-request-audit/
  operations/       collectors/ conversation-purge/ compose/
```

- `handbook/` 是方案内容、产品说明、交互页面和站点构建脚本。
- `tools/packages/` 是可独立安装的工具。
- `tools/frameworks/` 是公共运行库、策略库和测试支持。
- `tools/deploy/` 是服务部署、客户端下发、CI 集成和运维脚本。
- `tools/examples/` 是可运行演示或可复制配置。
- `tools/samples/` 是只作为扫描和测试输入的夹具，恶意样本禁止执行。
- `tools/tests/` 是跨工具的架构、契约和集成测试。

## 事实流

```text
安全方案正文
  → 控制要求与证据
  → 产品能力说明
  → 组件与工具 catalog
  → Python 包和 CLI
  → 部署单元与测试夹具
```

编号用于追踪这条链路；人类入口使用 catalog 中的语义名称。

## 迁移步骤

1. 先在 catalog 核对语义名称、组件与工具的对应关系，保留章节、组件和控制编号作为追踪键。
2. 将正文按主题移入 `handbook/content/`，将构建、渲染和检查脚本移入 `handbook/site/`，将部署单元按运行方式移入 `tools/deploy/` 下的对应分组；不保留旧路径或兼容链接。
3. 同步更新文档链接、脚本、部署配置和测试中的路径。跨工具调用只依赖公开 API。
4. 从仓库根运行 `node handbook/site/build/sync.mjs` 重新生成派生内容，不手改生成表格。再运行 `node handbook/site/checks/check.mjs` 和 `cd tools && uv run pytest` 检查引用与行为。
