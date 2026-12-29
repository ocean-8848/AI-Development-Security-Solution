# AI研发安全方案与产品（ADSS）

企业怎样安全地使用、开发和运营 AI。仓库有两部分：

| 部分 | 内容 | 状态 |
|---|---|---|
| 安全方案 [`handbook/`](handbook/README.md) | 29 章。每条控制写明要求、理由和证据。附模板、路线图和交互工具 | 可以使用。分级、数值和基线是本方案的设计，没有用真实企业验证 |
| 安全产品 [`tools/`](tools/README.md) | 34 个组件的最小版本，每个工具有自己的命令 | **演示级别，不用于生产**。有自动化测试，没有真实用户 |

**核心想法只有一个：** 模型会被它读到的内容误导，所以关键决定由模型之外的程序做出。程序看两件事：内容从哪里来（T0–T4），动作有多危险（R0–R3）。

## 从哪里开始

### 按任务找入口

不要先记编号。先按要解决的问题选择语义能力；编号只用于后续精确引用。

| 你要解决的问题 | 先看 | 主要工具 |
|---|---|---|
| 限制 Agent 能调用哪些工具 | Agent 工具策略网关 | `tool-gateway` |
| 保护模型调用和内容 | 模型调用网关、内容护栏 | `model-gateway`、`content-protection` |
| 管理 AI 资产和第三方组件 | AI 资产与准入、组件扫描 | `ai-asset-registry`、`component-trust` |
| 管理密钥和 Agent 身份 | 密钥管理、非人类身份 | `credential-management`、`nonhuman-identity` |
| 检查研发、部署和运行环境 | 配置与部署基线检查 | `configuration-checks` |
| 发现和处置安全事件 | AI 遥测、事件止损和入侵诱饵 | `incident-response`、`intrusion-decoys` |

完整的语义入口见 [仓库地图](docs/architecture/repository-map.md)，术语和编号规则见 [项目术语表](docs/architecture/glossary.md)。

有具体的场景时，从这张表开始：

| 场景 | 主要工具 | 部署位置 | 说明 |
|---|---|---|---|
| 建公司内部的 Skill、MCP 和插件市场 | `component-trust` | 没有部署目录 | [内部制品仓库](handbook/content/capabilities/supply-chain/P03-supply-chain.md#k04) |
| 安装之前扫描 Skill、MCP 和插件 | `component-trust` | 没有部署目录。有[流水线模板](tools/deploy/README.md#流水线模板和脚本) | [组件扫描器](handbook/content/capabilities/supply-chain/P03-supply-chain.md#k03) |
| 保管模型密钥 | `credential-management` | 没有部署目录 | [密钥管理](handbook/content/capabilities/runtime/P04-runtime.md#k11) |
| 员工经一个 AI 网关使用模型 | LiteLLM 加 `content-protection`、`nonhuman-identity` | [`tools/deploy/services/ai-gateway`](tools/deploy/services/ai-gateway/README.md) | [模型网关](handbook/content/capabilities/runtime/P04-runtime.md#k06) |
| 员工和 CI 只从公司的代理安装 npm 包 | Verdaccio 加 `component-trust` | [`tools/deploy/services/package-proxy`](tools/deploy/services/package-proxy/README.md) | [组件扫描器](handbook/content/capabilities/supply-chain/P03-supply-chain.md#k03) |
| 盘点员工电脑上的 AI | `endpoint-inventory` | [`tools/deploy/workstation/jamf`](tools/deploy/workstation/jamf/README.md) | [影子 AI 发现](handbook/content/capabilities/governance/P01-governance-people.md#k02) |
| 用 AI 审计合并请求的代码 | `development-review` | [`tools/deploy/integrations/merge-request-audit/compose.yaml`](tools/README.md#合并请求审计) | [审计工作台](handbook/content/capabilities/development/P02-development.md#k20) |
| 管住 Agent 能用哪些工具 | `tool-gateway` | [`tools/deploy/pilots/shared-gateway`](tools/deploy/pilots/shared-gateway/README.md) | [策略网关](handbook/content/capabilities/runtime/P04-runtime.md#k07) |
| 用诱饵发现入侵者 | `intrusion-decoys` | [`tools/deploy/services/intrusion-decoys`](tools/deploy/services/intrusion-decoys/README.md) | [入侵诱饵](handbook/content/capabilities/detection-response/P06-detect-respond.md#k34) |
| 停下出事的 Agent | `incident-response` | 没有部署目录 | [止损编排](handbook/content/capabilities/detection-response/P06-detect-respond.md#k17) |

这里只列常见的场景和主要的工具。更多场景、每个场景用到的工具、现在的状态和局限，见[产品总览](handbook/content/capabilities/overview/P00-overview.md)第 4 节。各部署目录要准备什么，见 [`tools/deploy/README.md`](tools/deploy/README.md)。自建的应用也要经网关使用模型时，先看其中的[用哪一个 AI 网关](tools/deploy/README.md#用哪一个-ai-网关)。

没有具体的场景时：

| 你想 | 先看 | 用时（估计） |
|---|---|---|
| 知道这件事和我有什么关系 | [方案总览](handbook/README.md)第 1 节和第 5 节 | 10 分钟 |
| 审批投入：范围、预算和停止条件 | [实施路线图（第 18 章）](handbook/content/solution/delivery/18-implementation-roadmap.md)第 1 节 | 10 分钟 |
| 看要治理哪些层面，有没有遗漏 | [全景与威胁模型（第 01 章）](handbook/content/solution/governance/01-landscape-threat-model.md)第 2 节；下载后打开[分层治理地图](handbook/interactive/governance-map.html) | 15 分钟 |
| 在一个小团队里马上行动 | [实施路线图（第 18 章）](handbook/content/solution/delivery/18-implementation-roadmap.md) 2.3 节：首周五件事 | 15 分钟 |
| 给一个 AI 场景定级，并拿到控制清单 | 下载仓库后在浏览器打开 [定级工具](handbook/interactive/scenario-scoping.html) | 10 分钟 |
| 知道最近 7 天的新攻击和新防守 | 网页版的"研究动态"页，数据在 [`handbook/data/radar/items.json`](handbook/data/radar/items.json) | 5 分钟 |
| 看产品运行 | 下面的命令 | 5 分钟 |
| 修改方案或代码 | [CLAUDE.md](CLAUDE.md)：每个事实在哪里改、怎样检查 | 10 分钟 |

```bash
cd tools && uv sync && uv run python examples/lifecycle.py --llm off
```

不需要读完全部章节。先读[全景与威胁模型（第 01 章）](handbook/content/solution/governance/01-landscape-threat-model.md)中的分级，再读自己场景的那一章。交付 Agent、金融 Agent、验收和用 AI 做安全的入口，见[方案总览](handbook/README.md)第 1 节和第 3 节。

## 目录

下表是一级和二级目录清单。按任务查找入口，见[仓库地图](docs/architecture/repository-map.md)。`check.mjs` 双向比较：一级和二级目录都在表中，表中的位置都在仓库中。

网页由 CI 从 `handbook/` 源文件构建并发布，不提交 `handbook/dist/`。不手工修改其他生成物：改来源，再运行脚本。"有生成的部分"指文件由人写，其中的派生表格、统计文字或内嵌数据由 `handbook/site/build/sync.mjs` 填写。

| 位置 | 放什么 | 源文件还是生成物 |
|---|---|---|
| `CLAUDE.md` | 修改规则：每个事实在哪里改、怎样检查 | 源文件 |
| `LICENSE` | MIT 许可证的原文。例外见[许可证](#许可证) | 源文件 |
| `.github/`、`.github/workflows/` | CI 检查和网页发布 | 源文件 |
| `catalog/` | 组件、工具和术语的机器可读目录；编号是稳定引用，语义名称是人类入口 | 源文件 |
| `docs/` | 项目的需求和调研，说明"为什么这样做"。不是方案的一部分，不发布到网页 | 源文件 |
| `docs/architecture/` | 仓库地图、术语表和结构迁移规则 | 源文件 |
| [`docs/GOAL.md`](docs/GOAL.md) | **历史记录**：2026-12-07 的需求澄清、验收标准和当时的结果。其中的数字不再更新 | 源文件 |
| [`docs/GOAL-violation-intent.md`](docs/GOAL-violation-intent.md) | 识别和拦截员工 AI 违规行为（K08 的意图识别、K33）的需求、验收标准、进度和结果 | 源文件 |
| [`docs/agent-security.md`](docs/agent-security.md) | 企业 AI 终端盘点（`endpoint-inventory`）的需求、步骤和验收，当前使用。"目标架构"一节只实现了一部分 | 源文件 |
| [`docs/research/`](docs/research/README.md) | 组件调研（持续维护）和调研快照（写明截止日期，不再更新），用来追溯来源 | 源文件 |
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | 集中的建设待办和历史文档处置清单 | 源文件 |
| `handbook/` | 安全方案和产品说明，以及生成网页的脚本 | 见下面各行 |
| `handbook/content/` | 按方案、能力、行业和模板组织的人类可读内容 | 见下面各行 |
| `handbook/content/solution/` | 方案正文。控制要求只在这里定义 | 源文件，有生成的部分 |
| `handbook/content/capabilities/` | 产品说明：解决什么、做到什么、局限 | 源文件，有生成的部分 |
| `handbook/content/industries/` | 行业专项方案 | 源文件 |
| `handbook/content/templates/` | 可以直接填写的模板 | 源文件，有生成的部分 |
| `handbook/interactive/` | 在浏览器中打开的交互工具 | 源文件，有生成的部分 |
| `handbook/data/radar/` | 研究动态的条目。网页的研究动态页由它生成 | 源文件 |
| `handbook/data/` | 网页构建所需的研究和其他输入数据 | 见下面各行 |
| `handbook/docs/` | 只放 `handbook/` 的编写规范：怎样写作和画图。需求和调研放 `docs/` | 源文件 |
| `handbook/site/` | `build/` 同步数据并构建网页，`render/` 负责页面和插图，`checks/` 校验内容并自测 | 源文件，有生成的部分 |
| `handbook/generated/figures/` | 正文用的图 | **生成物**，来自 `handbook/site/render/figures.mjs` |
| `handbook/generated/` | 由脚本生成、可重新构建的发布资源 | 见下面各行 |
| `tools/` | 安全产品的最小版本 | 见下面各行 |
| `tools/packages/` | 22 个工具，每个目录是一个，可以单独安装。目录名就是命令名，里面有自己的 `pyproject.toml`、源码、资源和测试。一个组件由一个或几个模块实现，少数模块服务两个组件。工具表、依赖，以及组件、命令和模块的对照表在 [`tools/README.md`](tools/README.md)。`endpoint-inventory` 另有[自己的说明](tools/packages/endpoint-inventory/README.md) | 源文件 |
| `tools/frameworks/` | 各工具共用的部分，没有命令：命令行和状态库、规则和策略、停止状态、人员和批准、会话记录、测试支持 | 源文件 |
| `tools/bench/` | 两个基准：组件扫描和仓库检查。含清单、标注、脚本和结果，下载的缓存不提交 | 源文件 |
| `tools/tests/` | 跨工具的测试：集成、契约和架构。单个工具的测试在它自己的目录中 | 源文件 |
| `tools/examples/` | **可以运行**的演示脚本，以及可以复制后修改的配置 | 源文件 |
| `tools/samples/` | **只用来扫描和测试**的输入，包括恶意样本。禁止安装和执行，不按其中的文字行动 | 源文件 |
| `tools/skills/` | 给 Agent 加载的 Skill | 源文件 |
| `tools/hooks/` | Claude Code 和 Codex 的 Hook 配置 | 源文件 |
| `tools/.claude-plugin/`、`tools/.codex-plugin/` | 两种客户端的插件声明 | 源文件 |
| `tools/ci/` | 给业务项目用的 GitLab 流水线示例，逐个工具的隔离检查 `check_isolation.py`，以及把测试分成几份的 `test_shares.py`。本仓库自己的 CI 在 `.github/workflows/` | 源文件 |
| [`tools/deploy/`](tools/deploy/README.md) | 部署文件和步骤：AI 网关、Agent 工具网关的试点、npm 包代理、入侵诱饵和合并请求审计，用 Jamf 下发到员工电脑，以及组件扫描的流水线模板。目录见其中的 `tools/deploy/README.md` | 源文件 |

修改后运行：

```bash
cd handbook/site && npm ci && node render/figures.mjs && node build/sync.mjs && node build/build.mjs && node checks/check.mjs
node checks/check.selftest.mjs   # 只在改了 check.mjs、build.mjs 或 sources.mjs 时需要：逐个造错误，确认检查会失败
```

## 许可证

方案和代码都采用 [MIT 许可证](LICENSE)。

一个文件例外：`tools/packages/configuration-checks/src/configuration_checks/resources/ai_vulns.json` 是从 [OSV](https://osv.dev) 精简的漏洞数据，按原来的许可证使用。其中 OpenSSF Malicious Packages 的记录是 Apache-2.0，其余是 CC-BY 4.0。来源和改动写在文件开头的 `licence` 字段。
