# 架构说明

给第一次接手的工程师。读完能知道：各部分是什么，工具在运行时怎样协作，改一件事去哪里。

本页不重复别处的内容。按场景选工具看 [P00 产品总览](../handbook/content/products/P00-overview.md)第 4 节，目录看根目录的 [README](../README.md#目录)，修改规则看 [CLAUDE.md](../CLAUDE.md)。

## 1. 概念

```text
控制（DEV-08）  方案中可以审计的一条要求          handbook/content/solution/
   ↓ 由组件落实
组件（K07）     产品目录中的一项能力              handbook/content/products/ 的 P01–P06
   ↓ 由工具实现
工具            可以单独安装和运行的命令行程序    products/packages/
   ↓ 共用
公共库          没有自己命令的包                  products/frameworks/
```

- **组件和工具不是一一对应。** 一个工具可以实现几个组件，例如 `configuration-checks` 实现 7 个。一个组件也可以分在几个包中。对应关系在 [`catalog/components.yaml`](../catalog/components.yaml)，每个模块属于哪个组件写在它的第一行。
- **“产品”是总称。** 它指本方案自己实现的 MVP，也就是全部组件和工具。代码在 `products/`，说明在 `handbook/content/products/`，P01–P06 各写一类。业界的商业产品在正文中写明厂商名称。
- **编号只用来引用和追溯。** 给人看的地方先写名称，编号放在后面，例如“Agent 工具策略网关（K07）”。组件名称以 `catalog/components.yaml` 为准，正文和图中可以用简称，例如“策略网关”。
- **编号有几套，字母可能相同。** T0–T4 是来源的信任等级，T01–T04 是模板。全部编号见[方案总览](../handbook/README.md)第 6 节。
- `adss` 是项目名，不是命令。它还出现在变量 `ADSS_HOME` 和状态文件的名称中，已有数据依赖这些名称。

## 2. 四个名字相近的网关

| 名称 | 管什么 | 谁用 | 在哪里 |
|---|---|---|---|
| `tool-gateway` | Agent 调用**工具** | 一个 Agent，本机运行 | `products/packages/tool-gateway` |
| 团队共用的 MCP 网关 | 同上，多人共用，公司统一登录 | 一个团队 | 命令是 `tool-gateway shared-mcp`，部署在 `products/deploy/services/shared-mcp-gateway` |
| `model-gateway` | 应用调用**模型** | 自建的应用和 Agent | `products/packages/model-gateway`，部署在 `products/deploy/services/model-gateway` |
| LiteLLM 网关 | 员工使用**模型** | 员工 | 只有部署，没有同名的工具：开源的 LiteLLM 加本项目的护栏和登录，在 `products/deploy/services/litellm-gateway` |

两个模型网关怎样选，见[部署目录](../products/deploy/README.md#用哪一个-ai-网关)。

## 3. 运行时怎样协作

没有总服务。工具是各自独立的进程，经同一个**状态目录**协作。

```text
$ADSS_HOME（默认 ~/.adss）
  adss.db       一个 SQLite 文件。每张表只由一个模块写
  audit.jsonl   一份审计日志，每条带上一条的哈希
  keys/         本机的签名密钥和加密密钥
```

- 数据库和审计日志的入口是 `products/frameworks/inspection-runtime/src/inspection_runtime/state_store.py` 的 `db()` 和 `emit()`。
- 只有使用**同一个** `ADSS_HOME` 的工具才能看到彼此的状态，所以全部服务要在一台主机上，不支持多副本。
- 能写状态目录的进程可以改掉批准和停止的记录。被保护的 Agent 必须在沙箱中，或用另一个系统用户运行。

**工具怎样调用另一个工具。** 只经过自己的 `other_tools.py`，只用对方 `api.py` 中的内容。可选的工具没有安装时，命令说明缺少什么。`products/tests/architecture` 检查这些规则。

**一次工具调用怎样裁决。** `tool-gateway` 的 `call_gateway.py` 中，`Engine.decide()` 写审计，`Engine._decide()` 做决定，顺序是：

1. Agent 是否已经停止
2. 工具是否在白名单中
3. 按来源的信任等级和操作的风险等级查决策矩阵（`security_policies/trust_risk_matrix.py`）
4. 按需要等待人批准，或者因为次数、额度等限制而拒绝

**停止怎样传到各个网关。** `execution_control/agent_stop.py` 的 `StopControl.kill()` 把停止写进 `adss.db` 的表 `gate_killed`。各个网关在每次调用前查询它，出站代理在连接期间每秒查询一次。停止不需要登录，恢复要由安全人员或管理员登录。每个停止的原因都解除后，Agent 才能继续。

**批准由谁做。** `human_approval/reviewers.py` 核对人员、角色和口令。口令只能由本人在终端或审批网页输入，Agent 没有入口。

## 4. 改什么去哪里

`CLAUDE.md` 第 1 节列出每个事实的来源。下面是容易找错的几处：

| 要改 | 去这里 | 容易误改的地方 |
|---|---|---|
| 能识别的 AI 客户端 | `products/frameworks/security-policies/src/security_policies/client_settings.py` 的 `CLIENTS` | `endpoint_inventory/client_catalog.py` 由它派生 |
| 多个工具共用的规则 | `products/frameworks/security-policies/` | 单个工具自己的包 |
| 一条控制的文字 | 主责章节的定义行 | 第 17 章和第 18 章的表 |
| 组件或工具的名称 | `catalog/` | 产品页的标题、`products/README.md` 的表 |
| 自动生成的表怎样写 | `handbook/site/build/derive/` | 表所在的页面 |
| 一致性检查的一条规则 | `handbook/site/checks/rules/`，反例写在 `handbook/site/checks/selftest/cases/` 的同名文件中 | 只加规则，没有加反例 |
| 命令的参数 | 模块的 `arguments()`，再更新 `products/tests/contracts/commands.json` | 直接改契约文件 |

## 5. 测试在哪里

| 位置 | 测什么 |
|---|---|
| `products/packages/<工具>/tests/` | 单个工具 |
| `products/tests/integration/` | 几个工具一起工作，以及部署文件和文档中的命令 |
| `products/tests/contracts/` | 命令的参数和存储的名称没有意外改变 |
| `products/tests/architecture/` | 包之间的边界、谁能写哪张表 |

测试文件按测的内容命名。攻防演练留下的回归测试也放在对应的文件中：重现一次攻击，再检查修复没有挡住正常使用。

样本在 `products/samples/`，可以运行的演示和可以复制的配置在 `products/examples/`，两处各有一页索引。
