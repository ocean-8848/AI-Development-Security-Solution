# P02 产研流程产品

> 适用范围：本章介绍 K24、K25、K23、K20，共 4 个产品。
> 责任角色：研发效能团队（主责）；产品经理、应用安全、测试（协同）
> 关联章节：[05 AI 辅助研发](../chapters/05-ai-assisted-development.md)、[12 AI 输出安全](../chapters/12-ai-output-security.md)、[14 AI 辅助安全审计](../chapters/14-ai-assisted-security-audit.md)、[20 产研全流程安全](../chapters/20-product-lifecycle.md)、[P00 产品总览](P00-overview.md)

## 1. 什么时候使用

这一类产品放在需求到合并之间。它们检查 AI 产出和带 AI 的设计，并把需要人判断的地方指出来。

| 如果遇到 | 使用 |
|---|---|
| 需求中有 AI 功能，不知道风险多大 | [K24 设计评审助手](#k24) |
| 用 AI 生成了一个原型，准备给客户试用 | [K25 原型与生成应用检查](#k25) |
| Agent 提交了很多代码变更 | [K23 AI 变更闸门](#k23) |
| 想用大模型做代码安全审计 | [K20 AI 审计工作台](#k20) |

> 🎯 打个比方：K23 像机场的行李重量和申报检查，K20 像开箱检查。类比的局限：行李不会配合检查员改变自己，Agent 会为了通过检查而修改测试。

## 2. 产品怎样协作

```mermaid
flowchart TB
    subgraph A["① 需求和设计"]
        direction TB
        a1["K24 设计评审助手<br/>事实 → 规则 → 等级和缺口"]
    end
    subgraph B["② 原型"]
        direction TB
        b1["K25 原型检查<br/>行级权限 · 前端密钥 · 登录检查"]
    end
    subgraph C["③ 编码和评审"]
        direction TB
        c1["K23 变更闸门<br/>标注 · 测试 · 依赖 · 批准人"]
        c2["K20 审计工作台<br/>多模型 · 引文核对 · 人工签字"]
    end
    A ==>|"资产卡片草稿交给 K01"| B
    B ==>|"没有开放的数据库和密钥"| C
    style A fill:#ece6f8,stroke:#6b4fbb
    style B fill:#f8edcc,stroke:#b38300
    style C fill:#e3ebf9,stroke:#2f66c9
```

读图要点：

- 每一层都有出口检查。前一层的证据交给后一层，例如设计评审生成的资产卡片。
- K23 检查"谁改了什么、谁批准"，K20 检查"代码有没有漏洞"。两者不能互相代替。
- 局限：检查结果是线索，不是结论。业务逻辑是否正确由人判断。

## 3. 产品介绍

命令在仓库的 `tools/` 目录运行。尖括号中的内容由使用者替换。每个产品都是演示级别的 MVP，生产使用前先看"局限"。

### <a id="k24"></a>K24 设计评审助手

**从需求文档提取事实，用固定规则找出安全缺口。**

需求阶段改一句话，上线后要改一个系统。多数需求文档不写滥用场景和失败后果。

MVP 能做到：

- 模型只提取输入、操作、数据和逐字引文。风险由规则计算，同样的事实得到同样的结论。
- 计算 S 等级，指出"T4 输入可以触发 R3 操作，没有人工确认"等组合。
- 列出缺少的内容：滥用场景、失败后果、人工兜底和数据清单。
- 生成资产卡片草稿，交给 K01 登记。
- 文档先脱敏。命中受限代码指纹的文档不发送给模型。

```bash
uv run adss design-review samples/docs/prd-risky.md --facts --card 资产卡片.yaml
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 从需求文档提取输入、操作和数据；计算 S 等级；列出缺少的安全设计；生成资产卡片 |
| 支持的控制 | [02](../chapters/02-ai-governance.md)：GOV-03；[20](../chapters/20-product-lifecycle.md)：PDL-02、PDL-03、PDL-04、PDL-05 |
| 设计参考 | STRIDE 类威胁建模工具 |
| 验证 | 自动化测试；真实模型：有缺口的需求判为 S3，完整的需求没有缺口 |
| 局限 | 没有写进文档的功能看不到；上线前要比对实际权限 |
| 生产选择 | 自研 + 开源。示例：STRIDE-GPT、Threat Composer |

### <a id="k25"></a>K25 原型与生成应用检查

**在原型接触真实用户之前，检查最常见的开放错误。**

AI 生成的应用能运行，但是经常没有权限检查。数据库和密钥对所有访问者开放。

MVP 能做到：

- 检查表是否启用行级安全，以及策略是否对所有人放行。
- 找出打包进浏览器的密钥，以及从浏览器直接调用模型的代码。
- 找出没有登录检查的写接口、公开的存储桶和由客户端决定的角色。
- 指出直接连接生产数据库的原型。

```bash
uv run adss proto-check samples/proto/bad          # 应该得到发现
uv run adss proto-check samples/proto/good         # 应该通过
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 检查行级权限、前端密钥、服务端鉴权、公开存储和生产连接 |
| 支持的控制 | [12](../chapters/12-ai-output-security.md)：OUT-03；[13](../chapters/13-identity-access-secrets.md)：IAM-17；[20](../chapters/20-product-lifecycle.md)：PDL-06、PDL-07 |
| 设计参考 | 生成式应用的公开事件 |
| 验证 | 自动化测试 |
| 局限 | 静态检查；线上配置可能与文件不同 |
| 生产选择 | 自研规则 + 开源引擎。示例：Semgrep 自定义规则、平台自带的安全检查 |

### <a id="k23"></a>K23 AI 变更闸门

**检查 AI 参与的代码变更，指出需要第二个人看的地方。**

Agent 提交代码很快。它会删除失败的测试，引入不存在的依赖，也会修改约束自己的文件。

MVP 能做到：

- 检查 AI 参与标注和负责人。Agent 不能替人签署。
- 拒绝发起人或作者批准自己的变更。
- 找出删除测试、断言减少和永远成立的断言。
- 列出新增依赖。加上 `--online` 时，查询包是否存在和首次发布时间。
- 标出对 CI 配置、Agent 指令文件等控制文件的修改，以及过大的变更。

```bash
uv run adss pr-gate main HEAD --repo <仓库> --requester <发起人> --approver <批准人> --online
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 检查 AI 参与标注、独立批准、测试弱化、新增依赖、控制文件修改和变更大小 |
| 支持的控制 | [05](../chapters/05-ai-assisted-development.md)：DEV-14、DEV-15、DEV-18；[12](../chapters/12-ai-output-security.md)：OUT-08；[20](../chapters/20-product-lifecycle.md)：PDL-09、PDL-10、PDL-11、PDL-12、PDL-13；[21](../chapters/21-cloud-deployment-external-ai.md)：CLD-06 |
| 设计参考 | 代码平台对 Agent PR 的限制；Linux 内核的标注格式 |
| 验证 | 自动化测试 |
| 局限 | 不检查依赖的版本年龄；发起人和批准人要由代码平台提供，不能由提交者自己填写 |
| 生产选择 | 自研 + 代码平台配置。示例：分支保护、代码所有者、依赖审查 |

### <a id="k20"></a>K20 AI 审计工作台

**多个模型审计同一份代码，人确认，再签字。**

单个模型会漏报，也会编造漏洞。没有人工确认的 AI 审计报告不能作为发布依据。

MVP 能做到：

- 两个以上模型独立分析。发现必须带逐字引文；引文不在文件中时，丢弃并计数。
- 源代码外发前先脱敏。可以只允许已批准处理 L3 数据的模型。
- 每个发现由人确认或驳回。高危发现需要 PoC 证明。全部处理后才能签字。
- 用植入漏洞的基准代码测量召回率和精确率。

```bash
uv run adss audit run <代码目录> --model 模型1 --model 模型2
uv run adss audit judge <发现编号> confirm --by <人员> --note <说明> --proof <PoC>
uv run adss audit sign <审计编号> --by <人员>
uv run adss audit bench samples/audit              # 测量模型，需要模型端点
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 审计任务编排；多模型交叉分析；结构化发现；人工验证与签字；精确率与召回率度量 |
| 支持的控制 | [14](../chapters/14-ai-assisted-security-audit.md)：AUD-01、AUD-02、AUD-04、AUD-05、AUD-06、AUD-07、AUD-09、AUD-10、AUD-12、AUD-13 |
| 设计参考 | AIxCC 的"发现 + 证明" |
| 验证 | 自动化测试；真实模型：单个模型精确率 88.9%，两个模型都发现时 100%（8 个植入缺陷） |
| 局限 | 按文件分批送审，找不到跨批次和跨服务的缺陷；基准代码很短，真实代码库的结果会低得多 |
| 生产选择 | 自研 + 采购 SAST。示例：Semgrep、CodeQL + K06 + K14 |
