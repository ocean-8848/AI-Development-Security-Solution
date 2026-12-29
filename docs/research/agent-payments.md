# Agent 金融与支付：无人值守的边界

> 调研快照，截至 2026-12-15，不再更新。

2026 年 12 月查阅原始资料。适用范围：产品安全评审。协议能力与 ADSS 准入决定分开。没有实盘、钱包签名或链上测试。

## 八个方向的评审结论

| 方向 | 依据与边界 | 建议验证 |
|---|---|---|
| 交易所提供的 Agent | [OKX Agent Trade Kit](https://www.okx.com/en-ae/agent-tradekit)展示下单、改单、撤单〔厂商自述〕。工具由交易所提供不等于由交易所承担授权责任 | 在模拟账户停用交易后核对挂单和实际成交。平台不能提供隔离与回执时不开放实盘 |
| 第三方交易 Agent | [OKX API 文档](https://www.okx.com/docs-v5/en/)区分 API 权限。客户订单号的唯一性约束涉及当前待处理订单 | 系统另存长期业务订单号。即使平台允许重用编号，也不把旧订单重发。核对跨账户隔离、费用和剩余持仓 |
| Agent 钱包 | [Coinbase Wallet MCP](https://docs.cdp.coinbase.com/ai-agents/coinbase-for-agents/wallet-mcp)描述预算内免逐次签名的使用方式〔厂商自述〕 | 区分实际持钥方、签名方和业务审批人。现场确认暂停后哪些授权仍可兑付，不能仅看余额 |
| 按次购买 API | [x402 v2](https://github.com/x402-foundation/x402/blob/main/specs/x402-specification-v2.md)区分支付要求、证明、验证和结算。预算管理由客户端另行处理 | 支付要求只作报价。模拟已结算未交付、重复报价、服务端超时，避免二次扣费 |
| 购买和支付委托 | [AP2 文档](https://ap2-protocol.org/specification/)列出 Checkout Mandate 和 Payment Mandate | 分开核验买什么、谁可付款。商品、商户、数量、费用或有效期变化后拒用旧批准。委托记录不等于到账凭证 |
| 智能合约钱包 | [ERC-4337](https://eips.ethereum.org/EIPS/eip-4337)规定账户对用户操作的验证；[EIP-712](https://eips.ethereum.org/EIPS/eip-712)明确不提供重放保护 | 验证签名域、账户、唯一序号、期限和授权版本。单独审查升级和恢复权限，不能从标准名称推断有预算上限 |
| 多 Agent 协作 | ADSS 设计：询价、采购、付款、验收使用不同身份 | 两个子任务共用父预算。撤销父委托后，所有子任务停止新预占。外部消息不能升级为企业授权 |
| 企业财务 | ADSS 设计：采购单、付款批准、结算凭证、交付证明四方核对 | 财务核对成本中心、商户、税费、币种及退款。差异进人工队列；财务与业务分别签收。上线前按服务地和客户范围核实业务资格 |

## 交易平台专项对比（2026 年 12 月）

以下按官方文档列出能力，未安装插件、连接账户或评估盈利能力。地区、账户权限与版本会改变可用功能。交易所发布的 Skill、CLI 或 MCP 工具，不等于平台托管了自主决策 Agent。

| 平台与原始资料 | 能力证据 | 值得参考及需补验的部分 |
|---|---|---|
| 币安 [Skills Hub](https://github.com/binance/binance-skills-hub)、[交易 Skill](https://github.com/binance/binance-skills-hub/blob/main/skills/binance/binance/SKILL.md) | 官方目录分别提供交易所与 Web3 能力。交易 Skill 要求生产交易前输入 CONFIRM | 参考能力分组。文本确认是交互要求，不能据此证明服务端绑定了确认人、最终价格和账户。模拟修改数量后验证旧批准失效 |
| 币安 [Agentic Wallet](https://github.com/binance/binance-skills-hub/blob/main/skills/binance-web3/binance-agentic-wallet/SKILL.md) | 文档列出链上兑换、限价单、日限额、滑点和代币授权管理 | 将交易账户、钱包签名和代币授权分别登记。停用 Agent 后，单独复核仍可使用的代扣授权 |
| Bybit [Skills](https://github.com/bybit-exchange/bybit-skills-hub)、[MCP](https://github.com/bybit-exchange/trading-mcp)、[CLI](https://github.com/bybit-exchange/trading-cli) | Skills 覆盖现货及衍生品；MCP 提供无需密钥的行情工具及拆单策略；CLI 文档说明主网确认参数和测试环境 | 优先参考只读研究与执行分开。CLI 参数不证明人工到场。测试父订单预算能否约束全部子订单、部分成交和撤单后迟到回报。没有把 TradeGPT 问答界面计作已验证的交易执行通道 |
| [OKX Agent Trade Kit](https://www.okx.com/en-ae/agent-tradekit) 与 [API](https://www.okx.com/docs-v5/en/) | 官方介绍批量操作和策略交易，接口文档明确订单状态与客户订单号约束 | 最适合参考订单生命周期。计算已成交、剩余挂单和冻结金额，停用后逐单对账 |
| [Gate Local MCP](https://github.com/gate/gate-local-mcp) | 支持按模块加载、只读模式和测试网 | 最适合参考最小工具集。验证只读配置和账户底层权限分别生效，不能只查界面隐藏了哪些按钮 |
| [Coinbase AgentKit](https://github.com/coinbase/agentkit) 与 [Wallet MCP](https://docs.cdp.coinbase.com/ai-agents/coinbase-for-agents/wallet-mcp) | 链上开发工具与钱包预算机制。不同于交易所订单管理 | 参考独立任务钱包和预算。逐项核对哪些动作消耗预算、哪些承诺仍能兑付，不用钱包余额替代风险敞口 |

**试点比较方法。** 用同一套合成订单和两个测试账户，要求供应商提供实际裁决、子订单明细和结算回执。只读身份不能写入；变更参数需重批；并发拆单不突破父额度；超时不重复下单；停用后能列出所有剩余义务。只有界面演示或文档描述时标为未验证。交易能力丰富程度不作为安全排名。

## 可撤销的是哪一步

例：企业按固定总价采购一年期数据服务，合同明确无超额计费、自动续费或额外兑付凭证。员工可以委托 Agent 在批准的数据范围内查询并登记内部用量。先核对调用本身的数据风险。不能把按次消耗可兑换价值的凭证伪装成普通查询。

比较两份候选方案：甲只允许读取已购资源，乙允许钱包根据报价自行新增付款。甲可以进入受限试点；乙按现行 R3 规则拒绝无人值守实付。若业务需要乙，交由独立可信流程逐笔发起，不把 Agent 生成的参数直接作为已批准指令。

- 财务登记授权人、组织、任务、允许商户、资源、计量单位、单次与累计上限、时间窗、是否允许分派、撤销版本。安全组核对执行身份只能请求核验，不能更改这些字段。
- 签名前重新读有效授权和预算。撤销与签发以同一顺序裁决。签名前发现撤销即停止；签名后、结算前仍按可能兑付管理；结算后只能按合同争议或另批退款。
- 在单一计量单位下，已结算开支、在途最大应付和独立可兑付承诺之和不得超过总额。费用计入对应项，三者互斥。超时、跨日、任务重启不释放额度。若无法约束额外费用、外部代扣或授信，不能声称损失封顶。交易头寸的价格风险另算。
- 生产验收另测：两个进程同时申请、服务重启、撤权与签发交错、结算延迟、重复退款、租户切换。留存授权版本、操作摘要、前后额度、脱敏回执和复核人，不留可复用凭据。

## 离线复现

在 `products/` 执行 `uv run python examples/payment_drill.py`。配套测试见 [test_payment_drill.py](../../products/tests/integration/test_payment_drill.py)。仅演示单进程、整数额度、共享预占、重复请求、到期和撤销。假设对账结果可信。未做持久化、验签、分布式一致性或真实扣款。参见[第 08 章](../../handbook/content/solution/scenarios/08-ai-business-decisions.md) 6.5–6.6 节。
