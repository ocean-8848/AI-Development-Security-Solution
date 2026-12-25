# ADSS Agent Security · 企业 AI 终端治理需求与实施计划

目标用户是终端管理员、安全运营和审计人员。第一项任务：收到某版本停用通知后，列出已观察到该版本的设备和仍需补查的设备。先验证证据是否足够，再决定是否引入常驻服务。[源码对照](research/axivow.md)记录取舍。

## macOS 本机盘点

在 tools 运行 `ADSS_HOME="$HOME/.adss-mac" uv run endpoint-inventory local --console`，按终端给出的地址查看本批。每次运行保存一个批次。单机固定代号 Mac-local，每台设备用独立目录。不加 --console 只保存并打印，部分覆盖退出 1，输入错误退出 3。

桌面应用取两个 Applications 目录中的已知包和版本元数据；命令行取 PATH 首个匹配，只有相邻包名符合预期才采用版本。两者分开计数。不运行客户端。没有安装证据时合并同产品配置痕迹。不代表正在使用。无账号、会话、Skill、MCP 或实际网络流向采集，始终标部分覆盖。

首次无策略全部待核。管理员复核后每次用 --policy 指定 JSON，例如 `{"approved":["client:Example-desktop@1.0"],"denied":[]}`。匹配资产完整编号，不继承上批批准。未知版本或仅配置痕迹不能自动批准。策略由本地操作者提供，不校验签名，不执行阻断。

### 可选：Skill 与 MCP 本地静态检查

在 tools 中指定获授权的路径。参数可重复，不加则不读取组件。每次比较使用相同范围。


```bash
ADSS_HOME="$HOME/.adss-mac" uv run endpoint-inventory local --console \
  --skill-dir "Claude=$HOME/.claude/skills" \
  --mcp-config "Codex=$HOME/.codex/config.toml"
```

仅检查一级子目录的 SKILL.md 和 JSON 顶层 mcpServers、TOML 顶层 mcp_servers。每文件最多 1 MiB。客户端标签由操作者提供，不证明实际调用。检查读取所选文件全文，包括可能存在的敏感配置。不要指定含无关个人信息的文件。仅在本机按 K03 规则分析，不执行组件，不调用模型。保存组件名称、内容摘要、规则编号和结论，不保存配置原文或命中片段。摘要和组件名也应限制访问。

在“组件检查”中搜索规则编号，点击记录反查设备。版本字段使用清单或单条配置的 SHA-256，而非软件版本。PASS 不覆盖配套脚本和远端行为；REJECT 不等于已阻断。已批准但未通过或未检查的组件仍需复核。导入的检查结果是外部声明，未验证签名。切换范围导致的缺失不能证明卸载。

### 可选：模型服务配置核对

在 tools 目录使用演示文件。此命令也盘点本机客户端，建议使用独立目录。


```bash
ADSS_HOME="$(mktemp -d)" uv run endpoint-inventory local --console \
  --model-config Demo=examples/endpoint-model-config.toml --policy examples/endpoint-model-policy.json
```

打开「模型服务」，筛选「禁止」，点击 relay.example 反查设备。每次盘点都传相同范围的 --model-config 和 --policy，可重复指定不同客户端的配置。对照「批次变化」查看新增和不再出现的端点。

仅解析指定 JSON 或 TOML 的顶层、env 和 model_providers 下各提供方的 base_url 或 K30 支持的模型地址变量。不读取进程环境中的模型地址，不展开占位符。没有显式地址或地址格式错误时不保存本批。只记录协议、主机和端口，不保存路径、查询、片段或配置正文。当前只支持 ASCII 域名和 IPv4，主机名最多 96 字符。含用户信息的 URL 不接受。

批准范围是整个协议、主机和端口组合，不能区分同域不同路径、租户或账号。已知服务商按内置域名表匹配，不意味着企业批准。列出已配置的提供方，包括可能未启用的项；不判断实际调用、转发、留存或阻断结果。

## 全公司盘点和受影响范围

本节的部分已经实现。没有在真实的 MDM 上验证。

1. 生成采集器：`endpoint-inventory collector-package --out endpoint-collector.pyz`。它是一个文件，只读，不装依赖。
2. 登记每台设备：`endpoint-inventory enroll <设备编号> --person <人员> --server https://<中心服务> --out <目录>`。得到的文件含设备凭证，只发给这一台设备，发送后删除。
3. 用 MDM 下发采集器并定时运行。做法见下面的"用 Jamf Pro 下发"。读取其他应用的数据可能要在 MDM 中给"完全磁盘访问权限"。没有读到的位置写进报告。
4. 启动中心服务：`endpoint-inventory serve`。对外监听必须有证书。
5. 导入设备总数，作为覆盖率的分母。二选一：
   - Jamf Pro：设置 `JAMF_CLIENT_ID` 和 `JAMF_CLIENT_SECRET`，运行 `endpoint-inventory expected-devices --jamf https://<公司>.jamfcloud.com`。设备编号是序列号，所以第 2 步也用序列号登记。API 客户端只给 Read Computers 权限。
   - 其他 MDM：导出含 `device` 和 `person` 列的 CSV，运行 `endpoint-inventory expected-devices <文件>`。
6. 每天运行 `coverage --alert`、`reconcile --gateway <地址> --alert`，再运行 `incident-response detection run`。

收到公告时，运行 `endpoint-inventory affected <包名@版本或内容指纹>`：

| 状态 | 意思 |
|---|---|
| 仍在 | 最近的报告中有它 |
| 已移除 | 后来的报告读到了同一个位置，其中没有它 |
| 不确定 | 那个位置没有读到，或者设备超过 48 小时没有上报 |
| 未知 | 这台设备的情况不能确定，需要补查 |

`--format csv` 是处置清单。`--format json` 使用检查结果的通用格式。其他系统用 `GET /v1/affected?ref=…` 和 `GET /v1/coverage` 读取，令牌由 `endpoint-inventory reader <名称>` 生成。每次读取都写入审计日志。

只采集组件、配置和密钥的变量名。不采集会话、提示和文件正文。启用前按 USE-17 告知员工。

### 用 Jamf Pro 下发

> 💡 注意：下面的示例没有在真实的 Jamf 上验证。依据是 2026 年 12 月能打开的 Jamf 官方文档（11.20 至 11.35 版）。其他 MDM 用同类做法。

| 目的 | 在 Jamf Pro 中怎样做 | 本仓库的文件 |
|---|---|---|
| 定时运行采集器（推荐） | 用策略运行一次安装脚本。脚本安装每 6 小时运行一次的 LaunchDaemon | `tools/deploy/install-collector.sh`、`endpoint-collector.plist` |
| 定时运行采集器（另一种） | 用[策略运行脚本](https://learn.jamf.com/r/en-US/jamf-pro-documentation-current/Running_Scripts_Using_a_Policy)：触发条件 Recurring Check-in，频率 [Once every day](https://learn.jamf.com/r/en-US/jamf-pro-documentation-11.21.0/Execution_Frequency_for_Policies)。参数 4 写 Python 路径 | `tools/deploy/jamf/run-collector.sh` |
| 下发 Claude Code、Chrome 和 Edge 的设置 | 配置描述文件的 [Application & Custom Settings](https://developer.jamf.com/jamf-pro/docs/application-custom-settings)。每个 plist 一个描述文件，文件名就是偏好域 | `configuration-checks baseline compile <基线> --out <目录>` 生成的三个 `.plist` |
| 下发 Codex 的设置和编码规范 | 用策略运行安装脚本 | `tools/deploy/install-standard.sh` |
| 找出多久没有上报的设备 | [扩展属性](https://learn.jamf.com/r/en-US/jamf-pro-documentation-current/Extension_Attribute_Input_Types_macOS)，类型 Integer。智能分组条件：大于 48，或等于 -1 | `tools/deploy/jamf/extension-attribute-report-age.sh` |
| 找出指向外部地址的设备 | 扩展属性，类型 String。智能分组条件：包含"外部地址" | `tools/deploy/jamf/extension-attribute-model-address.sh` |
| 覆盖率的总数 | [设备清单 API](https://developer.jamf.com/jamf-pro/reference/get_v4-computers-inventory) | `endpoint-inventory expected-devices --jamf <地址>` |

使用前核实：

- 扩展属性的脚本在设备提交清单时运行，所以结果比实际情况晚。
- 扩展属性的内容只来自采集器写的 `status.json`：上次成功的时间和模型地址的主机名。本机管理员可以改写它。准确的结论以中心服务为准。
- API 的路径随版本改变。默认是 v4。旧版本用 `--token-path` 和 `--inventory-path` 指定。
- **需要核实**：策略脚本的前三个参数由 Jamf 填写，自定义参数从第 4 个开始；智能分组对整数的比较条件；"完全磁盘访问权限"描述文件对 Python 的写法。
- **没有解决**：怎样把每台设备不同的凭证文件安全地送到设备。不要用扩展属性和载荷变量传凭证：能看清单的人和本机用户可能读到它。试点时由管理员逐台放置。

## 可运行范围：K02 离线批次

在 tools 目录运行 `uv run endpoint-inventory fleet examples/fleet.json`。输入为[合成样本](../tools/examples/fleet.json)，最大 8 MiB。只读本地指定文件，结果写到标准输出。退出 0 表示声明覆盖完整且无待处理观察，1 表示需复核，3 表示批次无效。不是安全认证或实际阻断。

| 对象 | 字段与约束 |
|---|---|
| 范围 | expected 是唯一且非空的设备代号表。一个组织、一个采集窗口一份文件。管理员在导入前核实来源 |
| 快照 | snapshots 中每台设备最多一条。coverage 为 complete、partial 或 unsupported。未报自动标为 missing。不支持时不得带资产 |
| 观察 | assets 每项含 client、kind、name、version。类型为 client、skill、mcp、endpoint。只填规范代号，不传原始地址、账号、密钥、文件路径或对话 |
| 规则 | approved 和 denied 按 类型:名称@版本 区分大小写精确匹配。冲突拒收。均未命中标 review。规则与观察同文件，仅用于可信管理员制作的演练批次 |
| 结果 | devices 列出覆盖状态；observations 按设备和客户端去重；impact 反查设备；unknown 标出未完整覆盖的设备。两张名单可重叠 |

**验收剧本**：运营查 mcp:docs@1，应返回 D01 和 D02。终端组补查 D02（部分）、D03（不支持）、D04（未报）。D02 的 relay.example 待核实，不能推断已外传。批准 format@2 不代表其他版本获批。将停用组件从样本移除、补齐四台完整报告并核准剩余项目后重跑，预期退出 0。现场不得仅凭人工删行关闭工单。复核人应检查新采集证据和来源。无完整报告的设备单独跟踪。

## 风险中心与体检报告

在已保存批次的同一 ADSS_HOME 下，运行 `uv run endpoint-inventory risks > report.json`。可加 `--batch 1` 回看指定批次。退出 1 表示仍有待处理项或覆盖缺口，3 表示批次无效。控制台「风险中心」支持搜索控制编号、优先级、趋势和负责人。点击优先级查看最近命中的资产。历史报告显示当前未结移除工单负责人，不还原当时的人事状态。

K03 使用组件检查结论。K13 的 `configuration-checks baseline check … --format json`、K29、K30、K31 的检查 JSON 需要在导入时显式绑定。在 `endpoint-inventory fleet …` 或 `endpoint-inventory local …` 后追加 `--check-result 'D01,Cursor,mcp:docs@1,K30=check.json'`。字段依次为设备、客户端、完整资产编号、检查器和文件。示例只展示语法。仅在报告确实对应这项资产时使用，可重复指定不同检查器。操作者负责核实来源、采集时间和范围，系统不验证签名。导入保留规则编号、严重性和控制参考，不保存原始证据片段。原文件仍需单独保护。

- 外部检查从严重到低依次为 P0–P3。禁止项与 K03 拒绝为 P1，K03 待审或未查为 P2，未批准待核为 P3。优先级只用于排队，不等于事故等级。
- 按设备、客户端、资产版本、来源和规则追踪。K03 按结论汇总。待补查计入待处理数；同一资产可能有多个发现。相同范围复查不再命中才记本次消失，再次出现记复发。缺失检查报告或设备覆盖不足时保留待补查。控制编号只作复核线索。
- 风险消失不自动关闭移除工单。检查报告通过也不能证明已卸载。每次查看会重放本地历史，尚未验证大规模性能。

## 两批次移除复测（本地演示）

在 tools 目录用新状态目录运行。两次导入有待核项，预期返回 1。控制台只读，工单在命令行操作。


```bash
export ADSS_HOME="$(mktemp -d)"
uv run endpoint-inventory fleet examples/fleet.json --observed 2025-01-01T08:00:00Z || test $? = 1
uv run endpoint-inventory assign D01 mcp:docs@1 it1 2030-01-01
uv run endpoint-inventory assign D02 mcp:docs@1 it2 2030-01-01
uv run endpoint-inventory fleet examples/fleet-retest.json --observed 2025-01-02T08:00:00Z || test $? = 1
uv run endpoint-inventory retest 1 sec1                  # verified
uv run endpoint-inventory retest 2 sec1 || test $? = 1   # unknown
uv run endpoint-inventory history
uv run security-dashboard
```

同一资产在两个客户端均不再出现。D01 有完整快照，工单 1 通过。D02 仅部分覆盖，工单 2 仍需补查。若原版本仍存在，即使批准策略改变也不能通过。没有更新批次时返回 stale。复发后可重新派单。检查最新一批与上一批的差异时，“本次未见”不证明执行了卸载。

不加 --observed 只分析，不保存。加此参数时按 UTC 时间严格递增，拒绝未来时间和设备范围变更。不同设备组使用独立 ADSS_HOME。可选 user 是快照用户代号，不说明谁实际运行了组件。批次和工单保存在本地 SQLite，导入、分派和复核写入审计日志。最近盘点列出 20 批摘要，不自动删除历史。代号检查不提供身份认证，操作者仍需人工核实采集时间、人员和数据来源。本地 MVP 不能作为生产审批系统。

## 资产分析中心（本地只读）

完成上面的演练后，打开启动时输出的地址，点击「打开资产分析中心」进入 `/fleet`。直接访问未登录的页面会被拒绝。

1. 在「盘点趋势」选第 1 批，按策略筛选「禁止」，点击 `mcp:docs@1`。应看到 D01 和 D02。涉及设备数按整个批次去重，不随筛选改变。
2. 返回最新批次。在「终端覆盖」筛选「未报」，确认 D04 仍计入分母。完整覆盖率为 1/4。风险设备数只统计实际观察到禁止或待核资产的设备，不推断缺报设备安全。
3. 在「批次变化」查看 D01 和 D02 的区别。在「整改工单」按资产或负责人搜索，点击工单编号回到开单时的关联资产。工单显示当前状态，历史批次不会回滚工单。

所有列表按每页 50 行展示。趋势保留最近 20 批的入口。关键词随本地查询地址保存，请只用代号，勿输入个人信息和密钥。

## 目标架构与责任边界（部分实现）

采集、设备认证和历史存储已经实现，见"全公司盘点和受影响范围"。没有实现租户隔离、审批服务和回执。

终端管理或授权采集器 → 身份验证与字段过滤 → 租户隔离的快照库 → 资产索引与审批比对 → 运营控制台 → 工单与复测。审批服务单独维护签署策略。员工设备不能写审批表。采集失败只更新覆盖状态，不清除历史资产。审计人员只读脱敏证据。跨部门导出需授权和留痕。

数据模型：组织下按 device_id 关联批次 snapshot_id、采集时间和客户端范围。观察表引用组件来源、版本、摘要及配置端点。运行事件另存 session_id、action_id、实测目的地和结果。策略版本与回执分表，按设备、版本、动作关联。工单关联资产、责任人、期限、前后证据和控制编号。原始提示与文件正文默认不采集。试点前完成员工告知、隐私评估、访问审批和删除演练。

## 分阶段交付及放行条件

| 阶段 | 负责人及功能 | 验收后才能继续 |
|---|---|---|
| P0 盘点 | IT 对接受管设备清单，建设终端、资产、组件、模型地址、基线视图 | 按客户端、版本和系统核实支持范围。分母是授权设备，完整率仅计完整设备；漏报单列。以独立清单核对误报漏报 |
| P1 调查 | 安全运营关联已授权会话元数据、实际权限、模型服务与告警 | 由告警定位设备和动作；无执行证据显示未知；无权人员不可查询 |
| P1 处置 | 平台组建设审批、发布、回执、回滚和例外 | 分开验证已接收、已生效、已执行和失败；离线不记成功；回滚后复测 |
| P2 审计 | 合规团队关联 GOV-01、USE-01、AGT-20 等证据，财务核对用量 | 台账可还原证据时间和来源；只有人工复核后才能出审计结论 |

首轮候选客户端为 Claude Code、Codex、Cursor、OpenClaw、WorkBuddy。Windows、macOS、Linux 分别验收安装、版本、组件、模型配置、会话与回执。当前均未做真机兼容性认证。若发现越权采集或无法隔离租户，停止试点、撤销接入并按批准的期限清除数据。
