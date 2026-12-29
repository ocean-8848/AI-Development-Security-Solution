# ADSS Agent Security · 企业 AI 终端治理需求与实施计划

目标用户是终端管理员、安全运营和审计人员。第一项任务：收到某版本停用通知后，列出已观察到该版本的设备和仍需补查的设备。先验证证据是否足够，再决定是否引入常驻服务。[源码对照](research/axivow.md)记录取舍。怎样安装和常用命令，见[工具的说明](../products/packages/endpoint-inventory/README.md)。

## macOS 本机盘点

在 `products/` 运行 `ADSS_HOME="$HOME/.adss-mac" uv run endpoint-inventory local --console`，按终端给出的地址查看本批。每次运行保存一个批次。单机固定代号 Mac-local，每台设备用独立目录。不加 --console 只保存并打印，部分覆盖退出 1，输入错误退出 3。

桌面应用取两个 Applications 目录中的已知包和版本元数据；命令行取 PATH 首个匹配，只有相邻包名符合预期才采用版本。两者分开计数。不运行客户端。没有安装证据时合并同产品配置痕迹。不代表正在使用。无账号、会话、Skill、MCP 或实际网络流向采集，始终标部分覆盖。

首次无策略全部待核。管理员复核后每次用 --policy 指定 JSON，例如 `{"approved":["client:Example-desktop@1.0"],"denied":[]}`。匹配资产完整编号，不继承上批批准。未知版本或仅配置痕迹不能自动批准。策略由本地操作者提供，不校验签名，不执行阻断。

### 可选：Skill 与 MCP 本地静态检查

在 `products/` 中指定获授权的路径。参数可重复，不加则不读取组件。每次比较使用相同范围。


```bash
ADSS_HOME="$HOME/.adss-mac" uv run endpoint-inventory local --console \
  --skill-dir "Claude=$HOME/.claude/skills" \
  --mcp-config "Codex=$HOME/.codex/config.toml"
```

仅检查一级子目录的 SKILL.md 和 JSON 顶层 mcpServers、TOML 顶层 mcp_servers。每文件最多 1 MiB。客户端标签由操作者提供，不证明实际调用。检查读取所选文件全文，包括可能存在的敏感配置。不要指定含无关个人信息的文件。仅在本机按 K03 规则分析，不执行组件，不调用模型。保存组件名称、内容摘要、规则编号和结论，不保存配置原文或命中片段。摘要和组件名也应限制访问。

在“组件检查”中搜索规则编号，点击记录反查设备。版本字段使用清单或单条配置的 SHA-256，而非软件版本。PASS 不覆盖配套脚本和远端行为；REJECT 不等于已阻断。已批准但未通过或未检查的组件仍需复核。导入的检查结果是外部声明，未验证签名。切换范围导致的缺失不能证明卸载。

### 可选：模型服务配置核对

在 `products/` 目录使用演示文件。此命令也盘点本机客户端，建议使用独立目录。


```bash
ADSS_HOME="$(mktemp -d)" uv run endpoint-inventory local --console \
  --model-config Demo=examples/endpoint-model-config.toml --policy examples/endpoint-model-policy.json
```

打开「模型服务」，筛选「禁止」，点击 relay.example 反查设备。每次盘点都传相同范围的 --model-config 和 --policy，可重复指定不同客户端的配置。对照「批次变化」查看新增和不再出现的端点。

仅解析指定 JSON 或 TOML 的顶层、env 和 model_providers 下各提供方的 base_url 或 K30 支持的模型地址变量。不读取进程环境中的模型地址，不展开占位符。没有显式地址或地址格式错误时不保存本批。只记录协议、主机和端口，不保存路径、查询、片段或配置正文。当前只支持 ASCII 域名和 IPv4，主机名最多 96 字符。含用户信息的 URL 不接受。

批准范围是整个协议、主机和端口组合，不能区分同域不同路径、租户或账号。已知服务商按内置域名表匹配，不意味着企业批准。列出已配置的提供方，包括可能未启用的项；不判断实际调用、转发、留存或阻断结果。

## 全公司盘点和受影响范围

本节的部分已经实现。没有在真实的 MDM 上验证。

1. 生成采集器：`endpoint-inventory collector-package --out endpoint-collector.pyz`。它是一个文件，只读，不装依赖。下发之前先登记它：`endpoint-inventory approved-collector endpoint-collector.pyz --by <管理员>`。没有登记时，全部上报都是"来源未确认"。
2. 登记每台设备。设备多时，让设备用登记口令自己登记，步骤见下面的"用 Jamf Pro 下发"。只有几台时逐台运行：`endpoint-inventory enroll <设备编号> --person <人员> --server https://<中心服务> --out <目录> --by <管理员>`。得到的文件含设备凭证，只发给这一台设备，发送后删除。
3. 用 MDM 下发采集器并定时运行。做法见下面的"用 Jamf Pro 下发"。读取其他应用的数据可能要在 MDM 中给"完全磁盘访问权限"。没有读到的位置写进报告。
4. 启动中心服务：`endpoint-inventory serve`。对外监听必须有证书。
5. 导入设备总数，作为覆盖率的分母。二选一：
   - Jamf Pro：设置 `JAMF_CLIENT_ID` 和 `JAMF_CLIENT_SECRET`，运行 `endpoint-inventory expected-devices --jamf https://<公司>.jamfcloud.com --by <管理员>`。设备编号是序列号，所以第 2 步也用序列号登记。让设备自己登记时，先做这一步：只有总表中的设备能登记。API 客户端只给 Read Computers 权限。
   - 其他 MDM：导出含 `device` 和 `person` 列的 CSV，运行 `endpoint-inventory expected-devices <文件> --by <管理员>`。
6. 批准一个版本的编码规范：`endpoint-inventory approved-standard <规范目录> --by <管理员>`。没有批准过时，`coverage` 写"不能判断"，不写"最新"。
7. 每天运行 `endpoint-inventory expected-devices … --task-identity <文件>`、`coverage --alert`、`reconcile --gateway <地址> --alert`，再运行 `incident-response detection run`。

### 收到投毒通报以后

第 1 步，查谁受影响：`endpoint-inventory affected <条件>`。

| 条件 | 写法 |
|---|---|
| 全部版本 | `npm:postmark-mcp` |
| 一个版本 | `npm:postmark-mcp@1.0.16` |
| npm 的范围 | `"npm:postmark-mcp@^1.0.0"`、`"npm:postmark-mcp@>=1.0.0 <1.0.17"`，也可以用 `~` 和 `\|\|` |
| PyPI 的范围 | `"pypi:<包名>>=1.0,<2.0"`、`"pypi:<包名>~=1.4"`、`"pypi:<包名>==1.4.2"` |
| Homebrew 包 | `brew:<包名>` |
| Claude Code 插件 | `plugin:<市场>/<名称>` |
| 编辑器插件 | `editor:<发布者>.<名称>` |
| 浏览器扩展 | `browser:<32 位编号>`，只来自 Fleet 的结果 |
| 内容指纹 | 至少 12 位十六进制 |

| 状态 | 意思 |
|---|---|
| 仍在 | 最近的报告中有它 |
| 没有再读到 | 后来的报告读到了同一个位置，其中没有它。它可能还在没有读的位置 |
| 不确定 | 版本写成 `latest`、没有写版本，或者版本号不能比较；启动命令中有不认识的选项，看不出安装的是不是这个包；那个位置这次没有读到；上报来自没有登记的采集器；或者设备超过 48 小时没有上报。空清单、格式不对的条目和报告中没有写到的位置都算没有读到 |
| 未知 | 这台设备的情况不能确定，需要补查。MCP 的启动命令看不出是哪个包，或者太长没有读取时，也列在这里 |

退出码：确认有受影响的设备是 2；只有不能确定的设备，或者没有找到，是 1；没有登记任何设备，也没有导入过 Fleet 的结果，是 3，并写出下一步。没有退出码 0：采集器不读电脑上的全部位置，没有找到不等于没有。回答中写明读了哪些位置、没有读哪些位置，由人判断。

第 2 步，开始一次处置并通知：

1. 导入对照表：`endpoint-inventory contacts <CSV> --by <管理员>`。列是 `person` 和 `contact`，后者写邮箱或工单受理人。
2. `endpoint-inventory removal start <条件> --by <安全人员>`，得到处置编号。要每个人做什么，用 `--todo` 写。
3. `endpoint-inventory removal notify <编号> --by <安全人员>`。它经结果出口送出，每台设备一条：谁、哪台设备、装了什么、要做什么。出口的配置见 [`products/README.md`](../products/README.md) 的"把结果送到公司的系统"。没有配置出口时，它输出清单，并写明没有送出。

第 3 步，跟踪到全部完成。`endpoint-inventory removal show <编号>` 看进度，`endpoint-inventory removal export <编号> --by <安全人员>` 导出还没有完成的设备。

| 状态 | 由谁决定 |
|---|---|
| 已通知 | 出口确认送达后由程序写；由人转发时，用 `removal mark <编号> notified <设备> --by <安全人员>` 填 |
| 已确认收到 | 安全人员填：`acknowledged` |
| 原来的位置没有再读到 | 只由采集器决定，人不能填。处置开始以后要有一次完整的上报，每个位置都读到了，并且来自登记过的采集器 |
| 没有再读到，但来源未确认 | 上报完整，但它的采集器没有登记或已取消登记。处置没有完成。登记采集器，或者把设备换成登记过的版本；命令写在进度中 |
| 已由人检查这台设备的其他位置 | 安全人员填：`places-checked`。"原来的位置没有再读到"以后才能填。以后又读到它，就要再检查一次 |
| 相关凭证已更换 | 安全人员填：`credentials-changed`，或 `credentials-not-needed`。更换以后又发现了这个组件，就要再换一次 |

`removal show` 和 `removal export` 的退出码：组件仍在是 2；有不能确定的设备、没有做完的步骤，或者没有找到任何设备，是 1；三项都完成是 0：原来的位置没有再读到、其他位置已检查、凭证已处理。0 只说明名单中的设备，不说明其他设备。

组件在处置开始以前就已经读不到的设备也在名单中：它读过的凭证同样要更换。

默认不显示人名、设备编号和位置。处置时加 `--names --by <安全人员>`，本人登录后才列出。

`--format csv` 是处置清单。`--format json` 使用检查结果的通用格式。其他系统用 `GET /v1/affected?ref=…` 和 `GET /v1/coverage` 读取，令牌由 `endpoint-inventory reader <名称> --scope <范围> --by <管理员>` 生成。范围可以写多次：`coverage` 是覆盖率统计，`affected` 是受影响名单，`names` 表示包含人名和设备编号。旧版本生成的令牌没有范围，要重新生成。每次读取都写入审计日志：谁、查什么、有没有人名。

只采集组件、配置和密钥的变量名，以及明文凭证的类型和位置，不采集它的值。不采集会话、提示和文件正文。启用前按 USE-17 告知员工。

### 上报能证明什么

- 设备签名只证明发送者持有这台设备的凭证。它不证明采集器没有被换掉。
- 上报带有采集器的版本和它自己的哈希。中心只认登记过的哈希，其他的列为"来源未确认"。这些设备的上报照常保存，但不能证明某个组件不在，也不能让处置显示"原来的位置没有再读到"。
- 哈希由采集器自己计算。设备的管理员能读到凭证，也能发送假的哈希。所以这个办法能发现旧版本、损坏和随意改动，不能发现有意的伪造。要防有意的伪造，靠 MDM 不给员工管理员权限，并核对设备的完整性。
- 中心没有登记过任何采集器时，全部上报都是"来源未确认"。新部署就是这个状态，所以先登记采集器。`coverage`、`affected` 和 `removal show` 都写出登记的命令。

### 采集失败在哪里看

`endpoint-inventory coverage` 分开列出原因：

| 原因 | 怎样判断 | 怎样处理 |
|---|---|---|
| 从来没有上报 | 在总表中，没有收到过报告 | 查 MDM 策略有没有运行 |
| 凭证失效 | 收到这个设备编号的请求，签名不对。也可能是别人冒用编号 | 重新登记这台设备 |
| 采集器报错 | 采集器上报了错误的类型，不含路径和文字 | 在那台电脑上用 `--print` 运行一次 |
| 停止上报 | 超过 48 小时没有报告 | 查设备是否在用 |
| 长期有位置没有读到 | 连续 3 次上报都有。次数用 `--unread-times <N>` 改，加 `--alert` 时产生告警 UC-45 | 多数是没有"完全磁盘访问权限" |
| 采集器来源未确认 | 哈希没有登记，或已取消登记。一个采集器都没有登记时，全部设备都是 | 先登记下发的采集器；已登记时，升级这台设备的采集器 |

### 用 Jamf Pro 下发

步骤、脚本和需要核实的地方只写在一处：[`products/deploy/workstation/jamf/README.md`](../products/deploy/workstation/jamf/README.md)。其他 MDM 用同类做法。没有在真实的 Jamf 上验证。

上报中的 `standard` 写明编码规范的状态，字段与 `development-review coding-standard check --host --format json` 相同：

| 字段 | 意思 |
|---|---|
| `version`、`owner`、`sha256` | 规则文件的版本、负责人和哈希。没有安装时为空 |
| `origin` | `managed`：已安装公司的规则文件；`example`：没有安装，Hook 用自带的示例 |
| `places` | 三个位置（`claude`、`hook`、`codex`）的状态：`current`、`missing`、`changed`、`overridden`。采集器另有 `unreadable`，并附每个位置的 `version` 和 `digest` |

采集器不判断内容对不对，只上报每个位置的哈希，状态写 `installed`。中心服务与批准的哈希比较，得出 `current`、`outdated` 或 `changed`。所以文字被改动而版本没有改时，也能发现。员工变量 `ADSS_STANDARD` 指定的文件，采集器看不到。

## 可运行范围：K02 离线批次

在 `products/` 目录运行 `uv run endpoint-inventory fleet examples/fleet.json`。输入为[合成样本](../products/examples/fleet.json)，最大 8 MiB。只读本地指定文件，结果写到标准输出。退出 0 表示声明覆盖完整且无待处理观察，1 表示需复核，3 表示批次无效。样本中有待复核的项目，所以预期退出 1。不是安全认证或实际阻断。

| 对象 | 字段与约束 |
|---|---|
| 范围 | expected 是唯一且非空的设备代号表。一个组织、一个采集窗口一份文件。管理员在导入前核实来源 |
| 快照 | snapshots 中每台设备最多一条。coverage 为 complete、partial 或 unsupported。未报自动标为 missing。不支持时不得带资产 |
| 观察 | assets 每项含 client、kind、name、version。类型为 client、skill、mcp、endpoint。只填规范代号，不传原始地址、账号、密钥、文件路径或对话 |
| 规则 | approved 和 denied 按 类型:名称@版本 区分大小写精确匹配。冲突拒收。均未命中标 review。规则与观察同文件，仅用于可信管理员制作的演练批次 |
| 结果 | devices 列出覆盖状态；observations 按设备和客户端去重；impact 反查设备；unknown 标出未完整覆盖的设备。两张名单可重叠 |

**验收剧本**：运营查 mcp:docs@1，应返回 D01 和 D02。终端组补查 D02（部分）、D03（不支持）、D04（未报）。D02 的 relay.example 待核实，不能推断已外传。批准 format@2 不代表其他版本获批。将停用组件从样本移除、补齐四台完整报告并核准剩余项目后重跑，预期退出 0。现场不得仅凭人工删行关闭工单。复核人应检查新采集证据和来源。无完整报告的设备单独跟踪。

### 导入 Fleet 的结果

企业已有 Fleet 时，可以用它查 Windows 电脑和浏览器扩展。工具只读文件，不连接 Fleet。没有用真实的 Fleet 服务器验证。

1. 在 Fleet 中运行 [`fleetdm-queries.sql`](../products/examples/fleetdm-queries.sql) 中的查询，把结果导出为 JSON。`ai_tools` 表需要 Fleet 自己的代理 fleetd。
2. 写范围文件，列出应该有结果的全部设备。例子是 [`fleetdm-scope.json`](../products/examples/fleetdm-scope.json)。
3. 运行 `endpoint-inventory fleet <范围文件> --fleetdm <导出的文件> --observed <导出时间>`。有多个文件时，`--fleetdm` 写多次。
4. 删除导出的文件。其中的启动参数可能含有密钥。工具保存设备序列号、客户端、组件的名称或编号、版本和时间，不保存启动参数。

结果被截断、数量不完整、含有范围以外的设备，或者结果的时间晚于 `--observed` 时，整批不接受，退出码是 3。没有可用序列号的电脑只计数，不导入。有说明或没有读完的内容时，退出码是 1。

`endpoint-inventory retest …` 对 Fleet 查到的组件，要求原来查到它的每张表都有更新的结果。这台设备在最近一批中的覆盖状态还要是 complete。只有 Fleet 结果的设备总是 partial；Fleet 查到快照中没有的组件时，也变成 partial。这时复测得到 unknown，工单不会关闭。复测只说明这些来源里没有再看到，不说明设备上没有。

## 风险中心与体检报告

在已保存批次的同一 ADSS_HOME 下，运行 `uv run endpoint-inventory risks > report.json`。可加 `--batch 1` 回看指定批次。退出 1 表示仍有待处理项或覆盖缺口，3 表示批次无效。控制台「风险中心」支持搜索控制编号、优先级、趋势和负责人。点击优先级查看最近命中的资产。历史报告显示当前未结移除工单负责人，不还原当时的人事状态。

K03 使用组件检查结论。K13 的 `configuration-checks baseline check … --format json`、K29、K30、K31 的检查 JSON 需要在导入时显式绑定。在 `endpoint-inventory fleet …` 或 `endpoint-inventory local …` 后追加 `--check-result 'D01,Cursor,mcp:docs@1,K30=check.json'`。字段依次为设备、客户端、完整资产编号、检查器和文件。示例只展示语法。仅在报告确实对应这项资产时使用，可重复指定不同检查器。操作者负责核实来源、采集时间和范围，系统不验证签名。导入保留规则编号、严重性和控制参考，不保存原始证据片段。原文件仍需单独保护。

- 外部检查从严重到低依次为 P0–P3。禁止项与 K03 拒绝为 P1，K03 待审或未查为 P2，未批准待核为 P3。优先级只用于排队，不等于事故等级。
- 按设备、客户端、资产版本、来源和规则追踪。K03 按结论汇总。待补查计入待处理数；同一资产可能有多个发现。相同范围复查不再命中才记本次消失，再次出现记复发。缺失检查报告或设备覆盖不足时保留待补查。控制编号只作复核线索。
- 风险消失不自动关闭移除工单。检查报告通过也不能证明已卸载。每次查看会重放本地历史，尚未验证大规模性能。

## 两批次移除复测（本地演示）

在 `products/` 目录用新状态目录运行。两次导入有待核项，预期返回 1。控制台只读，工单在命令行操作。分派工单由安全人员或管理员登录后办理；人员目录为空时，由终端前的人办理。复测人要在人员目录中，并输入口令。


```bash
export ADSS_HOME="$(mktemp -d)"
uv run endpoint-inventory fleet examples/fleet.json --observed 2025-01-01T08:00:00Z || test $? = 1
uv run endpoint-inventory assign D01 mcp:docs@1 it1 2030-01-01
uv run endpoint-inventory assign D02 mcp:docs@1 it2 2030-01-01
uv run endpoint-inventory fleet examples/fleet-retest.json --observed 2025-01-02T08:00:00Z || test $? = 1
uv run reviewer-directory add sec1 --name sec1 --role admin --phone 1   # 演示用；设置口令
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
