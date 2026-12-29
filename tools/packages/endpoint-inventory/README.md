# 终端盘点 `endpoint-inventory`

盘点员工电脑和日志中的 AI 服务、组件和模型入口。出现投毒通报时，列出受影响的设备和不能确定的设备。

没有在真实的 MDM 和 Fleet 上验证。

<!-- sync:tool -->
演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。

| 命令 | 做什么 | 产品说明和局限 |
|---|---|---|
| `endpoint-inventory` | 影子 AI 发现 | [影子 AI 发现（K02）](../../../handbook/content/capabilities/governance/P01-governance-people.md#k02) |

## 单独安装

需要 [uv](https://docs.astral.sh/uv/)。在 `tools/` 目录运行，本页的其他命令也在这里运行：

```bash
uv venv
source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境
uv pip install ./packages/endpoint-inventory
```

已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。

可选的工具写在方括号中，例如 `uv pip install "./packages/endpoint-inventory[registry]"`：

| 方括号中的名称 | 安装的工具 | 用在哪里 |
|---|---|---|
| `registry` | [`ai-asset-registry`](../ai-asset-registry/README.md) | 核对资产是否批准；没有它时，全部按未批准处理 |
| `scanner` | [`component-trust`](../component-trust/README.md) | local：扫描发现的 Skill 和 MCP；中心服务：查组件包有没有被拒绝 |

写有 `--by <人员>` 的命令要本人在终端登录。先用 [`reviewer-directory`](../reviewer-directory/README.md) 登记人员。

[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。
<!-- /sync -->

## 第一条命令

```bash
endpoint-inventory fleet examples/fleet.json
```

预期退出码是 1，因为样本中有要由人看的项目。样本是自造的四台设备。输出的 `impact` 写明 `mcp:docs@1` 在 D01 和 D02 上，`unknown` 列出需要补查的 D02、D03 和 D04。这条命令不保存结果。字段和验收剧本见 [K02 离线批次](../../../docs/agent-security.md#可运行范围k02-离线批次)。

## 常用任务

命令在 `tools/` 目录运行。先后步骤、状态和退出码的意思不在这里重复，见每一节的链接。

### 收集设备的情况

步骤见[全公司盘点和受影响范围](../../../docs/agent-security.md#全公司盘点和受影响范围)。用 Jamf Pro 下发时，步骤和脚本见 [`deploy/workstation/jamf/README.md`](../../deploy/workstation/jamf/README.md)。

```bash
endpoint-inventory serve                                                              # 中心服务，默认只监听本机
endpoint-inventory collector-package --out endpoint-collector.pyz                     # 采集器，一个文件
endpoint-inventory approved-collector endpoint-collector.pyz --by <管理员>            # 下发之前登记采集器
endpoint-inventory enroll <设备编号> --person <人员> --server https://<中心服务> --out <目录> --by <管理员>
sudo deploy/workstation/collector/install-collector.sh endpoint-collector.pyz <凭证文件> <Python 路径>      # 在员工的 Mac 上，由 MDM 运行
endpoint-inventory expected-devices <CSV> --by <管理员>                               # 导入设备总表，作为覆盖率的总数
endpoint-inventory approved-standard <规范目录> --by <管理员>                         # 批准一个版本的编码规范，用来判断设备上的是不是最新
endpoint-inventory fleet <范围文件> --fleetdm <Fleet 导出的文件> --observed <导出时间>   # 导入 Fleet 的结果；查询在 examples/fleetdm-queries.sql
```

`<规范目录>` 由另一个工具的 `development-review coding-standard compile …` 生成，见[安全编码规范](../development-review/README.md#安全编码规范)。

### 从日志中找 AI 服务

```bash
endpoint-inventory report <代理日志>      # 访问了哪些 AI 服务，几个人，上传了多少
endpoint-inventory blocklist              # 未批准服务的域名清单，供代理阻断
```

能读哪些日志，见[产品 K02](../../../handbook/content/capabilities/governance/P01-governance-people.md#k02)。

### 每天检查

哪些命令能放进定时任务，见[没有人在场的定时任务](../../README.md#没有人在场的定时任务)。

```bash
endpoint-inventory coverage                                       # 覆盖率，多久没有上报
endpoint-inventory reconcile --gateway https://ai-gw.example.com  # 设备上的配置与网关的使用记录对账
```

### 收到投毒通报

步骤、查询条件的写法和每个状态的意思，见[收到投毒通报以后](../../../docs/agent-security.md#收到投毒通报以后)。

```bash
endpoint-inventory affected npm:postmark-mcp@1.0.16                                   # 几台有它，几台不知道；加 --names --by <安全人员> 列出是谁
endpoint-inventory contacts <CSV> --by <管理员>                                       # 人员代号对应的邮箱或工单受理人
endpoint-inventory removal start "npm:postmark-mcp@<1.0.17" --by <安全人员>           # 开始一次处置，得到编号
endpoint-inventory removal notify <处置编号> --by <安全人员>                          # 通知每个人；没有配置结果出口时只输出清单，不送出
endpoint-inventory removal show <处置编号>                                            # 进度
endpoint-inventory removal mark <处置编号> places-checked <设备编号> --by <安全人员>  # 已由人检查这台设备的其他位置
endpoint-inventory removal export <处置编号> --by <安全人员> --out <文件>             # 导出还没有完成的设备
```

### 只看一台 Mac

```bash
ADSS_HOME="$HOME/.adss-mac" endpoint-inventory local --console
```

它盘点本机并打开控制台，结果放在单独的状态目录中。范围和可选的检查见 [macOS 本机盘点](../../../docs/agent-security.md#macos-本机盘点)。

其他子命令用 `endpoint-inventory --help` 查看。

## 状态保存在哪里

在[状态目录](../../README.md#状态目录)中。`adss.db` 保存盘点结果、设备和处置，`audit.jsonl` 是审计日志，`keys/master.key` 是主密钥，设备凭证由它推导。主密钥也可以由变量 `ADSS_MASTER_KEY` 提供。

## 继续阅读

- 需求、步骤和验收：[`docs/agent-security.md`](../../../docs/agent-security.md)
- 用 Jamf Pro 下发：[`deploy/workstation/jamf/README.md`](../../deploy/workstation/jamf/README.md)
- 其他工具：[`tools/README.md`](../../README.md)
