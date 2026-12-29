# 用 Jamf Pro 下发

这是唯一的入口。它说明三件事：下发 Agent 和浏览器的托管设置，安装编码规范，运行终端盘点的采集器。

本页的命令都在仓库的 `products/` 目录运行，文件的路径也从 `products/` 算起。

这是示例，按 Jamf、Anthropic 和 OpenAI 的官方文档写成（2026 年 12 月打开，Jamf 文档为 11.20 至 11.35 版）。**没有在真实的 Jamf Pro 上验证。** Intune、Kandji 等产品用同类做法：配置描述文件加脚本。

| 内容 | Jamf Pro 中用什么 | 本仓库的文件 |
|---|---|---|
| Claude Code、Codex、Chrome 和 Edge 的托管设置 | 配置描述文件 | `configuration-checks baseline compile <基线文件> --out <目录>` 生成的文件，见第 2 节 |
| 编码规范（`CLAUDE.md`、规则文件、`AGENTS.md`） | 软件包加策略中的脚本 | `deploy/workstation/coding-standard/install-standard.sh`、`deploy/workstation/jamf/install-standard-policy.sh` |
| 终端盘点的采集器 | 软件包加策略中的脚本 | `deploy/workstation/collector/install-collector.sh`、`deploy/workstation/collector/endpoint-collector.plist`、`deploy/workstation/collector/uninstall-collector.sh`、`deploy/workstation/jamf/install-collector-policy.sh`、`deploy/workstation/jamf/run-collector.sh` |
| 每台电脑的状态 | 扩展属性 | `deploy/workstation/jamf/` 中的三个 `extension-attribute-*.sh` |

设置由系统管理，员工不能用自己的设置覆盖，所以用描述文件。规范是文件，描述文件不能写入，所以用脚本。

## 1. 生成文件

```bash
uv run development-review coding-standard compile --standard <规范文件> --out out/standard
uv run configuration-checks baseline compile <基线文件> --out out/baseline      # 基线的 coding_standard 写同一个规范文件
plutil -create xml1 out/com.openai.codex.plist
plutil -insert requirements_toml_base64 -string "$(base64 < out/baseline/codex-requirements.toml | tr -d '\n')" out/com.openai.codex.plist
plutil -insert config_toml_base64 -string "$(base64 < out/baseline/codex-managed_config.toml | tr -d '\n')" out/com.openai.codex.plist
```

基线没有写 `login.gateway` 时，没有 `codex-managed_config.toml`，不运行最后一行。

基线写了 `tool_call_norms` 时，`out/baseline/` 中多一个 `tool-call-norms.yaml`。描述文件不能写入文件，所以用软件包把它放到基线中 `path` 写的位置，并且先于托管设置下发。`path` 要写到文件名，不能写成目录。文件缺失时，违反规范的动作没有记录，每条命令产生一条 Hook 故障记录。

## 2. 下发托管设置

在 Computers > Configuration profiles 新建描述文件，选 Application & Custom Settings 中的 Upload [来源](https://learn.jamf.com/r/en-US/technical-articles/Deploying_Custom_Computer_Configuration_Profiles_Using_the_Application_and_Custom_Settings_Payload)。每个描述文件只放一个 PLIST。文件名去掉 `.plist` 就是首选项域：

| 首选项域 | 文件 | 来源 |
|---|---|---|
| `com.anthropic.claudecode` | `out/baseline/com.anthropic.claudecode.plist` | [Claude Code 文档](https://code.claude.com/docs/en/managed-settings.md) |
| `com.openai.codex` | `out/com.openai.codex.plist` | [Codex 文档](https://learn.chatgpt.com/docs/enterprise/managed-configuration) |
| `com.google.Chrome` | `out/baseline/com.google.Chrome.plist` | Chrome 企业策略 |
| `com.microsoft.Edge` | `out/baseline/com.microsoft.Edge.plist` | Edge 企业策略 |

再在 Scope 中选择电脑。先选一个小组试用。

描述文件优先于 `managed-settings.json`。默认情况下，有描述文件时，Claude Code 不读取那个文件。Codex 的描述文件也优先于 `/etc/codex/` 中的文件。所以这里只用描述文件，不再安装基线目录。

## 3. 安装规范文件

1. 做一个软件包，把 `out/standard` 和 `deploy/workstation/coding-standard/install-standard.sh` 放到 `/Library/Application Support/SecurityStandard/`，再上传到 Jamf Pro：

   ```bash
   mkdir -p out/root && cp -R out/standard out/root/ && cp deploy/workstation/coding-standard/install-standard.sh out/root/
   pkgbuild --root out/root --identifier com.example.security-standard --version <规范版本> --install-location "/Library/Application Support/SecurityStandard" out/standard.pkg
   ```

2. 上传 `deploy/workstation/jamf/install-standard-policy.sh`。需要换目录时，用参数 4。

   策略以 root 运行这个目录中的安装脚本。所以目录、其中的全部文件和每一级上级目录必须属于 root，普通用户不能写。否则员工改一个文件，就能以 root 运行自己的命令。脚本先检查这一点，不满足就退出，不安装。不要把目录放在 `/Users`、`/tmp` 或 `/usr/local` 下。`pkgbuild` 默认把文件的所有者写成 root。
3. 新建策略：Packages 中加入软件包，Scripts 中加入脚本，顺序在软件包之后 [来源](https://learn.jamf.com/r/en-US/jamf-pro-documentation-current/Running_Scripts_Using_a_Policy)。脚本由 root 运行 [来源](https://learn.jamf.com/r/en-US/jamf-100-course-current/Lesson_25)。
4. 触发条件和频率：建议每天一次，被改动的文件会恢复。

## 4. 终端盘点：从一台全新的 Mac 到第一次成功上报

设备自己登记。策略把登记口令交给安装脚本，设备用它向中心服务换取自己的凭证，每台不同。

**先登记采集器（第 3 步），再下发。** 新的中心服务没有登记任何采集器，这时全部上报都列为"来源未确认"。它们照常保存，但不能证明某个组件已经移除，处置也不会显示"原来的位置没有再读到"。漏了这一步时，随时可以补：登记以后，这个采集器已经送来的上报也算已确认。

| 步骤 | 在哪里做 | 做什么 | 怎样确认成功 |
|---|---|---|---|
| 1 | 中心服务的主机 | 启动 `uv run endpoint-inventory serve --host 0.0.0.0 --tls-cert <证书> --tls-key <私钥>` | 从一台 Mac 打开 `https://<中心服务>/healthz`，显示 `{"ok":true}` |
| 2 | 中心服务的主机 | 更新设备总表：`uv run endpoint-inventory expected-devices --jamf https://<公司>.jamfcloud.com --by <管理员>` | 显示"公司共有 N 台设备"，数目与 Jamf Pro 相同 |
| 3 | 中心服务的主机 | 生成并登记采集器，见下面的命令 | 显示"已登记采集器"和版本 |
| 4 | 中心服务的主机 | 生成登记口令：`uv run endpoint-inventory enrollment-batch issue <名称> --uses <台数> --days 7 --by <管理员>` | 显示一次以 `enr_` 开头的口令 |
| 5 | Jamf Pro 的 Settings > Packages | 上传 `out/collector.pkg`。Python 3.11 或更新版本用另一个软件包安装，由 root 拥有 | 软件包在列表中 |
| 6 | Jamf Pro 的 Settings > Scripts | 上传 `deploy/workstation/jamf/install-collector-policy.sh`。参数 4 是中心服务的地址，参数 5 是登记口令，参数 6 是 Python 的绝对路径 | 脚本在列表中 |
| 7 | Jamf Pro 的 Computers > Policies | 新建策略：加入两个软件包；加入脚本，顺序在软件包之后，填三个参数；触发条件 Recurring Check-in，频率 Once per computer；Scope 先选一台测试机 | 这台电脑的策略日志中有"已登记"和"已安装" |
| 8 | Jamf Pro 的 Computers > Configuration Profiles | 给 Python "完全磁盘访问权限"。不给时，有的位置读不到 | 第 9 步没有"有位置没有读到" |
| 9 | 中心服务的主机 | 运行 `uv run endpoint-inventory coverage --names --by <安全人员>`。安装后马上上报一次，以后每 6 小时一次 | 这台设备不在"从来没有上报"中，采集器版本是"已登记"。显示"来源未确认"时，回到第 3 步，登记软件包中的那个文件 |
| 10 | Jamf Pro 的策略 | 把 Scope 扩大到全部电脑。完成后运行 `uv run endpoint-inventory enrollment-batch end <名称>` | 覆盖率上升到目标 |

第 3 步的命令：

```bash
mkdir -p out/collector
uv run endpoint-inventory collector-package --out out/collector/endpoint-collector.pyz
uv run endpoint-inventory approved-collector out/collector/endpoint-collector.pyz --by <管理员>
cp deploy/workstation/collector/install-collector.sh deploy/workstation/collector/endpoint-collector.plist out/collector/
pkgbuild --root out/collector --identifier com.example.endpoint-collector --version <采集器版本> --install-location "/Library/Application Support/EndpointInventoryInstall" out/collector.pkg
```

中心服务只在三个条件都满足时发凭证：口令有效；序列号在设备总表中；这台设备以前没有登记过。拒绝的原因写在审计日志的 `endpoint_enroll_refused` 中，不告诉设备。

### 剩余的风险

- **批量登记口令能被冒用。** 序列号由设备自己说。拿到口令的人，可以在有效期内用另一台在册、还没有登记的设备的序列号登记，再替它上报。真的那台设备随后登记失败，留下 `endpoint_enroll_refused`。减少风险的办法：台数写成实际的数目，期限写短，用完马上停用，查失败的登记。
- Jamf 把参数放在脚本的命令行中。策略运行的几秒内，本机用户可能看到口令。脚本把口令经标准输入交给采集器，不再写到别的命令行，也不写日志。
- 能查看 Jamf 策略的管理员能看到口令。
- 不用扩展属性传凭证：能看设备清单的人都能读它，它也会留在历史记录中。
- 需要更强的保证时，用一台一个的令牌：`uv run endpoint-inventory enrollment-tokens --out <CSV> --by <管理员>`。一个令牌只能由它的设备用一次。策略给所有设备同样的参数，所以要用别的安全渠道逐台送达。
- 根本的办法是用 MDM 签发的设备证书证明身份，代替口令和自报的序列号。配置文件中留了 `client_certificate` 的位置，还没有实现；写了它，采集器会停下来说明。

### 升级、重新登记和卸载

| 目的 | 怎样做 | 怎样确认 |
|---|---|---|
| 升级 | 先升级中心服务。再做一次第 3 步：下发之前登记新的采集器，软件包写新的版本。用同一个脚本新建策略，参数 5 不填：已有的凭证保留 | `uv run endpoint-inventory coverage` 按版本列出台数。旧版本是 0 台后，用 `uv run endpoint-inventory approved-collector <旧哈希> --remove --by <管理员>` 取消登记 |
| 凭证失效，或电脑重装 | 生成这一台的令牌：`uv run endpoint-inventory enrollment-tokens --device <序列号> --out <CSV> --by <管理员>`。策略的 Scope 只选这一台，参数 5 写令牌，参数 7 写 `renew` | 这台设备不在"凭证失效"中 |
| 卸载 | 用策略运行 `deploy/workstation/collector/uninstall-collector.sh`，不需要参数。再运行 `uv run endpoint-inventory revoke-device <序列号> --by <管理员>` | 策略日志中有"已卸载采集器" |

不想用 LaunchDaemon 时，改用策略定时运行 `deploy/workstation/jamf/run-collector.sh`：触发条件 Recurring Check-in，频率 [Once every day](https://learn.jamf.com/r/en-US/jamf-pro-documentation-11.21.0/Execution_Frequency_for_Policies)，参数 4 写 Python 路径。两种只用一种。

设备总表来自[设备清单 API](https://developer.jamf.com/jamf-pro/reference/get_v4-computers-inventory)。API 的路径随版本改变，默认是 v4。旧版本用 `--token-path` 和 `--inventory-path` 指定。每天更新用任务身份，见 [`products/README.md`](../../../README.md) 的"没有人在场的定时任务"。

## 5. 查看每台电脑的状态

新建[扩展属性](https://learn.jamf.com/r/en-US/jamf-pro-documentation-current/Extension_Attribute_Input_Types_macOS)，输入类型选 Script。电脑每次提交清单时运行脚本，所以结果比实际情况晚。

| 目的 | 数据类型和智能分组条件 | 文件 |
|---|---|---|
| 规范的版本和哈希 | String。版本不对，或者是 `missing` | `deploy/workstation/jamf/extension-attribute-standard-version.sh` |
| 多久没有上报 | Integer。大于 48，或等于 -1 | `deploy/workstation/jamf/extension-attribute-report-age.sh` |
| 模型地址是不是公司网关 | String。包含"外部地址" | `deploy/workstation/jamf/extension-attribute-model-address.sh` |

后两个只读采集器写的 `status.json`：上次成功的时间和模型地址的主机名。本机管理员可以改写它。准确的结论以中心服务为准。中心服务的 `endpoint-inventory coverage` 也列出每台电脑的规范状态，字段与 `development-review coding-standard check --host --format json` 的 `standard` 相同。

## 没有验证和没有解决的部分

- 没有在真实的 Jamf Pro、真实的员工电脑上运行过。
- **需要核实**：Jamf 传给脚本的前三个参数是固定的，自己的参数从 4 开始。官方文档的例子用 `$4`，没有找到完整的说明。
- **需要核实**：触发条件和频率的选项名称，以自己的 Jamf Pro 版本为准；智能分组对整数的比较条件；"完全磁盘访问权限"描述文件对 Python 的写法。
- `configuration-checks baseline check <基线文件>` 读取 Claude Code 的描述文件，不读取 Codex 的描述文件。Codex 只用描述文件时，它会报告托管文件缺失。
- **需要核实**：第 4 节中 Jamf Pro 菜单的名称和位置；频率为 Once per computer 时，脚本失败以后会不会再运行（不会时，在策略中设置重试，或者清除这台电脑的策略日志）；软件包中文件的所有者是不是 root；策略日志怎样显示脚本的输出。
- 登记、升级、重新登记和卸载的脚本，只在测试目录中和本机的中心服务上运行过，没有以 root 运行过。
