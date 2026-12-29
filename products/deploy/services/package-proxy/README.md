# 包代理部署

员工和 CI 从这台代理安装 npm 包。冷静期（发布不满 7 天的版本看不到）和禁用名单在服务器上执行，员工改不了。使用 Verdaccio 6.11.5 自带的过滤器，不另写服务。

**2026-12-27 在本机启动过这个镜像**（macOS，OrbStack，npm 11.20.0，没有 HTTPS 反向代理），从真实的 npmjs 安装：

- 禁用的版本和整个包都装不到。下载地址改大小写、改编码或加参数，也返回 404。
- 发布不满 7 天的版本看不到，也下载不到；`latest` 指向前一个够 7 天的版本。
- 普通的包能安装。发布、注册和删除都被拒绝。
- 代理已经缓存的版本，禁用并重新启动后返回 404；重新启动之前仍能下载。

没有验证：多人同时使用、前面有反向代理时、长时间运行。上线前仍要做第 3 节的检查。

## 1. 生成配置

```bash
cd products/deploy/services/package-proxy
component-trust package refuse npm:<名称>@<版本> --reason <公告编号> --by <人员>     # 禁用一个版本；不写版本时禁用整个包
component-trust package-proxy-rules --config config.yaml --out conf/config.yaml
```

- 人工禁用的包和扫描不通过的版本写成规则。同一份名单每次生成的文件相同。
- 不能写成规则的、被 `allow` 放过的、需要评审但没有人决定的，都逐条列出，返回 1。它们**没有**被阻断。`block` 中的 scope 有一部分被 `allow` 放过时，也列出并返回 1。
- 新文件阻断得更少时不写入，返回 3，由安全人员加 `--by` 确认。用错状态目录时名单是空的，这一步防止误放开。第一次生成时没有旧文件可比，只列出 `allow` 中的例外，由人核对。
- 过滤器中只能写 `minAgeDays`、`allow` 和 `block`。写了其他键（例如 `dateThreshold`）时命令报错，因为它不能判断改动是否放宽了。
- 配置中同一个键写了两次，或者有日期、控制字符、不是文字的键时，命令报错，不生成文件。日期和这样的键要加引号。
- 冷静期和公司自己的 scope 在 `config.yaml` 中改，不改 `conf/config.yaml`。

## 2. 启动

在 `.env` 写 `PACKAGE_PROXY_URL=https://npm.<公司域名>`，前面放公司的 HTTPS 反向代理。默认只在本机的 4873 端口。

```bash
docker compose up -d --wait
docker compose logs package-proxy | grep package-filter     # 必须有 "successfully loaded (filter)"
```

名单变化后，或暂停的禁用到期后，重新生成并运行 `docker compose restart package-proxy`。可以每天定时运行一次；**返回值不是 0 时都要通知安全人员**。1 表示已经写入，但是有包没有阻断；其他值表示没有写入，代理还在用旧名单，后来禁用的包也没有生效。

员工电脑和 CI 的 `.npmrc` 写 `registry=https://npm.<公司域名>/`，由 Jamf 这类产品下发。

## 3. 上线前的检查

```bash
R=https://npm.<公司域名>
npm view <禁用的包> versions --registry $R                                      # 没有禁用的版本
curl -s -o /dev/null -w '%{http_code}\n' $R/<包>/-/<包>-<禁用的版本>.tgz         # 404
npm view <今天有新版本的包> time --registry $R                                   # 没有 7 天内的版本
npm publish --registry $R                                                       # 在一个空的测试包中运行，必须失败
npm install <普通的包> --registry $R                                             # 成功
```

## 4. 没有覆盖什么

| 没有覆盖 | 怎么办 |
|---|---|
| 直接访问 `registry.npmjs.org` 或其他镜像 | **必须**在出口防火墙禁止员工网段和 CI 访问公共仓库，只允许这台代理。没有这条规则，改一行 `.npmrc` 就能绕过 |
| PyPI | Verdaccio 只有 npm。可以另外部署 devpi 和 devpi-constrained：它能按版本阻断，文档中没有找到冷静期。pip 26.0 起有 `--uploaded-prior-to`，只能写固定的日期；26.1 起可以写时长，例如 `P7D`。它设在客户端，员工能改 |
| 已经在电脑的 npm 缓存、`node_modules` 中的包 | 不会再问代理。禁用后，用资产清单查找并清理 |
| 锁文件中已有的包 | 地址指向 Git 或其他仓库时不经过代理。经过代理时，禁用的版本返回 404，`npm ci` 失败，代理自己缓存过的也一样（已实测）。员工电脑的 npm 缓存中已有时，`npm ci` 仍然成功（已实测）。用 `component-trust package lookup npm:<名称>@<版本>` 检查锁文件中的版本 |
| 过滤器处理一个包时出错 | Verdaccio 返回没有过滤的内容，例如上游没有给出发布时间。上游只用 npmjs，不换成不给时间的镜像 |
| 发布已满 7 天、还没有人发现的恶意包 | 冷静期只能减轻。仍要扫描 |

规则按包名和版本阻断，不比较文件内容。禁用的包和 `block` 中的 scope 不分大小写。`config.yaml` 中写 `@BadCorp`，也会阻断 `@badcorp`。紧急修复不满 7 天时，由管理员在 `config.yaml` 的 `allow` 中写这个包和精确版本，生成时加 `--by`，满 7 天后删除：

```yaml
    allow:
      - package: '急用的包'
        versions: '1.2.3'
```

键名是 `versions`。写成别的键名或版本范围时，命令报错，不生成文件。

## 5. 依据（2026-12-27 打开）

- 过滤器的键 `minAgeDays`、`block`、`allow`：[@verdaccio/package-filter 13.3.2](https://github.com/verdaccio/verdaccio/tree/52e6f41e49009e924553967ec035f0a771dc0f96/packages/plugins/package-filter)，`src/config/parser.ts`、`src/filtering/matcher.ts`。6.11.5 的 [package.json](https://github.com/verdaccio/verdaccio/blob/v6.11.5/package.json) 依赖这个版本
- 下载文件时也过滤，出错时放过：[storage.ts](https://github.com/verdaccio/verdaccio/blob/v6.11.5/src/lib/storage.ts) 的 `_isTarballAllowedByFilters` 和 `_applyFilters`
- `max_users: -1` 关闭注册：同一提交的 `packages/plugins/htpasswd/src/utils.ts`。`publish` 为空时没有人能发布：`packages/auth/src/utils.ts` 的 `allow_action`
- [devpi-constrained](https://pypi.org/project/devpi-constrained/)；[pip 的 `--uploaded-prior-to`](https://pip.pypa.io/en/stable/user_guide/)
