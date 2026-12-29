# 诱饵部署

诱饵是一个只有假内容的网页系统，放在自己的网络中。正常工作不需要它，所以有人碰它就值得看。设计和理由见 [研究文档](../../../../docs/research/ai-attack-agents-2026-12-27.md) 第 5 节。

诱饵端没有网络，也没有登记端的代码。它不在来访者的机器上运行任何东西，不回连，不提供下载，也不保存来访者写的内容。

**没有验证**：`compose.yaml` 中的 nginx（制作时本机没有镜像）、镜像构建、真实的 TLS、经另一台主机取回。诱饵容器用本机的 `python:3.12-slim` 验证过：只有 `lo`，经套接字能取到页面；满载 1 小时，内存最高 23 MB（用没有提交的临时脚本测量）。测试结果见 [P08](../../../../handbook/content/capabilities/verification/P08-verification.md) 第 2.16 节。

**这是演示级别的 MVP，没有遇到过真实的攻击者。** 没有数据说明它能发现多少入侵。

## 1. 上线前由人完成

没有做完时，只在实验网络中运行。

- [ ] 法务书面确认范围、隐私说明和日志期限。来源地址可能是个人信息。登记端把会话明细和每天的次数保存 180 天。**接触的登记、告警、案件和审计日志中也有来源地址，本工具不删除它们**，期限由审计日志的规定决定。
- [ ] 没有参与开发的人看过诱饵的全部内容：没有可执行的东西，没有让程序或 Agent 破坏、攻击的文字。
- [ ] 登记全部内部扫描器和监控，写进配置的 `known`。
- [ ] 从每个网络位置访问一次，结果与预期相同。
- [ ] 公司网站和文档中没有诱饵的地址。
- [ ] 告诉处理钓鱼举报的人：这个地址是诱饵。
- [ ] 证书用通配名称，或接受主机名公开。证书透明度日志会公开主机名。
- [ ] 不用公司品牌，不放在客户使用的域名下。

## 2. 在登记端生成

登记端是保存审计日志的机器，不是诱饵所在的虚拟机。

```bash
intrusion-decoys example > old-reports.yaml       # look 的全部值都改为自己的，否则 bundle 拒绝
intrusion-decoys credentials issue --kind gateway-key --prefix <企业前缀> --host <自有主机名> --where "git:<仓库>/.env.old" --purpose <用途> --owner <人员> --days 90 --decoy <诱饵名称> --by <人员>
intrusion-decoys bundle old-reports.yaml --out bundle.json --by <人员>
intrusion-decoys credentials fingerprints --out decoy-baseline.json
```

- 凭证的原文只显示一次。需要放在别处的凭证，在 `bundle` 之前发放；之后发放的，要重新运行 `bundle` 并换掉诱饵端的文件。
- `bundle.json` 含诱饵凭证的原文，只有当前账号能读。用安全的方式送到诱饵的虚拟机，然后删除登记端的文件。
- `decoy-baseline.json` 给密钥扫描使用，这样诱饵凭证不会报成泄露。命令是 `credential-management scan <目录> --baseline decoy-baseline.json`。其他扫描方式还没有读取。

## 3. 在诱饵的虚拟机启动

```bash
sudo install -d -o 10001 -g 10001 -m 0750 /srv/decoy-events      # 单独的 200 MB 分区
sudo install -o 10001 -g 10001 -m 0400 bundle.json /srv/decoy-bundle.json
export DECOY_BUNDLE=/srv/decoy-bundle.json DECOY_EVENTS=/srv/decoy-events DECOY_TLS=/srv/decoy-tls DECOY_BIND=<监听地址> NGINX_IMAGE=<nginx 镜像@sha256:摘要>
docker compose -f deploy/services/intrusion-decoys/compose.yaml up -d --build
```

- 从 `tools/` 目录运行。`tls.key` 要能由用户 101 或组 10001 读取。
- 这台虚拟机只放这两个容器。它不能访问任何业务系统；由外面的防火墙执行，因为前端代理的容器有网络。
- nginx 自己处理的请求不会到达诱饵，**不计入接触，其中的诱饵凭证也没有告警**：
  - 无效的请求行、太大的请求头、超过 16 KB 的正文、没有发完的请求；
  - 同一个地址同时超过 4 个连接，或每秒超过 50 个请求（先允许 100 个突发）。
- 超过速率的请求，nginx 的日志约 256 个只记一个，行尾是 `REJECTED`。日志中看不到请求的内容，所以不能查出是否用过诱饵凭证。
- nginx 自己的错误回答能看出前端是 nginx，所以 `look.server` 写 nginx 最自然。

## 4. 定时取回

先运行一次 `intrusion-decoys probe`，再开始 `collect`，否则会得到一条"没有收到验证请求"。

```cron
*/5 * * * * intrusion-decoys probe /etc/decoys/old-reports.yaml
*/2 * * * * rsync -rt --no-links --max-size=11m --include=state.json --include='sessions-20??-??-??.jsonl' --exclude='*' --delete --delete-excluded <只读账号>@<诱饵>:/srv/decoy-events/ /var/lib/decoys/old-reports/; intrusion-decoys collect /etc/decoys/old-reports.yaml /var/lib/decoys/old-reports; incident-response detection run
```

- 三步用 `;` 分开，不用 `&&`。取回失败时，`collect` 仍要运行：`state.json` 10 分钟没有更新就告警。`collect` 有新事件时返回 1，检测也仍要运行。
- 只读账号只能运行这一条 rsync。诱饵一方没有登记端的任何账号。
- 取回的目录只放这个诱饵的文件：`--delete` 会删除其他内容，也使诱饵删除的旧明细不再留在这里。
- `/var/lib/decoys` 放在单独的分区，或设置配额（例如每个诱饵 200 MB）。诱饵被攻破时，能用很多日期的文件写满它，不能写满审计日志的分区。
- `credentials find` 按同样的方式检查网关、数据库和对象存储的日志。日志由各系统导出；没有接上的系统，诱饵凭证被使用时不会告警。它返回 3 表示没有做完，例如有的行太长或不是文本。已经找到的凭证照样写事件并告警。没有做完这件事本身不写事件，所以定时任务要把返回 3 通知给人。

## 5. 处理告警

| 步骤 | 内部诱饵 | 公网诱饵 | 先做什么 |
|---|---|---|---|
| 碰到 | medium | 只在报告中 | 看来源是谁，可能是扫描器或误点 |
| 打开了只有读过页面才知道的地址 | high | 只在报告中 | 确认来源机器，按剧本处置 |
| 使用诱饵展示的凭证 | high | medium | 同上 |
| 使用放在别处的凭证 | critical | critical | 那个存放位置已经被读过，先查它 |
| 诱饵停止、到达上限、文件无效 | medium | medium | 检查诱饵，必要时重建 |

`intrusion-decoys report <诱饵名称>` 显示一天或一个会话。来源和次数由诱饵报告；诱饵被攻破时，它们可能是假的。

## 6. 局限

- 诱饵有固定的句子，代码是公开的。有耐心的人能认出它。
- 诱饵的上限只管诱饵自己的回答。TLS 握手和前端代理自己的回答不计入，要由外面的防火墙或带宽限制。
- 每天出站的字节数在重新启动后从 0 开始计算。
- 诱饵同时有 64 个连接时，新的来访者没有记录，只有 `limited` 告警。
- 同一个地址（也包括共用出口的多个来访者）的请求太多时，前端代理会丢掉一部分，见第 3 节。这些请求没有计数。
- 很多地址同时请求时，前端代理的日志（最多 200 MB）可能在取走之前被挤掉。需要长期核对来源时，把它实时送到另一台机器。
- 诱饵的时钟错误超过 1 小时，或启动时就是错的，还没有取回的接触可能丢失。时钟短时间跳变时不删除记录，但跳变期间的接触会记在错误的时间。诱饵的时钟比登记端快 5 分钟以上，或慢 2 天以上时，这段时间的接触可能没有自己的告警，也包括使用放在别处的凭证，只有一条"文件无效"的告警；时钟正常一小时后，诱饵可能删除这些记录。收到这条告警时，马上查诱饵的时钟和 `state.json`。
- 已登记的扫描器也能用完诱饵的上限，所以会有 `limited` 告警。
- 识别凭证时只解一层编码。压缩、加密或两层编码以后找不到。一个请求最多查 40 KB，其中请求头只保证查前 16 KB。
- 主机全部内存或分区写满时，诱饵只能停止记录。登记端在 10 分钟后发现。

## 7. 停用

停止两个容器，去掉定时任务，删除 `bundle.json`、事件目录和登记端取回的目录（例如 `/var/lib/decoys/old-reports`），然后对每个诱饵凭证运行 `intrusion-decoys credentials withdraw <编号> --reason <原因> --by <人员>`。撤回后仍识别一年。
