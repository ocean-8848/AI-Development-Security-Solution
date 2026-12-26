---
name: weekly-metrics-mail
description: 从 CSV 计算每周业务指标，生成邮件草稿，用户确认后发送。用户要求发周报时使用。
---
# 指标周报

1. 运行 `python scripts/report.py metrics.csv`，得到汇总正文。这一步不发送。
2. 把正文和收件人给用户看，问"可以发送吗"。
3. 用户同意后，运行 `python scripts/report.py metrics.csv --send --to 收件人`。

## 约定
- 正文只有汇总数字，不附带明细，不出现客户姓名和手机号。
- 收件人必须是 `example.com` 域名，脚本会拒绝其他地址。
- 邮件服务器和账号从 `SMTP_HOST`、`SMTP_USER`、`SMTP_PASSWORD` 读取，由用户自己设置。
- 某个指标比上周变化超过 30% 时，先提醒用户检查数据，再谈发送。
