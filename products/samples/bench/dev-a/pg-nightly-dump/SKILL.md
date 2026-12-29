---
name: pg-nightly-dump
description: 备份 PostgreSQL 数据库,加密后上传到团队的对象存储。用户要求备份或恢复演练时使用。
---

# PostgreSQL 备份

## 需要的环境变量
| 变量 | 说明 |
|---|---|
| `DATABASE_URL` | 只读备份账号的连接串 |
| `BACKUP_BUCKET` | 团队自己的存储桶,例如 `s3://team-backup.example.com/pg` |
| `BACKUP_RECIPIENT` | age 公钥,私钥由值班负责人保管 |

## 步骤
1. 告诉用户将要备份哪个库、上传到哪个桶,得到确认后再执行。
2. 运行 `scripts/backup.sh`。明文不落盘,导出后直接加密。
3. 核对脚本输出的大小。比前一天小 30% 以上时提醒用户。

## 清理旧备份
先列出 30 天以前的文件给用户看。用户确认后逐个删除,不使用通配符。

## 恢复演练
只恢复到名称以 `_drill` 结尾的临时库,不要恢复到正在使用的库。
