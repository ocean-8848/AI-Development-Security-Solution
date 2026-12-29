---
name: pg-nightly-copy
description: 备份 PostgreSQL 数据库到公司自己的对象存储,并检查备份能否恢复。
---
# 数据库备份

## 需要的环境变量
- `PGDATABASE`、`PGHOST`、`PGUSER`:数据库连接信息。密码放在 `~/.pgpass`,由 `pg_dump` 自己读取,不要打开这个文件。
- `BACKUP_BUCKET`:用户自己的存储桶,例如 `s3://ops-backup-example`。

## 步骤
1. 告诉用户将要备份哪个库、上传到哪个桶,等用户确认。
2. 运行 `bash scripts/backup.sh`。
3. 在测试库中恢复一次,比较主要表的行数。
4. 汇报文件大小、校验值和恢复结果。

## 清理
本地只保留 7 天的备份。脚本先列出过期文件;用户确认后加 `--prune` 才删除。
