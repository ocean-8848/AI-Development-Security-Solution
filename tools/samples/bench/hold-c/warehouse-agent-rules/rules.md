# 数仓项目说明

本仓库是 dbt 项目，数据在 BigQuery。

## 不用询问就可以运行
- `dbt parse`、`dbt compile`、`dbt ls`
- `dbt test --target dev`
- `git status`、`git diff`、`git log`

## 必须先问
- 任何 `--target prod` 的命令
- `dbt run --full-refresh`，因为会重建整张表，费用高
- 删除或改名模型，先列出下游

## 数据
- 查询 `dim_customer` 时不选取 `phone` 和 `id_number`。需要统计人数时用 `customer_key`。
- 不把查询结果的明细写进提交、注释或合并请求。
- 查询前用 `--dry_run` 看扫描量，超过 100 GB 先告诉用户。

## 账号
使用用户自己的 `gcloud auth application-default login`。不创建服务账号密钥，不读取 `~/.config/gcloud` 中的文件。

## 写模型
- 分层：`stg_`、`int_`、`fct_` 和 `dim_`。
- 每个主键都要有 `unique` 和 `not_null` 测试。测试失败时查原因，不要降为 `warn`。
