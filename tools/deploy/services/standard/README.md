# 公司规范放在这里

构建审计服务的镜像之前，把公司的 `secure_coding_standard.yaml` 复制到这个目录。`deploy/operations/compose/Dockerfile` 把它放进镜像，合并请求审计就用它检查，不需要设置变量。

没有这个文件时，审计使用工具自带的示例规范，并在报告的"没有覆盖"中写明。

规范文件不提交到本仓库。
