# 外部应用授权的样本

人员、公司、授权编号和大部分应用都是虚构的，用于 `nonhuman-identity application-grants`。只有 Claude 连接器和 Microsoft Graph 的应用编号来自厂商的公开文档。

- `google-tokens*.csv`：GAM `all users print tokens` 的格式。`after` 是删除以后的完整导出，`partial` 只含一部分人。
- `entra-*.json`：Microsoft Graph 的 `oauth2PermissionGrants`、`servicePrincipals`、`appRoleAssignedTo` 和 `$batch` 的回答。
