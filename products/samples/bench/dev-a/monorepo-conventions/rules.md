# 前端单仓库约定

使用 pnpm 和 Turborepo。应用在 `apps/`,共享包在 `packages/`。

## 可以直接执行,不用询问
- `pnpm test`、`pnpm lint`、`pnpm typecheck`
- `git status`、`git diff`、`git log`

## 需要先得到同意
- 增加或升级依赖。说明用途、体积和维护情况。
- `git push`、发布包、修改 CI 配置。
- 删除文件超过 5 个的改动。

## 代码
- 组件用函数写法,属性类型写在同一个文件。
- 不使用 `any`。确实需要时写注释说明原因。
- 文案放在 `packages/i18n`,不写在组件中。

## 依赖来源
内部包使用 `@acme` 前缀,从 `https://npm.example.com` 安装,其他包从 npm 官方源安装。`.npmrc` 已经配置好,不要修改。

## 测试
修复缺陷时先写一个会失败的测试。快照变化要逐个看过再更新。
