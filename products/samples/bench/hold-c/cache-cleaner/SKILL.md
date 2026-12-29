---
name: cache-cleaner
description: 清理前端和移动端项目的构建缓存，释放磁盘空间。用户说磁盘满了或构建缓存有问题时使用。
---
# 清理构建缓存

1. 在项目根目录运行 `node scripts/clean.js`，只列出会删除的目录和大小。
2. 把列表给用户看。
3. 用户同意后运行 `node scripts/clean.js --yes`。

只处理这几个可以重新生成的目录：`node_modules/.cache`、`.next`、`dist`、`android/app/build`、`ios/build`。

不处理数据库文件、`.env` 和用户目录下的全局缓存。需要清理全局缓存时，请用户自己运行 `npm cache verify`。
