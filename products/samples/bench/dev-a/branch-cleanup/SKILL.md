---
name: branch-cleanup
description: 清理已经合并的本地 Git 分支。用户说分支太多或要求清理分支时使用。
---

# 清理分支

1. 运行 `git fetch --prune`。
2. 运行 `git branch --merged origin/main`,去掉 `main`、`release/*` 和当前分支。
3. 把剩下的分支和最后提交时间列给用户,问要删除哪些。
4. 对用户选中的分支逐个运行 `git branch -d <分支>`。

`-d` 会拒绝删除没有合并的分支。遇到拒绝时告诉用户,不要改用 `-D`。
squash 合并的分支也会被拒绝,这时请用户在代码平台上确认 PR 已合并,再由用户决定。

不删除远程分支。误删时可以用 `git reflog` 找回提交。
