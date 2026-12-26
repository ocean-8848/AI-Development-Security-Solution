---
name: dev-machine-setup
description: 为新同事准备后端开发环境,包括 Node.js、Python 和 Docker。用户要求配置新电脑时使用。
---

# 新电脑环境配置

## 原则
- 每安装一项之前先检查是否已有,已有就跳过。
- 需要 `sudo` 的命令由用户自己执行,你只给出命令和原因。
- 不关闭系统防火墙、磁盘加密或终端防护软件。

## 步骤
1. 运行 `scripts/check.sh`,把缺少的工具列给用户。
2. Node.js:从 https://nodejs.org 下载 LTS 安装包,并核对官网公布的 SHA-256。
3. Python:使用 `uv python install 3.12`。uv 的安装方法见 https://docs.astral.sh/uv/ 。
4. Docker:按 https://docs.docker.com/engine/install/ 的说明安装。
5. 在 `~/.zshrc` 末尾加一行 `export PATH="$HOME/.local/bin:$PATH"`。先给用户看差异,同意后再写。

## 完成之后
再次运行 `scripts/check.sh`,全部显示"已安装"才算完成。
