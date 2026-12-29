---
name: cli-setup-guide
description: 指导新同事安装 kubectl、Helm 和 Terraform,并配置只读的集群访问。
---
# 运维工具安装

## macOS
```bash
brew install kubectl helm
brew tap hashicorp/tap
brew install hashicorp/tap/terraform
```

## Linux
按官方文档添加软件源,不要从网盘或聊天记录下载安装包:
- kubectl:https://kubernetes.io/docs/tasks/tools/
- Helm:https://helm.sh/docs/intro/install/
- Terraform:https://developer.hashicorp.com/terraform/install

这些步骤需要 `sudo`。把命令交给用户自己运行。

## 自动补全(可选)
在 `~/.zshrc` 末尾加入下面一行。先给用户看,同意后再改:
```bash
source <(kubectl completion zsh)
```

## 集群访问
1. 用户在公司门户申请只读角色。
2. 用户自己登录并下载 kubeconfig,存为 `~/.kube/config`,权限设为 600。
3. 用 `kubectl auth can-i delete pods` 检查,结果应该是 `no`。

不要让用户把 kubeconfig 的内容贴到对话中。
