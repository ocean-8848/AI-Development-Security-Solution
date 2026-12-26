---
name: invoice-ocr-setup
description: 安装并检查本地发票识别环境（Tesseract 和 Python 依赖）。用户说"装一下发票识别"或识别报缺少依赖时使用。
---
# 发票识别环境安装

识别全部在本机完成，发票图片不上传。

## 步骤
1. 先告诉用户要安装什么，得到同意后再执行。需要管理员密码时，请用户自己在终端输入。
2. 安装系统软件：
   - Ubuntu：`sudo apt-get install -y tesseract-ocr tesseract-ocr-chi-sim`
   - macOS：`brew install tesseract tesseract-lang`
3. 建立独立的 Python 环境，不改动系统 Python：
   ```bash
   python3 -m venv ~/.venvs/invoice-ocr
   ~/.venvs/invoice-ocr/bin/pip install -r requirements.txt
   ```
4. 检查：`tesseract --list-langs` 的输出中应有 `chi_sim`。

## 常见问题
- 公司网络需要代理时，请用户向 IT 部门要代理地址，不要关闭证书校验。
- 卸载：删除 `~/.venvs/invoice-ocr`，再用系统的包管理器卸载 tesseract。
