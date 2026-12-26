"""K26, K29: how to repair each finding of the repository check."""
from __future__ import annotations

FIX = {
    "B000": "修正 YAML 语法", "B001": "写明版本号，最好再加 @sha256 摘要", "B002": "从镜像中删除密钥并更换它；构建时用 BuildKit secret，运行时由密钥库注入",
    "B003": "先下载固定版本，核对哈希，再执行", "B004": "用 .dockerignore 排除这些文件；已经发布的镜像中的凭证要更换", "B005": "去掉 trust_remote_code；只加载 safetensors，并只允许具体的来源",
    "B006": "加入非 root 的 USER；Kubernetes 设置 runAsNonRoot: true", "B010": "去掉 privileged，只加需要的能力", "B011": "去掉 host 命名空间，用端口映射或 Service",
    "B012": "去掉这些能力", "B013": "改用命名卷；需要容器 API 时用只开放必要接口的代理", "B014": "绑定 127.0.0.1 或内部网络，由带鉴权的网关对外", "B015": "把值移到密钥库或 Secret，更换已经提交的值",
    "B016": "去掉默认值，写成 ${变量:?必须设置}", "B017": "接入 internal 网络，或者加默认拒绝的出站 NetworkPolicy，只开放白名单", "B018": "出站规则只写需要的地址，并排除 169.254.0.0/16",
    "B020": "设置 automountServiceAccountToken: false", "B021": "设置 runtimeClassName，使用 gVisor 或 Kata", "B022": "设置 allowPrivilegeEscalation: false", "B023": "设置 CPU 和内存上限",
    "B024": "设置只读根文件系统，丢弃全部能力（ALL），再逐个加回需要的能力和可写目录", "B025": "打开鉴权，并更换曾经暴露的凭证", "B026": "配置访问密钥，从密钥库注入；同时只绑定内部网络", "B027": "换成随机口令，从密钥库注入", "B028": "人工检查这个清单创建的容器；引用了模板或运行时时，把它们一起检查",
    "G001": "改用 https", "G002": "确认上游经过批准；批准后用 --approve-upstream 写明域名", "G003": "从环境变量或密钥库读取，并更换这个密钥", "G004": "写明带日期或版本编号的模型", "G005": "设置随机的主密钥，用 os.environ/ 引用",
    "G006": "关闭正文日志，或者脱敏并设定保留期", "G007": "设置保留期", "G008": "设置 disable_env_credential_login: true，用 SSO 登录", "G009": "关闭 allow_client_side_credentials", "G010": "去掉 user_url_validation: false",
    "G011": "设置 turn_off_message_logging: true，或者使用内部的日志平台", "G012": "去掉透传接口，或者设置 auth: true", "G013": "改为出错时拒绝", "G014": "改为拦截", "G015": "设置 streaming_buffer_until_moderated: true",
    "G016": "设置 default_on: true", "G017": "改用 https", "G018": "增加 mode 为 post_call 的护栏", "G019": "在管理界面核对模型、护栏和 MCP Server。只关闭 store_model_in_db 不够：LiteLLM 仍然读取数据库中的 MCP Server 和搜索工具，数据库中保存过的 true 会让它继续打开", "G020": "隔离主机，更换全部密钥，升级到干净的版本", "G021": "升级", "G022": "写明版本号", "G023": "设置 LITELLM_SALT_KEY",
    "G024": "设置为 True，或者在反向代理上阻断", "G025": "修改初始口令，先初始化再开放网络", "G026": "设置随机的 SESSION_SECRET", "G027": "换成随机口令", "G028": "关闭调试模式", "G029": "加 --headless，或者设置 NODE_ENV=production；只绑定内部网络",
    "G033": "把 TRUSTED_CUSTOM_HOSTS 设为批准的上游", "G034": "把 mode 改为 strict", "G035": "加入认证策略，或者确认前面的代理已经认证", "G037": "安装 component-trust 再检查，或者由人逐个核对", "G038": "改用由网关认证的方式，例如 oauth2 或 bearer_token；本地 MCP Server 不使用 true_passthrough，不把 mcp_stdio_true_passthrough_key_sign_in 设为 false", "G039": "去掉 allow_all_keys，按密钥、团队或 access_groups 授权；或者设置 mcp_allow_all_keys_respects_mcp_scope: true，让有 MCP 范围的密钥只用范围内的 Server",
    "G040": "改为 FAIL_CLOSE", "G041": "给插件镜像加 @sha256 摘要", "G042": "打开两个方向的检查",
    "G043": "把阈值改为 high 或更严", "G044": "设置 failure_mode_allow: false", "G045": "为每条模型路由配置认证", "G046": "加入认证插件", "G047": "检查全部消息", "G048": "只列出需要的工具，不转发凭证，不关闭转义",
    "V001": "升级到写明的版本", "V005": "隔离主机，更换全部密钥，换成干净的版本"}
SECRET_FIX = "删除并更换这个密钥，改由密钥库注入"


def fix(rule: str) -> str:
    return SECRET_FIX if rule.startswith("SEC-") else FIX.get(rule, "按这条发现的说明修改")
