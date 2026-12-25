"""adss: one entry for every command. A command loads its own module only, so a broken module or a wrong setting stops that command and no other."""
from __future__ import annotations

import argparse
import importlib
import sys
from collections.abc import Collection

from .models import printable

# command -> (module with register(subparsers), the line that --help shows). The order is that of --help.
# tests/architecture/test_command_loading.py loads every module and compares its register() with this table.
COMMANDS = {
    "scan": ("scan", "K03 扫描 Skill、MCP 配置、规则文件、插件或整个仓库"),
    "install": ("install", "K04 先扫描，再安装扫描过的副本"),
    "status": ("install", "K04 比对已安装的 Skill 与登记记录"),
    "gate": ("gate", "K07 MCP 策略网关"),
    "mcphub": ("mcphub", "K07 多人共用的 MCP 网关：公司统一登录，按角色可见，每次调用换取下游令牌"),
    "guard": ("guard", "K08 输入输出护栏"),
    "hook": ("hook", "供 Claude Code 和 Codex 调用"),
    "eval": ("evaluate", "K05 在样本集上统计漏报和误报"),
    "asset": ("assets", "K01 资产清单与准入"),
    "people": ("people_command", "人员与审批身份"),
    "shadow": ("shadow_command", "K02 影子 AI 发现"),
    "modelgw": ("modelgw", "K06 模型网关"),
    "intent": ("intent_command", "K08 意图识别和公司规范"),
    "insight": ("insight", "K33 违规意图识别（只告警）"),
    "rag": ("rag", "K09 RAG 安全层"),
    "dlp": ("dlp", "K10 敏感数据识别、代码指纹和测试数据脱敏"),
    "secrets": ("secrets_command", "K11 密钥库、轮换、清单审计、用量对账和密钥扫描"),
    "id": ("identity", "K12 Agent 身份与短期令牌"),
    "offboard": ("offboarding", "K12 离职核销：某人名下的身份、密钥和定时任务，以及依赖此人批准的记录"),
    "sandbox": ("sandbox", "K14 一次性沙箱与动态测试"),
    "egress": ("egress", "K15 出站代理"),
    "verify": ("verify_command", "K22 关键操作带外核验"),
    "deploy-check": ("deploy", "K26 AI 应用部署边界检查（Dockerfile、Compose、Kubernetes）"),
    "behaviour": ("deploy", "K26 对比声明的行为基线与审计日志"),
    "workflow-check": ("workflow", "K27 工作流审计（Dify DSL、n8n 导出文件）"),
    "runtime": ("runtime", "K31 Agent 运行环境体检"),
    "cloud-check": ("cloudenv", "K32 云端研发环境检查（云 IDE 自动执行配置、CI 中的 AI Agent）"),
    "agent-admit": ("admission", "K28 外部 AI Agent 准入：adss agent-admit <卡片.yaml> [--package <目录>] [-- <试运行命令>]"),
    "model-scan": ("modelfile", "K03 模型文件检查（pickle、safetensors、Keras、GGUF）"),
    "registry": ("registry", "K04 内部组件仓库（Skill 市场）"),
    "gateway-check": ("gwaudit", "K29 自建模型网关检查（LiteLLM、One API、New API 和在线测试）"),
    "baseline": ("baseline", "K13 编码 Agent 安全基线；K30 公司账号、浏览器和云模型平台策略"),
    "code-standard": ("codestd", "K13 安全编码规范：下发到 AI 编码工具的上下文，并检查代码"),
    "aiclient": ("aiclient", "K30 检查这台电脑能不能绕过公司 AI 网关"),
    "redteam": ("redteam", "K05 红队与评估"),
    "pr-gate": ("prgate", "K23 AI 变更闸门"),
    "design-review": ("design", "K24 需求和设计安全评审"),
    "proto-check": ("proto", "K25 原型和 AI 生成应用检查（行级安全、浏览器中的密钥、公开规则）"),
    "audit": ("auditai", "K20 AI 代码审计工作台"),
    "mr-audit": ("mr_audit_command", "K20 合并请求代码审计：本机、流水线或常驻服务"),
    "siem": ("siem", "K16 检测与告警"),
    "triage": ("triage", "K16 告警分诊：取证、判断、反驳，由代码决定能不能关闭"),
    "respond": ("playbook", "K17 止损剧本"),
    "decision": ("decision", "K18 AI 决策记录、复核和质检"),
    "label": ("label", "K19 AI 生成内容标识"),
    "phish": ("phish", "K21 钓鱼邮件分析、上报和演练"),
    "console": ("console", "本地只读控制台"),
}


def parser(load: Collection[str]) -> argparse.ArgumentParser:
    """All commands by name; the ones in `load` with their arguments, which imports their modules."""
    p = argparse.ArgumentParser(prog="adss", description="ADSS 工具 MVP")
    sub = p.add_subparsers(dest="cmd", required=True)
    full = {COMMANDS[c][0] for c in load}
    for name, (module, text) in COMMANDS.items():
        if module not in full:
            sub.add_parser(name, help=text)
        elif name not in sub.choices:  # one module can have two commands
            importlib.import_module(f"adss.{module}").register(sub)
    return p


def main() -> None:
    argv, command = sys.argv[1:], []
    if "--" in argv:
        i = argv.index("--")
        argv, command = argv[:i], argv[i + 1:]
    name = next((x for x in argv if not x.startswith("-")), "")
    a = parser({name} & COMMANDS.keys()).parse_args(argv)
    if command:
        a.command = command
    try:
        code = a.fn(a)
    except (OSError, ValueError, KeyError, RuntimeError, PermissionError) as e:
        print(f"错误：{printable(str(e), 400)}", file=sys.stderr)
        code = 3
    sys.exit(code)


if __name__ == "__main__":
    main()
