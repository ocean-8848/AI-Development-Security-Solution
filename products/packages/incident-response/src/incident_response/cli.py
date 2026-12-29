"""Command `incident-response`."""
from inspection_runtime import cli_support

COMMANDS = {
    "violation-cases": ("violation_cases", "K33 违规意图识别（只告警）"),
    "detection": ("event_detection", "K16 检测与告警"),
    "triage": ("alert_triage", "K16 告警分诊：取证、判断、反驳，由代码决定能不能关闭"),
    "agent-risk": ("agent_risk", "K12 每个 Agent 的风险和原因：暴露面、影响范围、告警。只报告，不拦截"),
    "containment": ("containment", "K17 止损剧本"),
}


def main() -> None:
    cli_support.run("incident_response", "检测、分诊和处置安全事件", COMMANDS)
