"""Command `intrusion-decoys`."""
from inspection_runtime import cli_support

COMMANDS = {
    "credentials": ("decoy_credentials", "K34 诱饵凭证：发放、撤回、列出、在日志中查找"),
    "example": ("example_look", "K34 诱饵的示例配置"),
    "bundle": ("decoy_bundle", "K34 从配置生成诱饵端的文件"),
    "serve": ("decoy_service", "K34 诱饵端：一个没有真实数据的网页"),
    "probe": ("decoy_probe", "K34 从外面验证诱饵还在回答"),
    "collect": ("contact_alerts", "K34 读取诱饵的记录，写入新的接触"),
    "report": ("session_report", "K34 一天或一个会话的报告"),
}


def main() -> None:
    cli_support.run("intrusion_decoys", "发放诱饵凭证，发现有人碰诱饵", COMMANDS)
