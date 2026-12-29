"""Command `phishing-response`."""
from inspection_runtime import cli_support

COMMANDS = {
    "": ("mail_reports", "K21 钓鱼邮件分析、上报和演练"),
}


def main() -> None:
    cli_support.run("phishing_response", "分析可疑邮件、管理上报、生成钓鱼演练", COMMANDS)
