"""adss: one command for every component. Each component module adds its own subcommands."""
from __future__ import annotations

import argparse
import importlib
import sys

from .models import printable

# Each module has register(subparsers). They load when the command starts, so a broken one is found at once.
COMPONENTS = ["scan", "install", "gate", "approvals", "gateplug", "mcphub", "guard", "gwhooks", "contentpolicy", "hook", "evaluate",
              "assets", "people", "shadow", "modelgw", "intent", "insight", "rag", "dlp", "secretstore", "identity", "oidc", "sandbox", "egress", "credproxy", "verify",
              "deploy", "aivuln", "posture", "workflow", "runtime", "cloudenv", "admission", "modelfile", "registry", "gwaudit", "baseline", "codestd",
              "aiclient", "redteam", "prgate", "design", "proto", "auditai", "mraudit", "siem", "triage", "playbook", "decision", "label", "phish", "console"]


def main() -> None:
    p = argparse.ArgumentParser(prog="adss", description="ADSS 工具 MVP")
    sub = p.add_subparsers(dest="cmd", required=True)
    for m in COMPONENTS:
        importlib.import_module(f"adss.{m}").register(sub)

    argv, command = sys.argv[1:], []
    if "--" in argv:
        i = argv.index("--")
        argv, command = argv[:i], argv[i + 1:]
    a = p.parse_args(argv)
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
