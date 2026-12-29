"""Send the results of checks again that a receiver refused, after a person has repaired it.

    python -m human_approval.result_retry --by <person>
    python -m human_approval.result_retry --task-identity <file>     a job, see task_identity.py

The outlet itself is in inspection_runtime.result_outlet. It is below this part and does not know people, so the step that needs one is here."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from inspection_runtime import result_outlet
from inspection_runtime.data_types import printable
from . import reviewers, task_identity


class _PersonOrJob:
    """What the outlet asks: a person who logged in, or the job that an admin allowed this step."""

    @staticmethod
    def require(by: str | None, what: str, *roles: str) -> dict:
        return reviewers.require(by, what, *roles, job=task_identity.running(task_identity.RETRY))


def retry(by: str | None) -> int:
    return result_outlet.again(by, _PersonOrJob)


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="python -m human_approval.result_retry", description="把接收端拒绝过的检查结果重新发送")
    who = p.add_mutually_exclusive_group(required=True)
    who.add_argument("--by", help="办理的人，角色是 security 或 admin")
    who.add_argument("--task-identity", type=Path, metavar="FILE", help="定时任务的凭证文件，由 reviewer-directory task-identity issue … 签发")
    a = p.parse_args(argv)
    try:
        if not os.environ.get("RESULT_OUTLET"):
            raise ValueError("没有设置变量 RESULT_OUTLET：它写出口配置文件的位置")
        cfg = result_outlet.load(Path(os.environ["RESULT_OUTLET"]))
        who = task_identity.use(a.task_identity, task_identity.RETRY, argv) if a.task_identity else reviewers.login(a.by)["id"]
        print(f"重新排队 {retry(who)} 条，送出 {result_outlet.send(cfg)} 条")
        return 1 if any(x["state"] != "sent" for x in result_outlet.status()) else 0
    except (OSError, ValueError, KeyError) as e:
        print(f"错误：{printable(str(e), 600)}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
