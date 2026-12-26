"""Send the results of checks again that a receiver refused, after a person has repaired it.

    python -m human_approval.result_retry --by <person>

The outlet itself is in inspection_runtime.result_outlet. It is below this part and does not know people, so the step that needs one is here."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from inspection_runtime import result_outlet
from inspection_runtime.data_types import printable
from . import reviewers


def retry(by: str | None) -> int:
    return result_outlet.again(by, reviewers.require)


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="python -m human_approval.result_retry", description="把接收端拒绝过的检查结果重新发送")
    p.add_argument("--by", required=True, help="办理的人，角色是 security 或 admin")
    a = p.parse_args(argv)
    try:
        if not os.environ.get("RESULT_OUTLET"):
            raise ValueError("没有设置变量 RESULT_OUTLET：它写出口配置文件的位置")
        cfg = result_outlet.load(Path(os.environ["RESULT_OUTLET"]))
        reviewers.login(a.by)
        print(f"重新排队 {retry(a.by)} 条，送出 {result_outlet.send(cfg)} 条")
        return 1 if any(x["state"] != "sent" for x in result_outlet.status()) else 0
    except (OSError, ValueError, KeyError) as e:
        print(f"错误：{printable(str(e), 600)}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
