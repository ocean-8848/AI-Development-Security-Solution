"""K31 which settings of openclaw.json the check of a personal agent knows. The list is openclaw_settings.yaml; a pass promises nothing about any other setting."""
from __future__ import annotations

import json
import re
from functools import cache
from pathlib import Path

from inspection_runtime import config_files

SETTINGS = Path(__file__).parents[1] / "resources/openclaw_settings.yaml"


@cache
def known(part: str = "settings") -> dict:
    """Without the limits for files of others: this file is ours, and it says with an alias to itself that a room can hold rooms. listed() visits a repeated part once, and
    not_judged() goes only as deep as the file that is checked."""
    return config_files.documents(SETTINGS.read_text("utf-8"), bounded=False)[0][part]


@cache
def listed() -> tuple[dict[str, list | None], list[str], list[str]]:
    """The judged settings with the values that need no person (None: a rule decides), the settings that somebody read and that are not judged, and the places that repeat others."""
    judged, passed_over, same, seen = {}, [], [], {}

    def walk(k: object, where: str) -> None:
        if isinstance(k, str):
            return judged.update({where: None}) if k == "judged" else passed_over.append(where)
        if id(k) in seen:  # a part that YAML repeats, such as the tools of one agent. A setting counts once
            return same.append(f"{where}：同 {seen[id(k)]}")
        seen[id(k)] = where
        if isinstance(k, list):
            return judged.update({where: k})
        for name, below in k.items():
            at = f"{where}." if where else ""
            if name not in ("_", "_judged"):
                walk(below, at + name)
            elif id(below) not in seen:
                seen[id(below)] = where
                judged.update({at + n: None for n in below}) if name == "_judged" else passed_over.extend(at + n for n in below)
            elif name == "_judged":
                same.append(f"{where}：同 {seen[id(below)]}")

    walk(known(), "")
    return judged, passed_over, same


def _pattern(p: str, name: str) -> bool:
    first, last = p.split("*")
    return len(name) >= len(p) - 1 and name.startswith(first) and name.endswith(last)


def not_judged(s, d: dict) -> tuple[list[str], list[str]]:
    """What is in the file and was not judged: the settings that the list does not have, or has with other values, and those that somebody read and passed over."""
    unknown, passed_over = [], {}

    def walk(v: object, k: object, where: str, pattern: str) -> None:
        s.step()
        if v is None or k == "judged" or isinstance(k, list) and v in k:
            return
        if k == "any":
            passed_over[pattern] = None
        elif not isinstance(k, dict) or not isinstance(v, (dict, list)):
            unknown.append(where)
        else:
            for name, x in v.items() if isinstance(v, dict) else (("*", x) for x in v):
                key, below = name, "judged" if name in k.get("_judged", ()) else "any" if name in k.get("_", ()) else k.get(name) if name not in ("_", "_judged") else None
                if below is None:
                    key, below = next(((p, b) for p, b in k.items() if "*" in p and _pattern(p, name)), (name, None))
                # A name that is not in the list can be a credential in the wrong place. The names of settings are letters only
                shown = name if name == key != "*" and below is not None or re.fullmatch(r"[A-Za-z]{1,60}|\*", name) else "（名称没有显示）"
                walk(x, below, f"{where}.{shown}" if where else shown, f"{pattern}.{key}" if pattern else key)

    walk(d, known(), "", "")
    return unknown, list(passed_over)


def not_written(s, d: dict) -> list[str]:
    """The settings that are absent and whose default opens something, with the value to write."""
    out = []
    for path, value in known("write").items():
        v = d
        for name in path.split("."):
            v = v.get(name) if isinstance(v, dict) else v  # something that is no setting was already reported
        if v is None:
            out.append(f"{path}={json.dumps(value).strip(chr(34))}")
    return out + s.not_written


def show() -> int:
    judged, passed_over, same = listed()
    print(f"personal-agent check-config 判断 {len(judged)} 项设置。没有列在这里的设置，它没有判断。\n")
    for name, values in judged.items():
        print(f"  {name}  " + ("由规则判断" if values is None else "不需要人看的值：" + "、".join(json.dumps(v) for v in values)))
    print("\ntools 的 profile、allow、alsoAllow 和 deny 只判断工具 exec 能不能使用。放行其他工具，例如 gateway、nodes 和 cron，不会报告。")
    print("模型的名称没有判断。旧写法 claude-cli/… 会改用另一个程序，tools.exec 管不到它自己的命令。")
    print("\n这些位置的设置与上面相同：")
    print("\n".join(f"  {x}" for x in same))
    print(f"\n另外 {len(passed_over)} 项读过说明，与这五类无关或者只会收紧，不判断。出现在文件中时，检查结果会列出它们：")
    print("\n".join(f"  {x}" for x in passed_over))
    return 0
