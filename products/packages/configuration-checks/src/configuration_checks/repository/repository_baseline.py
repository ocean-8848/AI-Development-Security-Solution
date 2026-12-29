"""K26 the findings of the repository check that somebody accepted: each with an owner, a reason and a last day."""
from __future__ import annotations

from datetime import date, timedelta
from pathlib import Path

import yaml

from inspection_runtime.finding_output import yaml_docs
from inspection_runtime.state_store import today
from configuration_checks.untrusted_files import read_text

MAX_DAYS = 366


def read(p: Path) -> list[dict]:
    docs = yaml_docs(read_text(p))
    items = docs[0].get("findings") if len(docs) == 1 and docs[0].get("version") == 1 else None
    if not isinstance(items, list):
        raise ValueError(f"基线文件无效：{p}。用 --format baseline 重新生成")
    for n, x in enumerate(items, 1):
        try:
            x["expires"] = date.fromisoformat(str(x["expires"]))
            ok = all(isinstance(x[k], str) and x[k].strip() for k in ("fingerprint", "owner", "reason"))
        except (KeyError, TypeError, ValueError):
            ok = False
        if not ok:
            raise ValueError(f"基线第 {n} 条无效：需要 fingerprint、owner、reason 和 expires（年-月-日）")
        if x["expires"] > today() + timedelta(days=MAX_DAYS):
            raise ValueError(f"基线第 {n} 条的到期日超过 {MAX_DAYS} 天")
    return items


def apply(r: dict, items: list[dict], now: date | None = None) -> None:
    now, by = now or today(), {x["fingerprint"]: x for x in items}
    for f in r["findings"]:
        if x := by.pop(f["fingerprint"], None):
            f["state"] = "accepted" if x["expires"] >= now else "expired"
            f["accepted"] = {"owner": x["owner"], "reason": x["reason"], "expires": str(x["expires"])}
    if by:
        r["notes"].append(f"基线中有 {len(by)} 条不再出现，可以删除：{'、'.join(sorted(by)[:10])}")


def create(r: dict, owner: str, reason: str, expires: str) -> str:
    until = date.fromisoformat(expires)
    if not (owner and reason and today() <= until <= today() + timedelta(days=MAX_DAYS)):
        raise ValueError(f"--format baseline 需要 --owner、--reason 和 {MAX_DAYS} 天之内的 --expires")
    old = {"owner": owner, "reason": reason, "expires": expires}
    items = [{"fingerprint": f["fingerprint"], "rule": f["rule"], "file": f["file"], "title": f["title"], **(f["accepted"] if f["state"] == "accepted" else old)} for f in r["findings"]]
    return "# configuration-checks repository 的基线。每条都要有负责人、理由和到期日；到期后重新报告。改动由安全负责人评审。\n" + yaml.safe_dump({"version": 1, "findings": items}, allow_unicode=True, sort_keys=False, width=1000)
