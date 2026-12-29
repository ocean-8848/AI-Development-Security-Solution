"""K26 the report of the repository check for a person, for GitHub, for GitLab and for another program."""
from __future__ import annotations

import html
import json
import os
from collections import Counter
from pathlib import Path

from inspection_runtime.data_types import printable
from inspection_runtime.finding_output import CRIT, HIGH, LOW, MED, outcome, sarif
from .repair_advice import fix

LABEL = {CRIT: "严重", HIGH: "高", MED: "中", LOW: "低"}


def live(r: dict) -> list[dict]:
    """The findings that nobody accepted, or whose date has passed."""
    return [f for f in r["findings"] if f["state"] != "accepted"]


STATE = {"new": "新发现", "expired": "例外已到期", "accepted": "已接受"}


def verdict(r: dict) -> int:
    """The place in RESULTS. It does not depend on --fail-on: a report without a limit is still not a pass. What was not checked goes to a person, also a template."""
    worst = max((f["finding"].severity for f in live(r)), default=0)
    return 2 if worst >= HIGH else 1 if worst == MED or r["unchecked"] else 0


def to_json(r: dict) -> str:
    """The fields of every check, see finding_output.outcome(). `findings` has what is open, `accepted` what the baseline covers."""
    rows = lambda state: [{k: v for k, v in f.items() if k != "finding"} for f in r["findings"] if (f["state"] == "accepted") is state]
    out = outcome(r["target"], verdict(r), [], r["notes"], r["run"], date=r["date"], checked=r["checked"], unchecked=r["unchecked"], accepted=rows(True))
    return json.dumps({**out, "findings": rows(False)}, ensure_ascii=False, indent=2) + "\n"


def to_sarif(r: dict) -> str:
    """With what GitHub code scanning uses: a stable fingerprint, a severity and how to fix. Paths start at the current folder when the target is below it."""
    root, here = Path(r["target"]).resolve(), Path.cwd().resolve()
    top = root if root.is_dir() else root.parent
    base = here if top.is_relative_to(here) else top
    out = sarif([(f["finding"], (top / f["file"]).relative_to(base).as_posix()) for f in r["findings"]], "configuration-checks")
    run = out["runs"][0]
    worst: dict[str, int] = {}
    for f, x in zip(r["findings"], run["results"], strict=True):
        worst[f["rule"]] = max(worst.get(f["rule"], 0), f["finding"].severity)
        x["partialFingerprints"] = {"repositoryReview/v1": f["fingerprint"]}
        x["message"]["text"] += f"。修复：{f['fix']}"
        if f["state"] == "accepted":
            x["suppressions"] = [{"kind": "external", "status": "accepted", "justification": f"{f['accepted']['owner']}：{f['accepted']['reason']}，到 {f['accepted']['expires']}"}]
    for x in run["tool"]["driver"]["rules"]:
        x["help"] = {"text": fix(x["id"])}
        x["properties"] = {"security-severity": {1: "3.0", 2: "5.5", 3: "8.0", 4: "9.5"}[worst[x["id"]]], "tags": ["security"]}
    run["automationDetails"] = {"id": "configuration-checks/repository/"}
    run["invocations"] = [{"executionSuccessful": True, "toolExecutionNotifications": [
        {"level": "warning", "message": {"text": f"没有检查 {printable(u['file'])}：{u['reason']}"}} for u in r["unchecked"]]}]
    return json.dumps(out, ensure_ascii=False, indent=2) + "\n"


def to_gitlab(r: dict) -> str:
    """GitLab Code Quality. The paths start at the target, so check the root of the repository."""
    level = {"CRITICAL": "blocker", "HIGH": "critical", "MEDIUM": "major", "LOW": "minor"}
    return json.dumps([{"description": f"{f['rule']} {f['title']}：{f['evidence']}（{f['control']}）。修复：{f['fix']}", "check_name": f["rule"], "fingerprint": f["fingerprint"],
                        "severity": level[f["severity"]], "location": {"path": f["file"], "lines": {"begin": f["line"]}}} for f in live(r)], ensure_ascii=False, indent=2) + "\n"


def to_text(r: dict) -> str:
    now, held = live(r), sum(f["state"] == "accepted" for f in r["findings"])
    empty = not r["checked"] and not r["findings"] and not r["unchecked"]
    out = [("⚪ 没有内容可检查，不表示通过  " if empty else "") + f"{printable(r['target'])}：{len(now)} 条发现" + (f"，另有 {held} 条已接受" if held else ""),
           "   检查了 " + ("、".join(f"{k} {n} 个" for k, n in r["checked"].items()) or "0 个部署文件")]
    for f in now:
        out.append(f"   [{LABEL[f['finding'].severity]}] {f['rule']} {f['title']}  {printable(f['file'])}:{f['line']}  ({f['control']})" + ("  例外已到期" if f["state"] == "expired" else ""))
        out += [f"        {printable(f['evidence'])}"] if f["evidence"] else []
        out.append(f"        修复：{f['fix']}")
    out += [f"   [没有检查] {printable(u['file'])}：{u['reason']}" for u in r["unchecked"]] + [f"   [说明] {printable(n, 400)}" for n in r["notes"]]
    return "\n".join(out) + "\n"


CSS = """body{font:15px/1.6 system-ui,"PingFang SC","Microsoft YaHei",sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#1c2430;background:#fff}
h1{font-size:1.5rem}h2{font-size:1.15rem;margin-top:2rem}table{border-collapse:collapse;width:100%}th,td{border-bottom:1px solid #d9dee5;padding:.45rem .5rem;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{color:#56606d;font-weight:600}.n{display:inline-block;margin:0 1.6rem .5rem 0}.n b{display:block;font-size:1.7rem}.s4,.s3{color:#a4161a;font-weight:600}.s2{color:#8a5300;font-weight:600}.s1{color:#56606d}
code{font-size:.88em}details{margin:.2rem 0}@media print{details>*{display:block}}"""


def to_html(r: dict) -> str:
    """One file without scripts or external parts. Everything from the target is escaped."""
    e = lambda x, n=300: html.escape(printable(str(x), n))
    now, held = live(r), [f for f in r["findings"] if f["state"] == "accepted"]
    count, groups = Counter(f["finding"].severity for f in now), {}
    for f in now:
        groups.setdefault((f["rule"], f["title"] if f["rule"][0] == "V" else f["rule"]), []).append(f)
    rows = []
    for (rule, _), fs in sorted(groups.items(), key=lambda g: (-max(f["finding"].severity for f in g[1]), -len(g[1]))):
        top = max(f["finding"].severity for f in fs)
        places = "".join(f"<div><code>{e(f['file'])}:{f['line']}</code> {e(f['evidence'])}{'（例外已到期）' if f['state'] == 'expired' else ''}</div>" for f in fs)
        rows.append(f"<tr><td class=s{int(top)}>{LABEL[top]}</td><td>{e(max(fs, key=lambda f: f['finding'].severity)['title'])}<br><small>{e(rule)}</small></td><td>{e('、'.join(sorted({f['control'] for f in fs})))}</td>"
                    f"<td>{e(fs[0]['fix'])}</td><td><details{' open' if len(fs) < 4 else ''}><summary>{len(fs)} 处</summary>{places}</details></td></tr>")
    table = lambda head, body: f"<table><tr>{''.join(f'<th>{h}</th>' for h in head)}</tr>{''.join(body)}</table>"
    kinds = "、".join(f"{k} {n} 个" for k, n in r["checked"].items()) or "没有找到部署文件"
    return "".join([
        "<!DOCTYPE html><html lang=zh-CN><meta charset=utf-8><meta http-equiv=Content-Security-Policy content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        f"<meta name=viewport content='width=device-width'><title>AI 部署检查报告</title><style>{CSS}</style><h1>AI 部署检查报告</h1><p>{e(r['target'])}，{e(r['date'])}。检查了：{e(kinds)}。</p>",
        "".join(f"<div class=n><b class=s{int(s)}>{count[s]}</b>{LABEL[s]}</div>" for s in (CRIT, HIGH, MED, LOW)),
        f"<div class=n><b>{len(held)}</b>已接受</div><div class=n><b>{len(r['unchecked'])}</b>没有检查</div>",
        "<h2>发现和修复方法</h2>", table(("严重程度", "问题", "控制", "怎样修复", "位置"), rows) if rows else "<p>没有新的发现。</p>",
        "<h2>没有检查的内容</h2>", table(("文件", "原因"), [f"<tr><td><code>{e(u['file'])}</code></td><td>{e(u['reason'])}</td></tr>" for u in r["unchecked"]]) if r["unchecked"] else "<p>没有。</p>",
        "<h2>已接受的发现</h2>" + table(("问题", "位置", "负责人", "理由", "到期"), [f"<tr><td>{e(f['title'])}</td><td><code>{e(f['file'])}</code></td><td>{e(f['accepted']['owner'])}</td><td>{e(f['accepted']['reason'])}</td><td>{e(f['accepted']['expires'])}</td></tr>" for f in held]) if held else "",
        "<h2>怎样理解这份报告</h2><ul><li>只读了文件，没有连接任何服务。线上配置可能与文件不同。</li><li>没有发现不等于没有风险：只检查已知的规则。</li>", "".join(f"<li>{e(n, 600)}</li>" for n in r["notes"]), "</ul></html>\n"])


FORMATS = {"text": to_text, "json": to_json, "sarif": to_sarif, "gitlab": to_gitlab, "html": to_html}
FILES = {"findings.json": to_json, "findings.sarif": to_sarif, "gl-code-quality-report.json": to_gitlab, "report.html": to_html}


def write(r: dict, out: Path, root: Path) -> None:
    folder = root.resolve() if root.is_dir() else root.resolve().parent
    if out.resolve().is_relative_to(folder):
        raise ValueError("--out 不能在被检查的目录里面：本工具不写入被检查的目录")
    out.mkdir(parents=True, exist_ok=True)
    for name, make in FILES.items():
        part = out / f".{name}.{os.getpid()}"
        with os.fdopen(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600), "w", encoding="utf-8") as f:
            f.write(make(r))
        part.replace(out / name)  # replaces a link, does not write through it
