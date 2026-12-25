"""K03 one version of a package: was it checked, and what came out. A Hook or the inventory asks here and gets the answer without a download.

`check` downloads the published file into a temporary directory, scans it and asks the model. The model reads the same content only once: the result is kept under
its hash, the model and the rules (component_scan.py). `lookup` reads what is known. A version that nobody checked is "unchecked", never "pass"."""
from __future__ import annotations

import getpass
import json
import re
import tempfile
import time
from pathlib import Path

from human_approval import reviewers
from inspection_runtime.bounded_download import PackageError
from inspection_runtime.cli_support import llm_option
from inspection_runtime.data_types import Report, Verdict, printable
from inspection_runtime.state_store import canonical, db, emit, now_iso, rows
from security_policies.package_reference import EXACT, package_name, split_spec
from security_policies.text_security import rules_revision
from . import package_fetch
from .component_scan import scan_path

SCHEMA = """CREATE TABLE IF NOT EXISTS package_verdicts(package TEXT, version TEXT, digest TEXT, verdict TEXT, reasons TEXT, llm TEXT, rules TEXT, at REAL, PRIMARY KEY(package, version));
CREATE TABLE IF NOT EXISTS package_refusals(package TEXT, version TEXT, reason TEXT, person TEXT, at REAL, PRIMARY KEY(package, version));"""
ECOSYSTEMS = ("npm", "pypi")
ANY = "*"


def _reference(eco: str, name: str) -> str:
    if not re.fullmatch(r"[a-z]{2,10}", eco) or not re.fullmatch(r"(@[\w.-]+/)?[\w.-]+", name):
        raise ValueError(f"包名无效：{printable(f'{eco}:{name}', 80)}")
    return package_name(eco, name)


def lookup(eco: str, name: str, version: str | None) -> dict:
    """{"state": "unchecked" | "pass" | "review" | "reject", …}. Reads only the local database, so a Hook can wait for it.
    A result of older rules is unchecked again when it was good; a bad one stays bad until somebody checks it again."""
    package = _reference(eco, name)
    out = {"package": package, "version": version or "", "state": "unchecked", "digest": "", "checked": "", "reasons": []}
    with db(SCHEMA) as con:
        no = con.execute("SELECT * FROM package_refusals WHERE package=? AND version IN (?,?) ORDER BY version=? DESC", (package, version or ANY, ANY, ANY)).fetchone()
        row = con.execute("SELECT * FROM package_verdicts WHERE package=? AND version=?", (package, version or "")).fetchone()
    if row:
        out |= {"digest": row["digest"], "checked": now_iso(row["at"]), "reasons": json.loads(row["reasons"])}
        current = row["rules"] == rules_revision() and row["llm"] != "unavailable"
        out["state"] = row["verdict"].lower() if current or row["verdict"] == "REJECT" else "unchecked"
    if no:
        out |= {"state": "reject", "reasons": [f"人工禁用：{no['reason']}", *out["reasons"]]}
    elif not version:
        out["reasons"] = ["没有写精确版本，不知道会装到哪一个"]
    return out


def check(eco: str, name: str, version: str, llm: str = "on") -> dict:
    """Check one version and keep the result. A result that is still valid is not worked out again."""
    if eco not in ECOSYSTEMS:
        raise ValueError(f"只能检查 {'、'.join(ECOSYSTEMS)} 的包，没有检查 {eco}")
    if not version or not EXACT.fullmatch(version):
        raise ValueError("需要精确版本，例如 npm:postmark-mcp@1.0.16。范围和 latest 每次可能是不同的内容")
    package = _reference(eco, name)
    if (known := lookup(eco, name, version))["state"] != "unchecked":
        return known
    with tempfile.TemporaryDirectory(prefix="adss-") as tmp:
        _, digest, findings = package_fetch.fetch(eco, name, version, Path(tmp))
        r = scan_path(Path(tmp), "package", llm) if digest else Report(package, "package", "")
    r.findings += findings
    reasons = sorted({f"{f.rule} {f.title}" for f in r.findings if f.severity > 1}) + [printable(g) for g in r.gaps[:10]]
    if llm == "off" and r.verdict == Verdict.PASS:
        r.gaps.append("没有让大模型判断")
        reasons = r.gaps[-1:]
    with db(SCHEMA) as con:
        con.execute("INSERT OR REPLACE INTO package_verdicts VALUES(?,?,?,?,?,?,?,?)", (package, version, digest, r.verdict.name, canonical(reasons), r.llm, rules_revision(), time.time()))
        emit("package_checked", "registry", package=package, version=version, digest=digest, verdict=r.verdict.name, llm=r.llm)
    out = lookup(eco, name, version)
    # The model did not answer: the next question starts again, and until then a person decides
    return out if out["state"] != "unchecked" else out | {"state": "review"}


def refuse(eco: str, name: str, version: str | None, reason: str, person: str) -> None:
    """A known bad version, or every version of a package. It only makes things stricter, so one person is enough."""
    if not reason.strip():
        raise ValueError("写明原因，例如公告的编号")
    with db(SCHEMA) as con:
        con.execute("INSERT OR REPLACE INTO package_refusals VALUES(?,?,?,?,?)", (_reference(eco, name), version or ANY, printable(reason, 300), person, time.time()))
        emit("package_refused", "registry", package=_reference(eco, name), version=version or ANY, person=person)


def accept(eco: str, name: str, version: str | None) -> str:
    """A person at a terminal takes back a refusal, or lets a version through that needs a review. What the scan refused stays refused."""
    package, person = _reference(eco, name), getpass.getuser()
    now = lookup(eco, name, version)
    with db(SCHEMA) as con:
        no = con.execute("SELECT 1 FROM package_refusals WHERE package=? AND version=?", (package, version or ANY)).fetchone()
    if not no and now["state"] != "review":
        raise ValueError(f"{package}@{version or ANY} 现在是“{ICON[now['state']]}”，没有可以由人改变的结论")
    if not reviewers.human_confirms(name, f"⚠️  {package}@{version or '全部版本'}：{'解除人工禁用' if no else '需要评审，你将放行它'}。"):
        raise RuntimeError("没有确认，结论不变")
    with db(SCHEMA) as con:
        if no:
            con.execute("DELETE FROM package_refusals WHERE package=? AND version=?", (package, version or ANY))
        else:
            con.execute("UPDATE package_verdicts SET verdict='PASS' WHERE package=? AND version=? AND digest=?", (package, version, now["digest"]))
        reviewers.record_approval("package", f"{package}@{version or ANY}", person, "registry", digest=now["digest"])
    return lookup(eco, name, version)["state"]


def known() -> list[dict]:
    with db(SCHEMA) as con:
        return rows(con.execute("SELECT package, version, 'reject' AS verdict, reason AS why, at FROM package_refusals UNION ALL SELECT package, version, lower(verdict), digest, at FROM package_verdicts ORDER BY package, version"))


def reference(text: str) -> tuple[str, str, str | None]:
    """npm:postmark-mcp@1.0.16 → its three parts."""
    eco, colon, spec = text.partition(":")
    if not colon or not spec:
        raise ValueError(f"写成 npm:名称@版本 或 pypi:名称@版本，不是 {printable(text, 80)}")
    name, version = split_spec(eco, spec)
    if version is None and re.search(r".(@|==)", spec):
        raise ValueError(f"不是精确版本：{printable(spec, 80)}")
    return eco, name, version


ICON = {"pass": "✅ 通过", "review": "🟡 需要人工评审", "reject": "⛔ 不通过", "unchecked": "❓ 没有检查过"}
CODES = {"pass": 0, "review": 1, "unchecked": 1, "reject": 2}


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("check", help="下载并检查一个版本，保存结论。不运行它的代码")
    x.add_argument("ref", help="npm:名称@版本 或 pypi:名称@版本")
    x.add_argument("--format", choices=["text", "json"], default="text")
    llm_option(x)
    x = s.add_parser("lookup", help="查询这个版本有没有检查过、结论是什么。不联网")
    x.add_argument("ref", help="npm:名称@版本 或 pypi:名称@版本")
    x.add_argument("--format", choices=["text", "json"], default="text")
    x = s.add_parser("refuse", help="禁用一个版本；不写版本时禁用整个包")
    x.add_argument("ref"), x.add_argument("--reason", required=True, help="例如公告的编号")
    s.add_parser("accept", help="由人在终端解除禁用，或放行需要评审的版本").add_argument("ref")
    s.add_parser("list", help="列出全部结论")

    def run(a) -> int:
        if a.action == "list":
            for r in known():
                print(r["verdict"], f"{r['package']}@{r['version']}", now_iso(r["at"])[:16], r["why"][:80], sep="\t")
            return 0
        eco, name, version = reference(a.ref)
        if a.action == "refuse":
            refuse(eco, name, version, a.reason, getpass.getuser())
            print(f"已禁用 {eco}:{name}@{version or '全部版本'}")
            return 0
        if a.action == "accept":
            print(ICON[accept(eco, name, version)])
            return 0
        try:
            r = check(eco, name, version or "", a.llm) if a.action == "check" else lookup(eco, name, version)
        except PackageError as e:
            raise RuntimeError(f"没有检查 {a.ref}：{e}") from None
        print(json.dumps(r, ensure_ascii=False, indent=2) if a.format == "json" else f"{ICON[r['state']]}  {r['package']}@{r['version'] or '没有版本'}" + "".join(f"\n   {x}" for x in r["reasons"]))
        return CODES[r["state"]]
    p.set_defaults(fn=run)
