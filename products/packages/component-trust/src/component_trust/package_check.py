"""K03 the content of one version of a package: was it checked, and what came out. A Hook or the inventory asks here and gets the answer without a download.

`check` downloads the published file into a temporary directory, scans it and asks the model. The model reads the same content only once: the result is kept under
its hash, the model and the rules (component_scan.py). `lookup` reads what is known.

A good result belongs to one content from one source and not to a name: the same version can be published again, or come from a mirror, with other files in it. So without the digest of the
file that is about to be installed the answer is "unchecked", never "pass". A bad result holds for the name and version, whatever the content is."""
from __future__ import annotations

import json
import re
import tempfile
import time
from pathlib import Path

from human_approval import reviewers
from inspection_runtime.bounded_download import PackageError
from inspection_runtime.cli_support import llm_option
from inspection_runtime.data_types import Report, printable
from inspection_runtime.state_store import canonical, db, emit, now_iso, rows
from security_policies.package_reference import exact, package_name, split_spec
from . import imported_verdicts, package_fetch
from .component_scan import revision, scan_path, shared_digest, unfinished

SCHEMA = """CREATE TABLE IF NOT EXISTS package_verdicts(package TEXT, version TEXT, digest TEXT, verdict TEXT, reasons TEXT, llm TEXT, rules TEXT, at REAL, PRIMARY KEY(package, version));
CREATE TABLE IF NOT EXISTS package_refusals(package TEXT, version TEXT, reason TEXT, person TEXT, at REAL, PRIMARY KEY(package, version));
CREATE TABLE IF NOT EXISTS package_content_verdicts(package TEXT, version TEXT, digest TEXT, source TEXT, verdict TEXT, reasons TEXT, llm TEXT, rules TEXT, at REAL, PRIMARY KEY(package, version, digest, source));
CREATE TABLE IF NOT EXISTS package_unpacked_contents(digest TEXT, content TEXT, PRIMARY KEY(digest, content));
CREATE TABLE IF NOT EXISTS package_acceptances(package TEXT, version TEXT, digest TEXT, person TEXT, until REAL, at REAL, PRIMARY KEY(package, version, digest));
INSERT OR IGNORE INTO package_content_verdicts SELECT CASE WHEN package LIKE 'npm:%' THEN lower(package) ELSE package END, version, digest,
 CASE WHEN package LIKE 'npm:%' THEN 'https://registry.npmjs.org' ELSE 'https://pypi.org' END,
 CASE WHEN verdict='PASS' AND reasons<>'[]' THEN 'REVIEW' ELSE verdict END, reasons, llm, rules, at FROM package_verdicts;
UPDATE OR REPLACE package_refusals SET package=lower(package) WHERE package LIKE 'npm:%' AND package<>lower(package)"""  # package_verdicts: written by the version before, one result for each name and version. A PASS with reasons was a person's yes without an end
# package_unpacked_contents: the digest of a package file, and that of the files in it. PyPI has several files for one version, and more can come later, so one digest can have several contents
ECOSYSTEMS = ("npm", "pypi")
ANY = "*"
ROLES = ("security", "admin")
ACCEPT_DAYS = 90  # the longest time. After it somebody has to look again
DIGEST = re.compile(r"[0-9a-f]{64}")


def _reference(eco: str, name: str) -> str:
    if not re.fullmatch(r"[a-z]{2,10}", eco) or not re.fullmatch(r"(@[\w.-]+/)?[\w.-]+", name):
        raise ValueError(f"包名无效：{printable(f'{eco}:{name}', 80)}")
    return package_name(eco, name)


def lookup(eco: str, name: str, version: str | None, digest: str = "", source: str = "") -> dict:
    """{"state": "unchecked" | "pass" | "review" | "reject", …}. Reads only the local database, so a Hook can wait for it.
    `digest`: SHA-256 of the file that is about to be installed. Without it the answer is never "pass". `source`: the registry that it comes from, when the caller knows it.
    A result of older rules is unchecked again when it was good; a bad one stays bad until somebody checks it again.
    A verdict of another computer (imported_verdicts.py) can only make the answer stricter, and the first reason names whose it is."""
    out = _own(eco, name, version, digest, source)
    contents = _contents(digest)
    others = imported_verdicts.about_package(out["package"], out["version"], [digest, *contents])
    if out["state"] == "pass" and not contents and imported_verdicts.warn_of_contents():
        # a result of the version before: whether it is one of the contents that others warn of, nobody can say
        out |= {"state": "unchecked", "reasons": ["以前的检查没有记下解包后的内容，不能和导入的结论比较。用 package check 重新检查", *out["reasons"]]}
    if not others:
        return out
    worst, text = others[0]["verdict"], imported_verdicts.says(others[0])
    if worst == "REJECT":
        return out | {"state": "reject", "reasons": [text, *out["reasons"]]}
    if worst == "REVIEW" and out["state"] in ("pass", "unchecked") and not _accepted(out["package"], version, digest):
        return out | {"state": "review", "reasons": [text, *out["reasons"]]}
    return out | {"reasons": [*out["reasons"], f"{text}。本机没有检查过，不算通过"]} if out["state"] == "unchecked" else out


def _own(eco: str, name: str, version: str | None, digest: str = "", source: str = "") -> dict:
    """The answer from the results and the refusals of this computer."""
    if digest and not DIGEST.fullmatch(digest):
        raise ValueError("摘要是 64 位小写十六进制的 SHA-256")
    package = _reference(eco, name)
    out = {"package": package, "version": version or "", "state": "unchecked", "digest": digest, "source": source, "checked": "", "reasons": []}
    with db(SCHEMA) as con:
        no = con.execute("SELECT * FROM package_refusals WHERE package=? AND version IN (?,?) ORDER BY version=? DESC", (package, version or ANY, ANY, ANY)).fetchall()
        found = rows(con.execute("SELECT * FROM package_content_verdicts WHERE package=? AND version=? ORDER BY at DESC", (package, version or "")))
    no = [x for x in no if not _accepted(package, x["version"], ANY)]
    row = next((x for x in found if x["digest"] == digest and source in ("", x["source"])), None) if digest else next((x for x in found if x["verdict"] == "REJECT"), None)
    if row:
        out |= {"digest": row["digest"], "source": row["source"], "checked": now_iso(row["at"]), "reasons": json.loads(row["reasons"])}
        current = row["rules"] == revision() and row["llm"] != "unavailable"
        out["state"] = row["verdict"].lower() if current or row["verdict"] == "REJECT" else "unchecked"
        if out["state"] == "review" and (yes := _accepted(package, version, row["digest"])):
            out |= {"state": "pass", "reasons": [f"{yes['person']} 放行到 {now_iso(yes['until'])[:10]}", *out["reasons"]]}
    if no:
        return out | {"state": "reject", "reasons": [f"人工禁用：{no[0]['reason']}", *out["reasons"]]}
    if not version:
        out["reasons"] = ["没有写精确版本，不知道会装到哪一个"]
    elif not row and not digest:
        out["reasons"] = ["没有检查过这份内容：没有给出它的摘要" + (f"。这个版本检查过 {len(found)} 份内容，不知道是不是同一份" if found else "")]
    elif not row and found:
        out["reasons"] = ["没有检查过这份内容：同一版本检查过的是另一份，或者来自另一个来源"]
    return out


def _contents(digest: str) -> list[str]:
    """What was in this package file when it was checked here."""
    if not digest:
        return []
    with db(SCHEMA) as con:
        return [r["content"] for r in con.execute("SELECT content FROM package_unpacked_contents WHERE digest=?", (digest,))]


def _accepted(package: str, version: str | None, digest: str) -> dict | None:
    """The acceptance that counts now: its time is not over, and who gave it is still here and may still give it."""
    with db(SCHEMA) as con:
        r = con.execute("SELECT person, until FROM package_acceptances WHERE package=? AND version=? AND digest=? AND until>?", (package, version or ANY, digest, time.time())).fetchone()
    return dict(r) if r and reviewers.holds(r["person"], *ROLES) else None


def check(eco: str, name: str, version: str, llm: str = "on") -> dict:
    """Download one version, check it and keep the result. The file is fetched every time: only its content says whether the result from before is about it."""
    if eco not in ECOSYSTEMS:
        raise ValueError(f"只能检查 {'、'.join(ECOSYSTEMS)} 的包，没有检查 {eco}")
    if not version or not exact(eco, version):
        raise ValueError("需要精确版本，例如 npm:postmark-mcp@1.0.16。范围和 latest 每次可能是不同的内容")
    package, source = _reference(eco, name), package_fetch.SOURCES[eco]
    if (known := lookup(eco, name, version))["state"] == "reject" and not known["checked"]:
        return known  # refused by a person, there is nothing to look at
    with tempfile.TemporaryDirectory(prefix="adss-") as tmp:
        _, digest, findings = package_fetch.fetch(eco, name, version, Path(tmp))
        if digest:  # before the early answer: others may have refused the same files in another archive, or as a folder
            with db(SCHEMA) as con:
                con.execute("INSERT OR IGNORE INTO package_unpacked_contents VALUES(?,?)", (digest, shared_digest(Path(tmp))))
        if digest and _own(eco, name, version, digest, source)["state"] != "unchecked":  # a review of another computer does not replace the scan here
            return lookup(eco, name, version, digest, source)
        r = scan_path(Path(tmp), "package", llm) if digest else Report(package, "package", "")
    r.findings = [f for f in r.findings if f.engine != "imported"] + findings  # kept in the table, a verdict of somebody else would become a result of this computer. lookup() adds it
    with db(SCHEMA) as con:
        if digest and con.execute("SELECT 1 FROM package_content_verdicts WHERE package=? AND version=? AND source=? AND digest NOT IN (?,'')", (package, version, source, digest)).fetchone():
            r.gaps.append("同一来源的同一版本以前是另一份内容。由人核对为什么变了")
    reasons = sorted({f"{f.rule} {f.title}" for f in r.findings if f.severity > 1}) + [printable(g) for g in r.gaps[:10]]
    with db(SCHEMA) as con:
        con.execute("INSERT OR REPLACE INTO package_content_verdicts VALUES(?,?,?,?,?,?,?,?,?)", (package, version, digest, source, r.verdict.name, canonical(reasons), r.llm, revision(), time.time()))
        emit("package_checked", "registry", package=package, version=version, digest=digest, source=source, verdict=r.verdict.name, llm=r.llm)
    out = lookup(eco, name, version, digest, source)
    if out["state"] == "unchecked":  # The model did not answer: the next question starts again, and until then a person decides
        out |= {"state": "review", "reasons": reasons}
    return out


def refuse(eco: str, name: str, version: str | None, reason: str, person: str | None) -> None:
    """A known bad version, or every version of a package. It only makes things stricter, so one person is enough. It ends what was accepted before."""
    reviewers.require(person, "禁用包", *ROLES)
    if not reason.strip():
        raise ValueError("写明原因，例如公告的编号")
    package = _reference(eco, name)
    with db(SCHEMA) as con:
        con.execute("DELETE FROM package_acceptances WHERE package=? AND ? IN (version, ?)", (package, version or ANY, ANY))
        con.execute("INSERT OR REPLACE INTO package_refusals VALUES(?,?,?,?,?)", (package, version or ANY, printable(reason, 300), person, time.time()))
        emit("package_refused", "registry", package=package, version=version or ANY, person=person)


def accept(eco: str, name: str, version: str | None, person: str | None, days: int, digest: str = "", change: str = "") -> str:
    """A person at a terminal suspends a refusal, or lets one content through that needs a review, for a limited time. What the scan refused stays refused."""
    reviewers.require(person, "放行包", *ROLES)
    if not 1 <= days <= ACCEPT_DAYS:
        raise ValueError(f"期限是 1 到 {ACCEPT_DAYS} 天")
    package = _reference(eco, name)
    now = lookup(eco, name, version, digest)
    with db(SCHEMA) as con:
        no = con.execute("SELECT 1 FROM package_refusals WHERE package=? AND version=?", (package, version or ANY)).fetchone()
    if not no and not digest:
        raise ValueError("写明 --digest：放行的是一份内容，不是一个名字。package check 的结果中有它")
    if not no and now["state"] != "review":
        raise ValueError(f"{package}@{version or ANY} 现在是“{ICON[now['state']]}”，没有可以由人改变的结论")
    if not reviewers.human_confirms(name, f"⚠️  {package}@{version or '全部版本'}：{'暂停人工禁用' if no else '需要评审，你将放行它'}，{days} 天。"):
        raise RuntimeError("没有确认，结论不变")
    with db(SCHEMA) as con:
        con.execute("INSERT OR REPLACE INTO package_acceptances VALUES(?,?,?,?,?,?)", (package, version or ANY, ANY if no else digest, person, time.time() + days * 86400, time.time()))
        reviewers.record_approval("package", f"{package}@{version or ANY}", person, "registry", change, digest=digest, days=days)
    return lookup(eco, name, version, digest)["state"]


def known() -> list[dict]:
    with db(SCHEMA) as con:
        return rows(con.execute("SELECT package, version, 'reject' AS verdict, reason AS why, at FROM package_refusals UNION ALL SELECT package, version, lower(verdict), digest, at FROM package_content_verdicts "
                                "UNION ALL SELECT package, version, 'accepted', '到 ' || date(until, 'unixepoch') || '，' || person, at FROM package_acceptances ORDER BY package, version, at"))


def own_verdicts() -> tuple[list[dict], list[str], int]:
    """The results and refusals of this computer, to give them to others. Without who refused, and without a refusal that a person suspended.
    A result of older rules counts only when it was a refusal. What waits only for the model or for more time is no result.
    Then the names of the suspended refusals, and how many reviews are not in it."""
    with db(SCHEMA) as con:
        found = rows(con.execute("SELECT * FROM package_content_verdicts ORDER BY package, version, at"))
        no = rows(con.execute("SELECT * FROM package_refusals ORDER BY package, version"))
    out = [{"kind": "refusal", "package": r["package"], "version": r["version"], "verdict": "REJECT", "reason": r["reason"], "at": r["at"]} for r in no if not _accepted(r["package"], r["version"], ANY)]
    waits = 0
    for r in found:
        reasons = json.loads(r["reasons"])
        if r["verdict"] == "REJECT" or r["rules"] == revision() and (r["verdict"] == "PASS" or not all(map(unfinished, reasons))):
            ids = sorted({m[0] for x in reasons if (m := re.match(r"[A-Z]\d{3}(?= )|LLM-\w+(?= )", x))})
            out.append({"kind": "package", "package": r["package"], "version": r["version"], "digest": r["digest"], "source": r["source"], "verdict": r["verdict"],
                        "model_looked": r["llm"] not in ("off", "unavailable") or any(x.startswith("LLM-") for x in ids),  # a model that refused a part and then went away did look
                        "rules": r["rules"], "at": r["at"], "found": ids})
        else:
            waits += r["verdict"] == "REVIEW"
    return out, [f"{r['package']}@{r['version']}" for r in no if _accepted(r["package"], r["version"], ANY)], waits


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
    x = s.add_parser("lookup", help="查询一份内容有没有检查过、结论是什么。不联网")
    x.add_argument("ref", help="npm:名称@版本 或 pypi:名称@版本")
    x.add_argument("--digest", default="", metavar="SHA256", help="将要安装的文件的 SHA-256。不写时，除了禁用和不通过，都回答没有检查过")
    x.add_argument("--source", default="", metavar="URL", help="它来自哪个仓库，例如 https://registry.npmjs.org")
    x.add_argument("--format", choices=["text", "json"], default="text")
    x = s.add_parser("refuse", help="禁用一个版本；不写版本时禁用整个包")
    x.add_argument("ref"), x.add_argument("--reason", required=True, help="例如公告的编号")
    x.add_argument("--by", required=True, metavar="PERSON")
    x = s.add_parser("accept", help="由人在终端暂停一条禁用，或放行一份需要评审的内容，到期后失效")
    x.add_argument("ref"), x.add_argument("--by", required=True, metavar="PERSON")
    x.add_argument("--days", type=int, required=True, help=f"有效天数，最多 {ACCEPT_DAYS}"), x.add_argument("--digest", default="", metavar="SHA256", help="放行的内容，见 package check 的结果"), reviewers.change_option(x)
    s.add_parser("list", help="列出全部结论")

    def run(a) -> int:
        if a.action == "list":
            for r in known():
                print(r["verdict"], f"{r['package']}@{r['version']}", now_iso(r["at"])[:16], r["why"][:80], sep="\t")
            return 0
        eco, name, version = reference(a.ref)
        if a.action == "refuse":
            reviewers.login(a.by)
            refuse(eco, name, version, a.reason, a.by)
            print(f"已禁用 {eco}:{name}@{version or '全部版本'}")
            return 0
        if a.action == "accept":
            reviewers.login(a.by)
            print(ICON[accept(eco, name, version, a.by, a.days, a.digest, a.change)])
            return 0
        try:
            r = check(eco, name, version or "", a.llm) if a.action == "check" else lookup(eco, name, version, a.digest, a.source.rstrip("/"))
        except PackageError as e:
            raise RuntimeError(f"没有检查 {a.ref}：{e}") from None
        print(json.dumps(r, ensure_ascii=False, indent=2) if a.format == "json" else f"{ICON[r['state']]}  {r['package']}@{r['version'] or '没有版本'}" + (f"  SHA-256 {r['digest']}" if r["digest"] else "") + "".join(f"\n   {x}" for x in r["reasons"]))
        return CODES[r["state"]]
    p.set_defaults(fn=run)
