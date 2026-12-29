"""K03 verdicts that another computer signed: check the file, keep them apart from the own ones, and make an answer stricter.

They never make an answer milder. A good verdict of somebody else is only told, with the name of who said it: this computer did not look. They stay in a table of their own, so that
a scan here never keeps or signs one of them as its own result. Whoever imports names the public key; the key inside a file would prove nothing."""
from __future__ import annotations

import base64
import binascii
import json
import re
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from human_approval import reviewers
from inspection_runtime.data_types import Finding, Report, Severity, printable
from inspection_runtime.state_store import db, emit, now_iso, rows, sha

FORMAT = "component-verdicts/1"
SCHEMA = """CREATE TABLE IF NOT EXISTS imported_verdicts(issuer TEXT, name TEXT, kind TEXT, package TEXT, version TEXT, digest TEXT, source TEXT, verdict TEXT, model_looked INTEGER, rules TEXT, found TEXT, reason TEXT, at REAL,
 PRIMARY KEY(issuer, kind, package, version, digest, source));
CREATE TABLE IF NOT EXISTS verdict_imports(issuer TEXT PRIMARY KEY, made REAL, content TEXT, at REAL)"""  # verdict_imports: the newest file of each key. It stays after forget(), so an older file never comes back
ROLES = ("security", "admin")
STRICT = {"PASS": 0, "REVIEW": 1, "REJECT": 2}
SAYS = {"PASS": "通过", "REVIEW": "需要人工评审", "REJECT": "不通过"}
TEXTS = ("package", "version", "digest", "source", "rules", "reason")
MAX_BYTES = 20_000_000
MAX_AGE_DAYS = 30  # a computer that never imported cannot see that a file is a replay. Its age says so
CLOCK_SECONDS = 300
CLOCK_END = 1e11  # a time after it cannot be written as a date. JSON also allows Infinity and numbers with 400 digits
ANY = "*"


def signed_bytes(payload: str) -> bytes:
    """With the format in front: the same key signs manifests and tokens, and a signature for one of them must not count here."""
    return f"{FORMAT}\n{payload}".encode("utf-8", "surrogatepass")


def _public_key(text: str) -> Ed25519PublicKey:
    if not re.fullmatch(r"[0-9a-f]{64}", text):
        raise ValueError("公钥是 64 位小写十六进制。在导出的电脑上运行 component-trust verdicts public-key，并用另一个渠道核对")
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(text))


def _entry(v: object, made: float) -> dict:
    """One verdict, with every field checked. The signature says who wrote it, not that this version can read it."""
    text = lambda k: isinstance(v.get(k), str)
    ok = isinstance(v, dict) and v.get("kind") in ("package", "component", "refusal") and v.get("verdict") in tuple(STRICT) and type(v.get("at")) in (int, float) and 0 <= v["at"] <= made + CLOCK_SECONDS
    ok = ok and all(isinstance(v.get(k, ""), str) and len(v.get(k, "")) <= 300 for k in TEXTS) and type(v.get("model_looked", False)) is bool and isinstance(v.get("found", []), list)
    if ok and v["kind"] == "refusal":
        ok = text("package") and text("version") and text("reason") and v["package"] and v["version"] and v["verdict"] == "REJECT"
    elif ok:
        ok = text("digest") and text("rules") and "model_looked" in v and "found" in v and all(isinstance(x, str) for x in v["found"])
        ok = ok and bool(re.fullmatch(r"[0-9a-f]{64}", v["digest"]) or v["kind"] == "package" and v["digest"] == "" and v["verdict"] == "REJECT")
        ok = ok and (v["kind"] == "component" or text("package") and text("version") and text("source") and bool(v["package"] and v["version"]))
    if not ok:
        raise ValueError("文件中有读不懂的结论，整份没有导入。两台电脑的 component-trust 版本可能不同，先升级")
    return dict.fromkeys(TEXTS, "") | {"model_looked": False, "found": []} | v


def _open(text: str, public_key: str) -> tuple[float, list[dict], int]:
    """(when it was made, the verdicts, how many refusals its computer could not write into it) of a file with a good signature of this key."""
    key = _public_key(public_key)
    if len(text) > MAX_BYTES:
        raise ValueError("文件过大，没有导入")
    try:
        doc = json.loads(text)
        payload, signature = doc["payload"], base64.b64decode(doc["signature"], validate=True)
        if doc["format"] != FORMAT:
            raise ValueError
        key.verify(signature, signed_bytes(payload))
        inside = json.loads(payload)
    except InvalidSignature:
        raise ValueError("签名不对：不是这个公钥签的，或者内容被改过。没有导入") from None
    except (ValueError, KeyError, TypeError, RecursionError, binascii.Error):
        raise ValueError("不是完整的签名结论文件：没有签名、被截断，或者格式不同。没有导入") from None
    if not isinstance(inside, dict) or type(inside.get("made")) not in (int, float) or not 0 <= inside["made"] <= CLOCK_END or not isinstance(inside.get("verdicts"), list):
        raise ValueError("文件中没有导出时间或结论。没有导入")
    if type(left := inside.get("left_out", 0)) is not int or left < 0:
        raise ValueError("文件中的遗漏数量读不懂。没有导入")
    return inside["made"], [_entry(v, inside["made"]) for v in inside["verdicts"]], left


def take(text: str, public_key: str, name: str) -> dict:
    """Import one file. No person is needed: the pinned key says who speaks, and nothing gets milder. `name`: what this computer calls the owner of the key.
    What an older file of the same key refused stays, also when the new one is silent about it: the other computer may have lost its state."""
    if not name.strip() or len(name) > 60 or printable(name) != name:
        raise ValueError("--from 写清楚这是谁的结论，例如 安全组，最多 60 个字符")
    made, verdicts, left = _open(text, public_key)
    now, content = time.time(), sha(text)
    if made > now + CLOCK_SECONDS:
        raise ValueError("文件的导出时间在将来。核对两台电脑的时钟。没有导入")
    if made < now - MAX_AGE_DAYS * 86400:
        raise ValueError(f"文件是 {MAX_AGE_DAYS} 天以前导出的，太旧，没有导入。以前导入的结论继续有效。重新导出一份")
    key = lambda v: (v["kind"], v["package"], v["version"], v["digest"], v["source"])
    with db(SCHEMA) as con:
        last = con.execute("SELECT made, content FROM verdict_imports WHERE issuer=?", (public_key,)).fetchone()
        if last and (made < last["made"] or made == last["made"] and content != last["content"]):
            raise ValueError(f"已经导入过这个公钥在 {now_iso(last['made'])[:16]} 导出的文件，这一份更早。没有导入")
        con.execute("DELETE FROM imported_verdicts WHERE issuer=? AND verdict='PASS'", (public_key,))
        held = {key(r): STRICT[r["verdict"]] for r in con.execute("SELECT * FROM imported_verdicts WHERE issuer=?", (public_key,))}
        new: dict[tuple, dict] = {}
        for v in verdicts:
            if STRICT[v["verdict"]] >= max(held.get(key(v), 0), STRICT[new[key(v)]["verdict"]] if key(v) in new else 0):
                new[key(v)] = v
        con.executemany("INSERT OR REPLACE INTO imported_verdicts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", [
            (public_key, name, *key(v), v["verdict"], int(v["model_looked"]), v["rules"], json.dumps(v["found"][:20], ensure_ascii=False), v["reason"], v["at"]) for v in new.values()])
        con.execute("UPDATE imported_verdicts SET name=? WHERE issuer=?", (name, public_key))
        con.execute("INSERT OR REPLACE INTO verdict_imports VALUES(?,?,?,?)", (public_key, made, content, now))
        out = {s.lower(): sum(v["verdict"] == s for v in new.values()) for s in STRICT} | {"kept": len(held.keys() - new.keys()), "left_out": left}
        emit("verdicts_imported", "registry", issuer=public_key, name=name, made=now_iso(made), **out)
    return out


def forget(who: str, person: str | None, change: str = "") -> int:
    """Take back everything that one key said, by its name here or by the key. The answers get milder, so a person at a terminal does it. An older file still does not come back."""
    reviewers.require(person, "撤下导入的结论", *ROLES)
    n = sum(who in (r["issuer"], r["name"]) for r in listing())
    if not n:
        raise ValueError(f"没有 {printable(who, 80)} 的结论。component-trust verdicts list 列出全部")
    if not reviewers.human_confirms("撤下", f"⚠️  撤下 {printable(who, 80)} 的 {n} 条结论。它禁用的内容在这里不再被拒绝。"):
        raise RuntimeError("没有确认，结论不变")
    with db(SCHEMA) as con:
        con.execute("DELETE FROM imported_verdicts WHERE issuer=? OR name=?", (who, who))
        reviewers.record_approval("package", f"verdicts:{who}", person, "registry", change, count=n)
    return n


def _select(where: str, *values) -> list[dict]:
    """Reading only: a scan does not wait for another program that writes, and creates no table."""
    with db(write=False) as con:
        if not con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='imported_verdicts'").fetchone():
            return []
        return rows(con.execute(f"SELECT * FROM imported_verdicts WHERE {where} ORDER BY verdict='REJECT' DESC, verdict='REVIEW' DESC, at DESC", values))


def listing() -> list[dict]:
    return _select("1=1")


def warn_of_contents() -> bool:
    """Whether others refused, or sent to a person, a content without a package name. Only the digest of the unpacked files finds it."""
    return bool(_select("kind='component' AND verdict<>'PASS'"))


def about_package(package: str, version: str, digests: list[str]) -> list[dict]:
    """What others said about it, the strictest first. `digests`: that of the package file, or "", and those of the files in it.
    As with the own results: a refusal holds for the name and version when nobody says which content it is, everything else for one content only.
    The same bad content under another name is still the same content."""
    known = [d for d in digests if d]
    return _select(f"(kind='refusal' AND package=? AND version IN (?,?)) OR digest IN ({','.join('?' * len(known)) or 'NULL'}) OR (kind='package' AND ? AND verdict='REJECT' AND package=? AND version=?)",
                   package, version, ANY, *known, not known, package, version)


def says(r: dict) -> str:
    """Whose verdict it is comes first. The text in it is from another computer."""
    if r["kind"] == "refusal":
        return f"{r['name']} 禁用了它（{now_iso(r['at'])[:10]}）：{printable(r['reason'], 300)}"
    found = "、".join(printable(x, 40) for x in json.loads(r["found"]))
    return f"{r['name']} 在 {now_iso(r['at'])[:10]} 的结论：{SAYS[r['verdict']]}（规则 {printable(r['rules'], 20)}，{'大模型看过' if r['model_looked'] else '大模型没有看过'}{f'；{found}' if found else ''}）"


def add_to(report: Report, digests: list[str]) -> Report:
    """`digests`: that of what was scanned, and those of its parts, see component_scan.part_digests. A finding for what others refused or sent to a person. A good verdict adds nothing: the scan here looked itself."""
    for r in _select(f"digest<>'' AND digest IN ({','.join('?' * len(digests))}) AND verdict<>'PASS'", *digests):
        report.findings.append(Finding("I001", Severity.HIGH if r["verdict"] == "REJECT" else Severity.MEDIUM, f"另一台电脑的结论：{says(r)}", "-", 1, "", "SCM-03", "imported"))
    return report
