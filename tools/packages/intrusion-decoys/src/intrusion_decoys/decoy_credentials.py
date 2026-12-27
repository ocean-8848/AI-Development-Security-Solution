"""K34 decoys: the register of decoy credentials. Each one is a random text that opens nothing: no account is made for it anywhere.

The register holds the hash of the random part and never the value. issue() shows the value once."""
from __future__ import annotations

import json
import os
import re
import secrets
import string
import time
from datetime import timedelta
from pathlib import Path

from human_approval import reviewers
from inspection_runtime.data_types import printable
from inspection_runtime.state_store import db, emit, new_id, rows, today
from security_policies.secret_detection import scan_lines
from . import contact_events
from .credential_marks import mark, marks

SCHEMA = """CREATE TABLE IF NOT EXISTS decoy_credentials(id TEXT PRIMARY KEY, kind TEXT, hash TEXT, fingerprint TEXT, place TEXT, purpose TEXT, owner TEXT, decoy TEXT, until TEXT,
 state TEXT, person TEXT, at REAL);"""
KINDS = ("gateway-key", "database", "object-storage")
DAYS, KNOWN_AFTER, TRIGGER_DAYS = 180, 365, 90  # the longest life; how long a value is known after its end; how often somebody tries it
SHOWN = "decoy:"  # the place of a credential that a decoy shows by itself
TAKEN = ("sk-", "akia", "asia", "ghp_", "gho_", "ghs_", "ghu_", "github_pat_", "glpat-", "xox", "hf_", "aiza", "ltai")  # somebody else would get the report of a leak
HOST = re.compile(r"(?=.{4,100}$)(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]")
DECOY = re.compile(r"[a-z0-9][a-z0-9-]{1,40}")
PART, OVERLAP = 1_000_000, 1000  # a longer line is read in parts, and what lies across two of them is seen in the second
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_DAY = re.compile(r"\b(20\d\d)-(\d\d)-(\d\d)(?!\d)|\b(\d\d)/(" + "|".join(_MONTHS) + r")/(20\d\d)")


def check_prefix(prefix: str) -> str:
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,15}[_-]", prefix or ""):
        raise ValueError("前缀必填：字母开头，以 _ 或 - 结尾，最多 17 个字符，例如 rpt_")
    if prefix.lower().startswith(TAKEN):
        raise ValueError(f"不能用前缀 {prefix}：它属于别的厂商，会使对方收到误报。改用本企业自己的前缀，或旧系统的样子")
    return prefix


def _random(length: int) -> str:
    return "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(length))


def _made(kind: str, prefix: str, host: str, user: str) -> tuple[str, str, list[str]]:
    """(the secret value, the text to put in the place, the random parts)."""
    if kind == "database":
        value = _random(32)
        return value, f"DATABASE_URL=postgresql://{user}:{value}@{host}:5432/billing", [value]
    part = _random(40)
    if kind == "gateway-key":
        return prefix + part, f"GATEWAY_URL=https://{host}/v1\nGATEWAY_KEY={prefix}{part}", [part]
    name = _random(32)  # the log of a storage has the number of a key and never the secret, so the number is known too
    return part, f"STORAGE_ENDPOINT=https://{host}\nSTORAGE_ACCESS_ID={prefix}{name}\nSTORAGE_SECRET_KEY={part}", [name, part]


def _fingerprints(text: str, value: str) -> list[str]:
    """What `credential-management scan` calls this credential, in the usual ways to write it into a file."""
    pairs = [line.split("=", 1) for line in text.splitlines()]
    ways = [text, "\n".join(f"{k}: {v}" for k, v in pairs), "\n".join(f'"{k}": "{v}",' for k, v in pairs), "\n".join(f"{k} = '{v}'" for k, v in pairs),
            *("\n".join(f"{name}{v}" for v in (value, *(v for _, v in pairs))) for name in ("Authorization: Bearer ", "api_key=", "api_key: ", 'api_key = "', "password=", 'password: "', 'secret_key="'))]
    ways += [w + '"' for w in ways if w.count('"') % 2]
    return sorted({fp for way in ways for name in ("a.env", "a.yaml", "a.py") for line in way.splitlines() for one in (line, line + '"') for _, fp in scan_lines(one, name)})


def issue(kind: str, *, host: str, where: str, purpose: str, owner: str, days: int, prefix: str = "", decoy: str = "", user: str = "report_ro") -> dict:
    """Returns {"id", "value", "text", "until"}. Nobody can read the value again afterwards."""
    if where.startswith(SHOWN):
        raise ValueError(f"位置不能以 {SHOWN} 开头：它表示诱饵自己展示的凭证")
    return _issue(kind, host, where, purpose, owner, days, prefix, decoy, user)


def issue_shown(decoy: str, kind: str, *, host: str, prefix: str = "") -> dict:
    """For a page of this decoy. The ones that it showed before are withdrawn, and stay known."""
    who = reviewers.here("发放诱饵凭证", "admin", "security")
    with db(SCHEMA) as c:
        for r in rows(c.execute("SELECT id FROM decoy_credentials WHERE decoy=? AND kind=? AND place=? AND state='active'", (decoy, kind, SHOWN + decoy))):
            withdraw(r["id"], "诱饵重新生成")
        return _issue(kind, host, SHOWN + decoy, "诱饵页面展示", who, DAYS, prefix, decoy, "report_ro")


def _issue(kind, host, where, purpose, owner, days, prefix, decoy, user) -> dict:
    who = reviewers.here("发放诱饵凭证", "admin", "security")
    if kind not in KINDS:
        raise ValueError(f"种类是 {'、'.join(KINDS)}")
    if kind == "database":
        if prefix:
            raise ValueError("database 没有前缀，去掉 --prefix")
    else:
        check_prefix(prefix)
    if not HOST.fullmatch(host):
        raise ValueError("主机名写本企业自己的域名，小写，例如 gw-old.corp.example")
    if not re.fullmatch(r"[a-z][a-z0-9_]{1,30}", user):
        raise ValueError("用户名只含小写字母、数字和 _")
    if not (where.strip() and purpose.strip()):
        raise ValueError("位置和用途必填")
    if decoy and not DECOY.fullmatch(decoy):
        raise ValueError("诱饵名称只含小写字母、数字和 -")
    if not 1 <= days <= DAYS:
        raise ValueError(f"有效期是 1 至 {DAYS} 天")
    if owner != who:
        reviewers.get(owner)
    value, text, parts = _made(kind, prefix, host, user)
    cid, until = new_id("DC"), (today() + timedelta(days=days)).isoformat()
    with db(SCHEMA) as c:
        c.execute("INSERT INTO decoy_credentials VALUES(?,?,?,?,?,?,?,?,?,'active',?,?)",
                  (cid, kind, " ".join(map(mark, parts)), json.dumps(_fingerprints(text, value)), where, purpose, owner, decoy, until, who, time.time()))
    emit("decoy_credential_issued", "decoys", id=cid, kind=kind, place=where, owner=owner, decoy=decoy, until=until, user=who)
    return {"id": cid, "value": value, "text": text, "until": until}


def withdraw(cid: str, reason: str) -> None:
    who = reviewers.here("撤回诱饵凭证", "admin", "security")
    if not reason.strip():
        raise ValueError("需要写明原因")
    with db(SCHEMA) as c:
        if not c.execute("UPDATE decoy_credentials SET state='withdrawn', until=min(until, ?) WHERE id=? AND state='active'", (today().isoformat(), cid)).rowcount:
            raise ValueError(f"没有这个有效的诱饵凭证：{cid}")
    emit("decoy_credential_withdrawn", "decoys", id=cid, reason=reason, user=who)


def listing() -> list[dict]:
    """Without the hashes. `late`: why a person has to look, or ""."""
    with db(SCHEMA) as c:
        found = rows(c.execute("SELECT id, kind, place, purpose, owner, decoy, until, state, at FROM decoy_credentials ORDER BY at"))
    for r in found:
        r["found"] = contact_events.last_found(r["id"])
        quiet = (today() - today(r["at"])).days if not r["found"] else (today() - today().fromisoformat(r["found"])).days
        r["late"] = "" if r["state"] != "active" else "已到期" if r["until"] < today().isoformat() else f"{quiet} 天没有触发测试" if quiet > TRIGGER_DAYS else ""
    return found


def recognised() -> list[dict]:
    """Every credential that still counts, with `hashes`: also withdrawn and expired ones, for a year."""
    with db(SCHEMA) as c:
        found = rows(c.execute("SELECT id, hash, fingerprint, place, decoy FROM decoy_credentials WHERE until>=?", ((today() - timedelta(days=KNOWN_AFTER)).isoformat(),)))
    return [{**r, "hashes": r["hash"].split(), "shown": r["place"].startswith(SHOWN)} for r in found]


def placed_for(decoy: str) -> dict[str, str]:
    """{number: place} of the credentials that lie elsewhere and lead to this decoy."""
    return {r["id"]: r["place"] for r in recognised() if r["decoy"] == decoy and not r["shown"]}


def fingerprints() -> list[str]:
    return sorted({fp for r in recognised() for fp in json.loads(r["fingerprint"])})


def _day_of(line: str) -> str:
    """The day that a line of a log names. Without one, or with one that cannot be, it is today."""
    now = today()
    if m := _DAY.search(line):
        y, month, d = (m[1], m[2], m[3]) if m[1] else (m[6], f"{_MONTHS.index(m[5]) + 1:02}", m[4])
        if (now - timedelta(days=KNOWN_AFTER)).isoformat() <= f"{y}-{month}-{d}" <= (now + timedelta(days=1)).isoformat() and int(d) and int(month):
            return f"{y}-{month}-{d}"
    return now.isoformat()


def _marks(raw: bytes) -> set[str]:
    """A NUL is half of a letter in UTF-16, the end of a field, or both: then three stand together. So each way is tried."""
    ways = {raw.replace(b"\0", b""), raw.replace(b"\0", b" "), raw.replace(b"\0\0\0", b" ").replace(b"\0", b"")}
    return {m for way in ways for m in marks(way.decode("utf-8", "replace"))}


def find(log: Path, where: str) -> tuple[list[dict], str]:
    """(new contacts, why a part of the file may be unread or ""). It reads on after such a part, because the visitor could have written it.
    Whoever uses one of these values on a real system read it somewhere, so this is always the highest level."""
    known = {h: r for r in recognised() for h in r["hashes"]}
    hits, gap, rest, any_line = {}, "", b"", False
    with open(log, "rb") as f:
        while raw := f.readline(PART):
            if not rest:
                day = _day_of(raw.replace(b"\0", b"").decode("utf-8", "replace"))
            if rest or b"\0" in raw or raw.startswith(b"\x1f\x8b"):
                gap = "有的行太长，或者不是文本。压缩文件先解压，其他编码先转换为 UTF-8"
            for r in {r["id"]: r for h in _marks(rest + raw) - _marks(rest) if (r := known.get(h))}.values():
                key = (r["id"], day)
                hits[key] = (r, hits.get(key, (r, 0))[1] + 1)
            any_line, rest = True, b"" if raw.endswith(b"\n") else raw[-OVERLAP:]
    if not any_line:
        raise ValueError(f"{log}：文件是空的，没有内容可检查。核对日志是否导出成功")
    now = time.time()
    return contact_events.record([contact_events.contact(r["decoy"], "used", "critical", day, credential=cid, reported_by="log", where=where, count=n, first_seen=now, last_seen=now)
                                  for (cid, day), (r, n) in sorted(hits.items(), key=lambda x: x[0])]), gap


def write_private(out: Path, text: str) -> None:
    """A file that tells which credentials are decoys. Nobody else may read it, not even for the moment before a chmod."""
    new = out.with_name(out.name + ".new")
    new.unlink(missing_ok=True)
    with open(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(new, out)


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("issue", help="生成一个没有任何权限的凭证，只显示一次")
    x.add_argument("--kind", choices=KINDS, required=True)
    x.add_argument("--prefix", default="", help="本企业自己的前缀，例如 rpt_；database 不需要")
    x.add_argument("--host", required=True, help="本企业自己的主机名")
    x.add_argument("--where", required=True, help="准备放在哪里")
    x.add_argument("--purpose", required=True)
    x.add_argument("--owner", required=True, help="负责人的编号")
    x.add_argument("--days", type=int, required=True, help=f"有效天数，最多 {DAYS}")
    x.add_argument("--decoy", default="", help="这个凭证指向的诱饵名称。之后要重新运行 bundle")
    x.add_argument("--user", default="report_ro", help="database 的用户名")
    reviewers.by_option(x)
    x = s.add_parser("withdraw", help="撤回；一年内仍然识别")
    x.add_argument("id"), x.add_argument("--reason", required=True)
    reviewers.by_option(x)
    s.add_parser("list", help="列出全部凭证，不含原文")
    s.add_parser("fingerprints", help="写出密钥扫描的基线文件，扫描时用 --baseline 读取").add_argument("--out", type=Path, required=True)
    x = s.add_parser("find", help="在一个真实系统的日志中查找诱饵凭证")
    x.add_argument("log", type=Path), x.add_argument("--where", required=True, help="日志来自哪个系统")
    p.set_defaults(fn=run)


def run(a) -> int:
    if a.action == "issue":
        reviewers.login_as(a.by)
        r = issue(a.kind, host=a.host, where=a.where, purpose=a.purpose, owner=a.owner, days=a.days, prefix=a.prefix, decoy=a.decoy, user=a.user)
        print(f"{r['id']}  有效到 {r['until']}\n{r['text']}\n原文只显示这一次。它没有任何权限，登录一定失败")
        if a.decoy:
            print("重新运行 intrusion-decoys bundle 并部署以后，诱饵才认识它")
    elif a.action == "withdraw":
        reviewers.login_as(a.by)
        withdraw(a.id, a.reason)
        print(f"{a.id} 已撤回。请从放置的位置删除它。一年内仍然识别")
    elif a.action == "list":
        found = listing()
        for r in found:
            print(f"{r['id']}  {r['kind']:<15}{'有效' if r['state'] == 'active' else '已撤回'}  到期 {r['until']}  最近一次发现 {r['found'] or '没有'}  负责人 {printable(r['owner'])}  位置 {printable(r['place'])}"
                  f"  用途 {printable(r['purpose'])}" + (f"  ⚠ {r['late']}" if r["late"] else ""))
        print(f"{len(found)} 个诱饵凭证")
        return int(any(r["late"] for r in found))
    elif a.action == "fingerprints":
        found = fingerprints()
        write_private(a.out, json.dumps(found, indent=1))
        print(f"已写入 {len(found)} 个指纹。按机密保存，不要放进有诱饵的仓库")
    else:
        new, gap = find(a.log, a.where)
        for x in new:
            print(f"critical  {x['credential']}  {x['day']}  在 {printable(a.where)} 的日志中出现 {x['count']} 次")
        if gap:
            raise ValueError(f"{a.log}：没有读完，{gap}。其余部分有 {len(new)} 个新发现")
        print(f"{len(new)} 个新发现")
        return int(bool(new))
    return 0
