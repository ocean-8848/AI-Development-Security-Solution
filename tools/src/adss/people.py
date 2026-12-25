"""Human identities for approvals and reviews. An agent identity (K12) can never log in here."""
from __future__ import annotations

import getpass
import hashlib
import hmac
import secrets
import sys
import time

from .store import db, emit, rows

ROLES = {"admin", "security", "reviewer", "finance", "helpdesk", "business", "employee"}
SCHEMA = """CREATE TABLE IF NOT EXISTS people(id TEXT PRIMARY KEY, name TEXT, role TEXT, phone TEXT, manager TEXT, salt BLOB, hash BLOB,
 active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS login_failures(person TEXT, at REAL);
CREATE TABLE IF NOT EXISTS owner_exceptions(kind TEXT, item TEXT, owner TEXT, until REAL, by TEXT, reason TEXT, PRIMARY KEY(kind, item));"""
EXCEPTION_DAYS = 30


class PeopleError(ValueError):
    pass


def _hash(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(passphrase.encode(), salt=salt, n=2**14, r=8, p=1)


def add(pid: str, name: str, role: str, phone: str, passphrase: str, manager: str = "") -> None:
    if role not in ROLES:
        raise PeopleError(f"角色必须是：{'、'.join(sorted(ROLES))}")
    if len(passphrase) < 12:
        raise PeopleError("口令至少 12 个字符")
    salt = secrets.token_bytes(16)
    with db(SCHEMA) as c:
        if c.execute("SELECT 1 FROM people WHERE id=?", (pid,)).fetchone():
            raise PeopleError(f"{pid} 已存在")
        c.execute("INSERT INTO people(id,name,role,phone,manager,salt,hash) VALUES(?,?,?,?,?,?,?)",
                  (pid, name, role, phone, manager, salt, _hash(passphrase, salt)))
    emit("person_added", "people", user=pid, role=role)


def get(pid: str) -> dict:
    with db(SCHEMA) as c:
        r = c.execute("SELECT id,name,role,phone,manager FROM people WHERE id=? AND active=1", (pid,)).fetchone()
    if not r:
        raise PeopleError(f"{pid} 不在通讯录中，或已停用")
    return dict(r)


def listing() -> list[dict]:
    with db(SCHEMA) as c:
        return rows(c.execute("SELECT id,name,role,phone,manager,active FROM people ORDER BY id"))


def deactivate(pid: str) -> None:
    with db(SCHEMA) as c:
        c.execute("UPDATE people SET active=0 WHERE id=?", (pid,))
    from .offboarding import unsettled
    emit("person_deactivated", "people", user=pid, unsettled=[f"{x['kind']}:{x['id']}" for x in unsettled(pid)])


def exception_until(kind: str, item: str, owner: str) -> float | None:
    """End of an approved exception that is still valid. It counts for this owner only."""
    with db(SCHEMA) as c:
        r = c.execute("SELECT until FROM owner_exceptions WHERE kind=? AND item=? AND owner=? AND until>?", (kind, item, owner, time.time())).fetchone()
    return r and r["until"]


def accountable(kind: str, item: str, owner: str) -> bool:
    """True while somebody answers for the item: its owner is active, or a person accepted the gap for a limited time."""
    with db(SCHEMA) as c:
        return bool(c.execute("SELECT 1 FROM people WHERE id=? AND active=1", (owner,)).fetchone()) or exception_until(kind, item, owner) is not None


def accept_absent_owner(kind: str, item: str, owner: str, by: str, days: int, reason: str) -> None:
    if get(by)["role"] not in ("security", "admin") or by == owner:
        raise PeopleError("例外要由负责人以外的安全角色批准")
    if not 1 <= days <= EXCEPTION_DAYS or not reason.strip():
        raise PeopleError(f"例外要写理由，期限为 1–{EXCEPTION_DAYS} 天")
    with db(SCHEMA) as c:
        c.execute("INSERT OR REPLACE INTO owner_exceptions VALUES(?,?,?,?,?,?)", (kind, item, owner, time.time() + days * 86400, by, reason))
    record_approval("absent_owner", f"{kind}:{item}", by, "people", owner=owner, days=days, reason=reason)


def authenticate(pid: str, passphrase: str) -> dict | None:
    """Five failures in 15 minutes lock the account for that window."""
    with db(SCHEMA) as c:
        fails = c.execute("SELECT count(*) FROM login_failures WHERE person=? AND at>?", (pid, time.time() - 900)).fetchone()[0]
        r = c.execute("SELECT * FROM people WHERE id=? AND active=1", (pid,)).fetchone()
        salt, want = (r["salt"], r["hash"]) if r else (b"0" * 16, b"")
        ok = hmac.compare_digest(_hash(passphrase, salt), want) and fails < 5
        if not ok:
            c.execute("INSERT INTO login_failures VALUES(?,?)", (pid, time.time()))
    if not ok:
        emit("login_failed", "people", user=pid)
        return None
    return get(pid)


def at_terminal() -> bool:
    """An agent's shell has no terminal."""
    return sys.stdin.isatty() and sys.stdout.isatty()


def human_types(phrase: str, prompt: str) -> str | None:
    """What a person typed, "" for Enter or Ctrl-C. None without a terminal."""
    if not at_terminal():
        return None
    try:
        return input(f"{prompt}\n输入 {phrase} 确认，直接回车表示不同意：").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return ""


def human_confirms(phrase: str, prompt: str) -> bool:
    """Only a person at a terminal may override a verdict."""
    return human_types(phrase, prompt) == phrase


def record_approval(kind: str, subject: str, person: str, component: str, **fields) -> None:
    """Every yes of a person is this one event. UC-09 counts it, so a new kind needs no new rule."""
    emit("human_approval", component, kind=kind, subject=subject, approver=person, **fields)


def login(pid: str) -> dict:
    """Log a person in at the terminal. An agent's shell has no terminal and no passphrase."""
    if not (sys.stdin.isatty() and sys.stderr.isatty()):
        raise PeopleError("这一步必须由本人在终端中完成")
    person = authenticate(pid, getpass.getpass(f"{pid} 的口令："))
    if not person:
        raise PeopleError("口令错误，或账号已锁定")
    return person


def register(sub) -> None:
    p = sub.add_parser("people", help="人员与审批身份")
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("add")
    x.add_argument("id")
    x.add_argument("--name", required=True)
    x.add_argument("--role", choices=sorted(ROLES), required=True)
    x.add_argument("--phone", required=True, help="登记的回拨号码")
    x.add_argument("--manager", default="")
    x.add_argument("--by", help="办理的管理员；目录为空时，第一个人必须是 admin，不需要 --by")
    s.add_parser("list")
    x = s.add_parser("deactivate")
    x.add_argument("id")
    x.add_argument("--by", required=True, help="办理的管理员")

    def admin(by: str | None) -> None:
        """Roles and callback numbers are the roots of trust of approvals (K22): only a logged-in admin changes the directory."""
        if not by:
            raise PeopleError("需要 --by <管理员>")
        if login(by)["role"] != "admin":
            raise PeopleError("只有 admin 可以增加或停用人员")

    def run(a) -> int:
        if a.action == "add":
            if not sys.stdin.isatty():
                raise PeopleError("口令必须由本人在终端中输入")
            if listing():
                admin(a.by)
            elif a.role != "admin":
                raise PeopleError("目录为空：第一个人必须是 admin")
            first = getpass.getpass("设置口令：")
            if first != getpass.getpass("再输入一次："):
                raise PeopleError("两次输入不一致")
            add(a.id, a.name, a.role, a.phone, first, a.manager)
        elif a.action == "deactivate":
            admin(a.by)
            deactivate(a.id)
            from .offboarding import unsettled
            if left := unsettled(a.id):
                print(f"还有 {len(left)} 项没有核销，其中的身份和任务已不能使用。查看：adss offboard list {a.id}")
        else:
            for r in listing():
                print(f"{r['id']:<14}{r['name']:<12}{r['role']:<10}{r['phone']:<18}{'' if r['active'] else '已停用'}")
        return 0
    p.set_defaults(fn=run)
