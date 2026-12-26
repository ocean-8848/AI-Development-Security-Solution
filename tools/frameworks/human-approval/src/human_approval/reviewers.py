"""Human identities for approvals and reviews. An agent identity (K12) can never log in here."""
from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import os
import re
import secrets
import sys
import time
from collections.abc import Callable

from inspection_runtime.data_types import home
from inspection_runtime.state_store import db, emit, rows

ROLES = {"admin", "security", "reviewer", "finance", "helpdesk", "business", "employee"}
SCHEMA = """CREATE TABLE IF NOT EXISTS people(id TEXT PRIMARY KEY, name TEXT, role TEXT, phone TEXT, manager TEXT, salt BLOB, hash BLOB,
 active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS login_failures(person TEXT, at REAL);
CREATE TABLE IF NOT EXISTS recovery_codes(person TEXT PRIMARY KEY, salt BLOB, hash BLOB, made REAL);
CREATE TABLE IF NOT EXISTS owner_exceptions(kind TEXT, item TEXT, owner TEXT, until REAL, by TEXT, reason TEXT, PRIMARY KEY(kind, item));"""
EXCEPTION_DAYS = 30
EXCEPTION_ROLES = ("security", "admin")
LOGIN_SECONDS = 3600
LOCK_SECONDS, LOCK_FAILURES = 900, 5
_logins: dict[tuple[str, str], float] = {}  # (state directory, person) → end of the login. It lives in this process only and is written nowhere


class PeopleError(ValueError):
    pass


def _hash(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(passphrase.encode(), salt=salt, n=2**14, r=8, p=1)


def _listed(by: str | None, what: str, *roles: str) -> dict:
    """The entry of somebody who is in the directory and has one of these roles. It does not say that they are the one who asks."""
    if not by:
        raise PeopleError(f"{what}：必须写明由谁办理")
    person = get(by)
    if roles and person["role"] not in roles:
        raise PeopleError(f"{what}：只有 {'、'.join(roles)} 可以办理，{by} 的角色是 {person['role']}")
    return person


def logged_in(pid: str | None) -> bool:
    """Whether this person gave their passphrase in this process, less than LOGIN_SECONDS ago."""
    return _logins.get((str(home()), pid or ""), 0) > time.time()


def require(by: str | None, what: str, *roles: str, job: Callable[[str], bool] | None = None) -> dict:
    """The caller of a step that not everybody may do: logged in here, and in one of these roles. A name alone proves nothing, everybody can write one.
    The step itself asks, not only its command: code can call it without the command.
    `job`: only for a step that may run without a person. It tells whether this process proved to be the job that an admin allowed exactly this step, see task_identity.running()."""
    if job and by and job(by):
        return {"id": by, "role": "task"}
    person = _listed(by, what, *roles)
    if not logged_in(by):
        raise PeopleError(f"{what}：{by} 没有在这里登录。只写人员编号不能证明是本人")
    return person


def require_here(by: str | None, what: str, *roles: str) -> None:
    """As require(), or the person at this terminal under the account of the operating system: a gateway on one's own computer has no directory."""
    if not (by and by == getpass.getuser() and at_terminal()):
        require(by, what, *roles)


def _somebody_here(roles: tuple[str, ...]) -> str:
    """Who logged in here last and has one of these roles now, or "". Without a directory: the person at this terminal."""
    with db(SCHEMA) as c:
        empty = not c.execute("SELECT 1 FROM people").fetchone()
    if empty:
        return account() if at_terminal() else ""
    here = [pid for (place, pid) in _logins if place == str(home()) and logged_in(pid) and (holds(pid, *roles) if roles else active(pid))]
    return here[-1] if here else ""


def here(what: str, *roles: str) -> str:
    """For a step that takes no name: the person who logged in in this process. On a computer whose directory is empty, the person at the terminal.
    An agent's shell and a scheduled job have neither."""
    if who := _somebody_here(roles):
        return who
    raise PeopleError(f"{what}：需要先登录{f'，角色是 {chr(0x3001).join(roles)}' if roles else ''}")


def present(*roles: str) -> str:
    """As here(), but "" when nobody is. For a step that may do part of its work without a person."""
    return _somebody_here(roles)


def account() -> str:
    """The account of the operating system that runs this. For the record of a step that asks nobody, because it only stops something."""
    try:
        return getpass.getuser()
    except (KeyError, OSError):  # a container without an entry for its user
        return str(os.getuid())


def sign_in(pid: str, passphrase: str) -> dict:
    """Check the passphrase and remember in this process who is here. Not for a service that many people use: there, everybody would be this person."""
    person = authenticate(pid, passphrase)
    if not person:
        raise PeopleError("口令错误，或账号已锁定（15 分钟内错 5 次，过后自动解除）。忘了口令时：admin 用 reviewer-directory recover <编号>，其他人由 admin 运行 reviewer-directory reset-passphrase <编号> --by <admin>")
    _enter_login(pid)
    return person


def _enter_login(pid: str) -> None:
    _logins.pop((str(home()), pid), None)  # the latest login stands last
    _logins[(str(home()), pid)] = time.time() + LOGIN_SECONDS


def sign_out() -> None:
    """Nobody is logged in in this process any more."""
    _logins.clear()


def add(pid: str, name: str, role: str, phone: str, passphrase: str, manager: str = "", by: str = "") -> str:
    """`by`: the admin who does it. Only the first person needs none, and that one is an admin. Returns the recovery code of the first person, else "". It is shown once."""
    with db(SCHEMA) as c:
        if first := not c.execute("SELECT 1 FROM people").fetchone():
            if role != "admin":
                raise PeopleError("目录为空：第一个人必须是 admin")
        else:
            require(by, "增加人员", "admin")
        _enter(pid, name, role, phone, passphrase, manager)
        code = _new_code(c, pid) if first else ""
    if first:  # who opens the directory has just chosen this passphrase here
        _enter_login(pid)
    return code


def _enter(pid: str, name: str, role: str, phone: str, passphrase: str, manager: str = "") -> None:
    """Write the entry. add() decides whether that is allowed."""
    if role not in ROLES:
        raise PeopleError(f"角色必须是：{'、'.join(sorted(ROLES))}")
    if ":" in pid:
        raise PeopleError("人员编号不能含冒号：task: 和 agent: 开头的是程序，不是人")
    _long_enough(passphrase)
    salt = secrets.token_bytes(16)
    with db(SCHEMA) as c:
        if c.execute("SELECT 1 FROM people WHERE id=?", (pid,)).fetchone():
            raise PeopleError(f"{pid} 已存在")
        c.execute("INSERT INTO people(id,name,role,phone,manager,salt,hash) VALUES(?,?,?,?,?,?,?)",
                  (pid, name, role, phone, manager, salt, _hash(passphrase, salt)))
    emit("person_added", "people", user=pid, role=role)


def _long_enough(passphrase: str) -> None:
    if len(passphrase) < 12:
        raise PeopleError("口令至少 12 个字符")


# ---------- a passphrase that is forgotten ----------

def _new_code(c, pid: str) -> str:
    """128 bits, in groups that a person can copy to paper. Only its hash is kept, and the code before it stops working."""
    code, salt = secrets.token_hex(16), secrets.token_bytes(16)
    c.execute("INSERT OR REPLACE INTO recovery_codes VALUES(?,?,?,?)", (pid, salt, _hash(code, salt), time.time()))
    return "-".join(code[i:i + 4] for i in range(0, 32, 4))


def _change(c, pid: str, passphrase: str) -> None:
    salt = secrets.token_bytes(16)
    c.execute("UPDATE people SET salt=?, hash=? WHERE id=?", (salt, _hash(passphrase, salt), pid))
    c.execute("DELETE FROM login_failures WHERE person IN (?,?)", (pid, f"recovery:{pid}"))
    _logins.pop((str(home()), pid), None)


def recovery_code(by: str) -> str:
    """A new code for this admin, for example because the paper is lost or the directory is from a version without codes."""
    require(by, "生成恢复码", "admin")
    with db(SCHEMA) as c:
        code = _new_code(c, by)
    emit("recovery_code_made", "people", user=by)
    return code


def recover(pid: str, code: str, passphrase: str) -> str:
    """An admin who forgot the passphrase proves with the code who they are. The code works once; returns the next one. Wrong codes lock this way, and not the login."""
    _long_enough(passphrase)
    typed, key = "".join(x for x in code.lower() if x in "0123456789abcdef"), f"recovery:{pid}"
    with db(SCHEMA) as c:
        r = c.execute("SELECT r.salt, r.hash FROM recovery_codes r JOIN people p ON p.id=r.person WHERE p.id=? AND p.active=1 AND p.role='admin'", (pid,)).fetchone()
        salt, want = (r["salt"], r["hash"]) if r else (b"0" * 16, b"")
        if ok := hmac.compare_digest(_hash(typed, salt), want) and not _locked(c, key):
            _change(c, pid, passphrase)
            following = _new_code(c, pid)
        else:
            c.execute("INSERT INTO login_failures VALUES(?,?)", (key, time.time()))
    if not ok:
        emit("login_failed", "people", user=pid, how="recovery_code")
        raise PeopleError("恢复码不对、已经用过，或 15 分钟内错了 5 次。只有在职的 admin 有恢复码；其他人由一名 admin 运行 reviewer-directory reset-passphrase <人员> --by <admin>")
    emit("passphrase_reset", "people", user=pid, by=pid, how="recovery_code", severity="high", account=account())
    return following


def reset_passphrase(pid: str, passphrase: str, by: str) -> None:
    """Another admin lets a person choose a new passphrase. The recovery code of this person ends too: whoever had the old secrets has nothing left."""
    require(by, "重置口令", "admin")
    if by == pid:
        raise PeopleError("不能重置自己的口令。忘了时用恢复码：reviewer-directory recover <自己的编号>；或由另一名 admin 办理")
    _long_enough(passphrase)
    get(pid)
    with db(SCHEMA) as c:
        _change(c, pid, passphrase)
        c.execute("DELETE FROM recovery_codes WHERE person=?", (pid,))
    emit("passphrase_reset", "people", user=pid, by=by, how="admin", severity="medium", account=account())


def _locked(c, key: str) -> bool:
    return c.execute("SELECT count(*) FROM login_failures WHERE person=? AND at>?", (key, time.time() - LOCK_SECONDS)).fetchone()[0] >= LOCK_FAILURES


def locked() -> list[str]:
    """Who cannot log in now because of wrong passphrases."""
    with db(SCHEMA) as c:
        return [r[0] for r in c.execute("SELECT person FROM login_failures WHERE at>? GROUP BY person HAVING count(*)>=? ORDER BY person", (time.time() - LOCK_SECONDS, LOCK_FAILURES))]


def get(pid: str) -> dict:
    with db(SCHEMA) as c:
        r = c.execute("SELECT id,name,role,phone,manager FROM people WHERE id=? AND active=1", (pid,)).fetchone()
    if not r:
        raise PeopleError(f"{pid} 不在通讯录中，或已停用")
    return dict(r)


def active(pid: str | None) -> bool:
    """Whether this person is still here. What somebody approved for a time counts only as long as this is true (USE-16)."""
    with db(SCHEMA) as c:
        return bool(c.execute("SELECT 1 FROM people WHERE id=? AND active=1", (pid,)).fetchone())


def holds(pid: str | None, *roles: str) -> bool:
    """Whether this person is here and has one of these roles now. What somebody approved in a role counts only as long as they have it."""
    with db(SCHEMA) as c:
        r = c.execute("SELECT role FROM people WHERE id=? AND active=1", (pid,)).fetchone()
    return bool(r) and r["role"] in roles


def listing() -> list[dict]:
    with db(SCHEMA) as c:
        return rows(c.execute("SELECT id,name,role,phone,manager,active FROM people ORDER BY id"))


def deactivate(pid: str, by: str, unsettled: Callable[[str], list[dict]]) -> list[dict]:
    """`unsettled` tells what the person leaves behind. It is asked afterwards, and the answer goes into the same event. Use offboarding.deactivate()."""
    require(by, "停用人员", "admin")
    with db(SCHEMA) as c:
        if not c.execute("SELECT 1 FROM people WHERE active=1 AND role='admin' AND id<>?", (pid,)).fetchone():  # `by` is an admin, so this is the same person
            raise PeopleError("这是最后一名 admin。先增加另一名")
        c.execute("UPDATE people SET active=0 WHERE id=?", (pid,))
    left = unsettled(pid)
    emit("person_deactivated", "people", user=pid, by=by, unsettled=[f"{x['kind']}:{x['id']}" for x in left])
    return left


def change_role(pid: str, role: str, by: str, unsettled: Callable[[str], list[dict]]) -> list[dict]:
    """The person stays, with another job. What rests on their yes in the old role stops to count at once, unless the new role may give it too.
    Nothing that they signed before gets more weight. `unsettled` as in deactivate(). Use offboarding.change_role()."""
    require(by, "改变角色", "admin")
    if by == pid:
        raise PeopleError("不能改变自己的角色，由另一名 admin 办理")
    if role not in ROLES:
        raise PeopleError(f"角色必须是：{'、'.join(sorted(ROLES))}")
    old = get(pid)["role"]
    if role == old:
        raise PeopleError(f"{pid} 的角色已经是 {role}")
    with db(SCHEMA) as c:
        c.execute("UPDATE people SET role=? WHERE id=?", (role, pid))
    left = unsettled(pid)
    emit("person_role_changed", "people", user=pid, role_before=old, role=role, by=by, unsettled=[f"{x['kind']}:{x['id']}" for x in left])
    return left


def exception_until(kind: str, item: str, owner: str) -> float | None:
    """End of an approved exception that is still valid. It counts for this owner only, and only while the person who approved it is here and may approve it."""
    with db(SCHEMA) as c:
        r = c.execute("SELECT until FROM owner_exceptions WHERE kind=? AND item=? AND owner=? AND until>? "
                      f"AND by IN (SELECT id FROM people WHERE active=1 AND role IN ({','.join('?' * len(EXCEPTION_ROLES))}))", (kind, item, owner, time.time(), *EXCEPTION_ROLES)).fetchone()
    return r and r["until"]


def exceptions_by(pid: str) -> list[dict]:
    """The exceptions that this person approved and that have not ended."""
    with db(SCHEMA) as c:
        return rows(c.execute("SELECT kind, item, owner, until FROM owner_exceptions WHERE by=? AND until>? ORDER BY kind, item", (pid, time.time())))


def withdraw_exception(kind: str, item: str, by: str, reason: str) -> None:
    require(by, "撤回例外")
    with db(SCHEMA) as c:
        if not c.execute("DELETE FROM owner_exceptions WHERE kind=? AND item=?", (kind, item)).rowcount:
            raise PeopleError(f"没有这条例外：{kind}:{item}")
    emit("exception_withdrawn", "people", item=f"{kind}:{item}", user=by, reason=reason)


def accountable(kind: str, item: str, owner: str) -> bool:
    """True while somebody answers for the item: its owner is active, or a person accepted the gap for a limited time."""
    with db(SCHEMA) as c:
        return active(owner) or exception_until(kind, item, owner) is not None


def accept_absent_owner(kind: str, item: str, owner: str, by: str, days: int, reason: str, change: str = "") -> None:
    require(by, "批准例外", *EXCEPTION_ROLES)
    if by == owner:
        raise PeopleError("例外要由负责人以外的安全角色批准")
    if not 1 <= days <= EXCEPTION_DAYS or not reason.strip():
        raise PeopleError(f"例外要写理由，期限为 1–{EXCEPTION_DAYS} 天")
    with db(SCHEMA) as c:
        c.execute("INSERT OR REPLACE INTO owner_exceptions VALUES(?,?,?,?,?,?)", (kind, item, owner, time.time() + days * 86400, by, reason))
    record_approval("absent_owner", f"{kind}:{item}", by, "people", change, owner=owner, days=days, reason=reason)


def authenticate(pid: str, passphrase: str) -> dict | None:
    """Five failures in 15 minutes lock the account for that window."""
    with db(SCHEMA) as c:
        r = c.execute("SELECT * FROM people WHERE id=? AND active=1", (pid,)).fetchone()
        salt, want = (r["salt"], r["hash"]) if r else (b"0" * 16, b"")
        ok = hmac.compare_digest(_hash(passphrase, salt), want) and not _locked(c, pid)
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


def _change_number(text: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][\w.#/!-]{0,63}", text):
        raise argparse.ArgumentTypeError("变更单号只含字母、数字和 _ . # / ! -，最多 64 个字符，例如 CHG-1234")
    return text


def change_option(p) -> None:
    """For a command that writes an exception down. The number is what the person says: nothing here asks the ticket system for it."""
    p.add_argument("--change", type=_change_number, metavar="变更单号", help="这次放行属于哪个变更，例如 CHG-1234。写同一单号的几次放行，检测规则只算一次")


def record_approval(kind: str, subject: str, person: str, component: str, change: str = "", **fields) -> None:
    """Every yes of a person is this one event. UC-09 counts it, so a new kind needs no new rule. `team`: whom the person reports to, so that UC-31 sees people who share.
    `change`: the ticket behind it. The rules that look at habits count one change once."""
    with db(SCHEMA) as c:
        r = c.execute("SELECT manager FROM people WHERE id=?", (person,)).fetchone()
    emit("human_approval", component, kind=kind, subject=subject, approver=person, approver_team=(r["manager"] or "") if r else "", **({"change": change} if change else {}), **fields)


def login(pid: str) -> dict:
    """Log a person in at the terminal. An agent's shell has no terminal and no passphrase."""
    if not (sys.stdin.isatty() and sys.stderr.isatty()):
        raise PeopleError("这一步必须由本人在终端中完成。经 ssh 运行时写 ssh -t。没有人在场的定时任务，看 reviewer-directory task-identity list 中能不能交给任务身份")
    person = sign_in(pid, getpass.getpass(f"{pid} 的口令："))
    emit("login", "people", user=pid, account=account())
    return person


def by_option(p) -> None:
    """The argument of a command whose function asks here()."""
    p.add_argument("--by", default="", help="办理人，本人在终端登录。人员目录为空时可以省略，由终端前的人办理")


def login_as(by: str) -> None:
    if by:
        login(by)


def two_people(by: str, approver: str, what: str, item: str, reason: str, *roles: str) -> None:
    """A step that shows who somebody is, or what they said: one person asks, another one agrees, and both log in here. A refusal is in the log too."""
    try:
        if not reason.strip():
            raise PeopleError(f"{what}：需要写明理由")
        for who in (by, approver):
            _listed(who, what, *roles)
        if by == approver:
            raise PeopleError(f"{what}：申请人和批准人必须是两个人")
        for who in (by, approver):
            login(who)
    except PeopleError as e:
        emit("two_people_refused", "people", step=what, item=item, user=by or "", approver=approver or "", reason=str(e))
        raise
