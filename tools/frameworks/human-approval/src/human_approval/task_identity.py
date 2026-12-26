"""A job that runs when nobody is there. An admin who logged in allows one command with fixed arguments, for some months, to one account of the operating system.

Only the steps in ALLOWED can be given away. They bring data from one place to another. A step that needs the judgement of a person is not in the list: to approve, release or resume
something, or to give somebody an identity. issue() refuses it, and the function behind such a step does not ask running(), so a job could not do it with a credential either.

What it does not stop: a program under the same account can read the credential, and it can write the state directory itself. The job needs an account of its own."""
from __future__ import annotations

import json
import os
import platform
import re
import secrets
import shlex
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple

from inspection_runtime.data_types import home, printable
from inspection_runtime.state_store import Audit, db, emit, now_iso, rows, sha
from . import reviewers

SCHEMA = """CREATE TABLE IF NOT EXISTS task_identities(name TEXT PRIMARY KEY, words TEXT, secret TEXT, by TEXT, account TEXT, host TEXT, hours TEXT, created REAL, expires REAL, revoked REAL);"""


class Job(NamedTuple):
    does: str
    options: frozenset[str] = frozenset()  # that may be fixed in the identity. Every other one is refused
    files: int = 0  # how many paths it takes


_INVENTORY = "endpoint-inventory"
EXPECTED, CONTACTS, TOKENS = _INVENTORY + " expected-devices", _INVENTORY + " contacts", _INVENTORY + " enrollment-tokens"
RETRY = "python -m human_approval.result_retry"
ALLOWED = {
    EXPECTED: Job("更新公司的设备总表", frozenset({"--jamf", "--token-path", "--inventory-path"}), 1),
    CONTACTS: Job("更新人员联系方式的对照表", files=1),
    TOKENS: Job("给在册、还没有登记的设备生成一次性登记令牌", frozenset({"--out", "--hours"})),
    RETRY: Job("重新发送被接收端拒绝的检查结果"),
}
MAX_DAYS, SOON = 180, 14
_running: dict[tuple[str, str], tuple[str, float]] = {}  # (state directory, who) → (command, until). In this process only, as a login


def _command(words: list[str]) -> str:
    return next((c for c in ALLOWED if words[:len(c.split())] == c.split()), "")


def _fixed(line: str) -> list[str]:
    """The words of the command line, when all of them may be given to a job."""
    words = shlex.split(line)
    if not (command := _command(words)):
        raise ValueError(f"这条命令不能交给任务身份：{printable(' '.join(words[:4]), 80)}。只有：{'；'.join(f'{c}（{x.does}）' for c, x in ALLOWED.items())}。批准、放行、恢复和签发身份要由人办理")
    job, rest, files = ALLOWED[command], words[len(command.split()):], 0
    while rest:
        word = rest.pop(0)
        if not word.startswith("-"):
            value, path, files = word, True, files + 1
        elif word in job.options and rest:
            value, path = rest.pop(0), word == "--out"
        else:
            raise ValueError(f"{command} 的任务身份不能带 {printable(word, 40)}。可以写：{'、'.join(sorted(job.options)) or '没有选项'}")
        if path and not value.startswith("/"):
            raise ValueError("文件要写绝对路径：定时任务的当前目录不固定")
    if files > job.files:
        raise ValueError(f"{command} 最多写 {job.files} 个文件")
    return words


def _hours(text: str) -> str:
    if not (m := re.fullmatch(r"(\d{1,2})-(\d{1,2})", text)) or max(int(m[1]), int(m[2])) > 23:
        raise ValueError("--hours 写预计运行的时段，例如 18-19，表示 UTC 18:00 到 19:59。北京时间减 8 小时")
    return text


def issue(name: str, line: str, hours: str, days: int, out: Path, by: str | None, host: str = "") -> Path:
    """Write the credential, readable by the account that runs this. The same name again gives a new one, and the old one stops working."""
    reviewers.require(by, "签发任务身份", "admin")
    if not re.fullmatch(r"[A-Za-z0-9][\w.-]{0,60}", name):
        raise ValueError("任务的名称只能用字母、数字、点、下划线和连字符")
    if not 1 <= days <= MAX_DAYS:
        raise ValueError(f"有效期是 1 到 {MAX_DAYS} 天")
    words, hours, host, secret = _fixed(line), _hours(hours), host or platform.node(), secrets.token_urlsafe(32)
    out.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    out.unlink(missing_ok=True)
    with os.fdopen(os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
        json.dump({"task": name, "secret": secret}, f)
    with db(SCHEMA) as c:
        c.execute("INSERT OR REPLACE INTO task_identities VALUES(?,?,?,?,?,?,?,?,?,NULL)", (name, json.dumps(words, ensure_ascii=False), sha(secret), by, reviewers.account(), host, hours, time.time(), time.time() + days * 86400))
    emit("task_identity_issued", "people", task=name, command=_command(words), user=by, days=days, host=host, hours=hours, account=reviewers.account())
    return out


def revoke(name: str, reason: str) -> None:
    """The job stops. It asks nobody, like every step that only stops something."""
    with db(SCHEMA) as c:
        if not c.execute("UPDATE task_identities SET revoked=? WHERE name=? AND revoked IS NULL", (time.time(), name)).rowcount:
            raise KeyError(f"有效的任务身份 {name}")
    emit("task_identity_revoked", "people", task=name, reason=reason, account=reviewers.account())


def _state(r: dict) -> str:
    if r["revoked"]:
        return "已吊销"
    if r["expires"] <= time.time():
        return "已到期"
    return "有效" if reviewers.holds(r["by"], "admin") else "签发人已不是在职的 admin"


def listing() -> list[dict]:
    with db(SCHEMA) as c:
        found = rows(c.execute("SELECT * FROM task_identities ORDER BY name"))
    used = {e.get("task"): e["time"] for e in Audit().read() if e.get("event") == "task_identity_used"}
    return [{k: r[k] for k in ("name", "by", "account", "host", "hours", "expires")} | {"line": shlex.join(json.loads(r["words"])), "state": _state(r), "used": used.get(r["name"], "")} for r in found]


def _secret(file: Path) -> tuple[str, str]:
    with os.fdopen(os.open(file, os.O_RDONLY | os.O_NOFOLLOW), encoding="utf-8") as f:
        st = os.fstat(f.fileno())
        if st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise reviewers.PeopleError(f"{file} 只能由运行任务的账号拥有和读取：chown {reviewers.account()}，chmod 600")
        try:
            d = json.load(f)
            return str(d["task"]), str(d["secret"])
        except (ValueError, KeyError, TypeError):
            raise ValueError(f"{file} 不是任务身份的凭证文件") from None


def _without_credential(argv: list[str]) -> list[str]:
    out = list(argv)
    if "--task-identity" in out:
        i = out.index("--task-identity")
        del out[i:i + 2]
    return [x for x in out if not x.startswith("--task-identity=")]


def use(file: Path, command: str, argv: list[str] | None = None) -> str:
    """Prove that this process is the job, for this command with exactly the arguments that the admin fixed. Returns the name for the log. Every use is in the log, also a refused one."""
    name, secret = _secret(file)
    with db(SCHEMA) as c:
        found = rows(c.execute("SELECT * FROM task_identities WHERE name=? AND secret=?", (name, sha(secret))))
    about = {"task": printable(name, 60), "command": command, "host": platform.node(), "account": reviewers.account()}
    words = [*command.split(), *_without_credential(sys.argv[len(command.split()):] if argv is None else argv)]
    why = "凭证无效，可能已经重新签发" if not found else _state(found[0]) if _state(found[0]) != "有效" else \
        "命令或参数与签发时不同" if json.loads(found[0]["words"]) != words else "运行的账号与签发时不同" if found[0]["account"] != about["account"] else ""
    if why:
        emit("task_identity_refused", "people", **about, reason=why, severity="medium")
        raise reviewers.PeopleError(f"任务身份 {about['task']} 不能使用：{why}。由管理员查看 reviewer-directory task-identity list，需要时重新签发")
    first, last = map(int, found[0]["hours"].split("-"))
    hour = int(now_iso()[11:13])
    odd = [x for x, bad in (("机器", about["host"] != found[0]["host"]), ("时间", not (first <= hour <= last if first <= last else hour >= first or hour <= last))) if bad]
    emit("task_identity_used", "people", **about, unexpected=odd, severity="high")
    if (left := (found[0]["expires"] - time.time()) / 86400) < SOON:
        print(f"任务身份 {name} 还有 {left:.0f} 天到期。由管理员重新签发", file=sys.stderr)
    who = f"task:{name}"
    _running[(str(home()), who)] = (command, time.time() + reviewers.LOGIN_SECONDS)
    return who


def running(command: str) -> Callable[[str], bool]:
    """For reviewers.require(…, job=…): whether `by` is a job that proved itself in this process for this command."""
    def is_it(by: str) -> bool:
        have, until = _running.get((str(home()), by), ("", 0.0))
        return have == command and until > time.time()
    return is_it


def option(p) -> None:
    """The arguments of a command that a person or a job runs: exactly one of the two."""
    who = p.add_mutually_exclusive_group(required=True)
    who.add_argument("--by", metavar="ADMIN", help="办理的管理员，要在终端登录")
    who.add_argument("--task-identity", type=Path, metavar="FILE", help="没有人在场时：任务身份的凭证文件，由 reviewer-directory task-identity issue … 签发")


def who_runs(a, command: str) -> str:
    if a.task_identity:
        return use(a.task_identity, command)
    reviewers.login(a.by)
    return a.by
