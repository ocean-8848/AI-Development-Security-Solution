"""K07 who is logged in on the approval page. Many people use one process there, so the login of reviewers.login(), which counts for the whole process, does not fit.

A session exists only after somebody proved who they are, with their passphrase or with the company login. Its number is the proof: State.resolve() takes it, never a name
alone. Kept in memory only, so a restart ends every login."""
from __future__ import annotations

import secrets
import time

from human_approval import reviewers
from inspection_runtime.state_store import sha

IDLE, LONGEST = 15 * 60, 60 * 60  # seconds a login lasts without use, and at most
_open: dict[str, dict] = {}       # digest of the number -> person, until, seen


def with_passphrase(pid: str, passphrase: str) -> str | None:
    """The number of a new session, or None: the same answer for a wrong name, a wrong passphrase and a locked account."""
    who = reviewers.authenticate(pid, passphrase)
    return _start(who["id"]) if who else None


def with_company(login, code: str, state: str) -> str:
    """`login`: company_login() of other_tools. The caller has compared `state` with the cookie of this browser. Raises the errors of `login`."""
    return _start(reviewers.get(login.finish(code, state)["id"])["id"])


def _start(pid: str) -> str:
    """Always a new number, so nobody can prepare a session for another person."""
    now, token = time.time(), secrets.token_urlsafe(32)
    for k in [k for k, v in list(_open.items()) if v["until"] <= now]:
        _open.pop(k, None)
    _open[sha(token)] = {"person": pid, "until": now + LONGEST, "seen": now}
    return token


def person(token: str) -> dict | None:
    """The directory entry of who is logged in with this number. A person who left is out at once."""
    s, now = _open.get(sha(token)), time.time()
    if not s:
        return None
    if now > s["until"] or now - s["seen"] > IDLE or not reviewers.active(s["person"]):
        close(token)
        return None
    s["seen"] = now
    return reviewers.get(s["person"])


def require(token: str, by: str, what: str) -> dict:
    """As reviewers.require(): `by` is logged in, here with the session of this number."""
    who = person(token)
    if not who or who["id"] != by:
        raise reviewers.PeopleError(f"{what}：{by} 没有在审批页面登录，或登录已过期")
    return who


def close(token: str) -> None:
    _open.pop(sha(token), None)
