"""K12 what a person may do with a resource. A call passes only when the agent AND the person it works for have the right (IAM-02)."""
from __future__ import annotations

from human_approval import reviewers
from inspection_runtime.data_types import printable
from inspection_runtime.state_store import db, emit, rows
from . import agent_identities
from .agent_identities import IdentityError

SCHEMA = "CREATE TABLE IF NOT EXISTS user_grants(who TEXT, audience TEXT, scope TEXT, PRIMARY KEY(who, audience, scope))"
DECIDERS = ("security", "admin")


def grant_user(who: str, audience: str, scopes: list[str], by: str, remove: bool = False) -> None:
    """What a person (`ann`) or a role (`role:employee`) may do. Nobody grants to themselves."""
    boss = reviewers.require(by, "给人员授权", *DECIDERS)
    agent_identities.check_names(audience, scopes)
    if who.startswith("role:"):
        if who[5:] not in reviewers.ROLES:
            raise IdentityError(f"未知的角色：{printable(who, 60)}")
    elif not remove:
        reviewers.get(who)
    if not remove and who in (by, f"role:{boss['role']}"):
        raise IdentityError("不能给自己或自己的角色授权（IAM-08）")
    with db(SCHEMA) as c:
        if remove:
            c.executemany("DELETE FROM user_grants WHERE who=? AND audience=? AND scope=?", [(who, audience, s) for s in scopes])
        else:
            c.executemany("INSERT OR IGNORE INTO user_grants VALUES(?,?,?)", [(who, audience, s) for s in scopes])
    if remove:
        emit("person_right_removed", "identity", person=who, audience=audience, scopes=sorted(scopes), user=by)
    else:
        reviewers.record_approval("person_right", who, by, "identity", audience=audience, scopes=sorted(scopes))


def listing() -> list[dict]:
    with db(SCHEMA) as c:
        return rows(c.execute("SELECT who, audience, scope FROM user_grants ORDER BY who, audience, scope"))


def user_scopes(person: dict, audience: str) -> set[str]:
    return {r["scope"] for r in listing() if r["audience"] == audience and r["who"] in (person["id"], f"role:{person['role']}")}


def authorise(token: str | None, right: str, audience: str, person: str | None = None, user_rights=None) -> dict:
    """Allowed only when the agent AND the person it works for both have `right` (a tool name or a scope). Returns user, agent, chain, jti.
    person: the login that came with the request; the agent's token must be for the same person.
    user_rights: function from the person to a collection of rights, for a resource with its own role table. Default: grant_user()."""
    if not token:
        raise IdentityError("没有 Agent 令牌")
    t = agent_identities.check(token, audience, strict=True)
    agent, why = t["act"]["sub"], ""
    if not agent_identities.for_person(t):
        why = "令牌不代表任何用户"
    elif person is not None and t["sub"] != person:
        why = "Agent 令牌和登录的用户不是同一个人"
    elif right not in t["scope"].split(" "):
        why = f"Agent {agent} 没有权限 {right}"
    else:
        who = reviewers.get(t["sub"])
        have = user_rights(who) if user_rights else user_scopes(who, audience)
        if not isinstance(have, (set, frozenset, list, tuple)) or right not in have:  # `in` on a text would match a part of a name
            why = f"用户 {t['sub']} 没有权限 {right}"
    if why:
        emit("authorise_denied", "identity", agent=agent, user=t["sub"], audience=audience, right=right, reason=why)
        raise IdentityError(printable(why, 200))
    return {"user": t["sub"], "agent": agent, "chain": agent_identities.chain(t), "jti": t["jti"]}


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    for name, text in (("grant", "写明一个人或一个角色能做什么，与 Agent 的授权取交集"), ("remove", "收回")):
        x = s.add_parser(name, help=text)
        x.add_argument("who", help="人员编号，或 role:<角色>")
        x.add_argument("--audience", required=True)
        x.add_argument("--scope", action="append", required=True)
        x.add_argument("--by", required=True, help="办理的安全人员或管理员")
    s.add_parser("list")

    def run(a) -> int:
        if a.action == "list":
            for r in listing():
                print("  ".join(f"{k}={printable(v)}" for k, v in r.items()))
            return 0
        reviewers.login(a.by)
        grant_user(a.who, a.audience, a.scope, a.by, a.action == "remove")
        print("已收回" if a.action == "remove" else "已授权")
        return 0
    p.set_defaults(fn=run)
