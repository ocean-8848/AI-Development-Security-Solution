"""K12 non-human identities. Short tokens for one audience, on behalf of one user, revocable per identity at once.

Claims follow RFC 8693: `sub` is the user (or the agent itself), `act.sub` the agent, `aud` exactly one resource.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import sys
import time
import unicodedata
from datetime import date, timedelta

import jwt

from human_approval import reviewers
from execution_control import stop_reasons
from inspection_runtime.data_types import printable
from inspection_runtime.local_keys import public_key, signing_key
from inspection_runtime.state_store import canonical, db, emit, new_id, rows, sha, today
from .other_tools import assets

ISSUER = "adss-identity"
MAX_TTL = 3600
JIT_TTL = 900
RESTORE_ROLES = ("security", "admin")
REVIEW_GRACE_DAYS = 7  # a proposal: how long tokens go on after the review of the asset was due (IAM-01). ADSS_REVIEW_GRACE_DAYS changes it, 0 means none
SCHEMA = """CREATE TABLE IF NOT EXISTS agents(id TEXT PRIMARY KEY, asset TEXT, owner TEXT, mode TEXT, grants TEXT, secret_hash TEXT,
 state TEXT, last_used REAL, epoch INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS jit(id TEXT PRIMARY KEY, agent TEXT, audience TEXT, scope TEXT, reason TEXT, requested_for TEXT, state TEXT,
 approver TEXT, until REAL);"""


class IdentityError(ValueError):
    pass


# One audience or one scope: no spaces (a token lists scopes separated by spaces), no wildcards, no catch-all names.
_NAME = re.compile(r"[a-z0-9][a-z0-9:._/-]{0,127}")
_CATCH_ALL = {"all", "admin", "root", "superuser", "any", "full", "everything", "owner"}


def _valid(audience: str, scopes) -> None:
    """Refuse a grant or request that a token could not carry exactly as approved (IAM-03)."""
    if isinstance(scopes, str) or not scopes:
        raise IdentityError("范围必须是非空的列表")
    for x in (audience, *scopes):
        if isinstance(x, str) and "*" in x:
            raise IdentityError(f"拒绝通配范围：{printable(x, 80)}（IAM-03）")
        if not isinstance(x, str) or unicodedata.normalize("NFKC", x) != x or not _NAME.fullmatch(x):
            raise IdentityError(f"受众或范围无效：{printable(str(x), 80)}。只允许小写字母、数字和 : . _ / -（IAM-03）")
    for x in scopes:
        if set(re.split(r"[:._/-]", x)) & _CATCH_ALL:
            raise IdentityError(f"拒绝通配范围：{audience} {x}（IAM-03）")


def create(agent: str, asset: str, owner: str, grants: dict[str, list[str]], mode: str = "obo") -> str:
    """Return the client secret. It is shown once and stored as a hash. grants: {audience: [scope, …]}."""
    who = reviewers.here("签发身份")
    a = assets().get(asset)
    if not (v := assets().validity(a["id"])).ok:
        raise IdentityError(f"不能签发身份：{v.text}（IAM-01）")
    reviewers.get(owner)
    if mode not in ("obo", "service"):
        raise IdentityError("mode 必须是 obo（代表用户）或 service")
    for aud, scopes in grants.items():
        _valid(aud, scopes)
    secret = secrets.token_urlsafe(32)
    with db(SCHEMA) as c:
        if c.execute("SELECT 1 FROM agents WHERE id=?", (agent,)).fetchone():
            raise IdentityError(f"{agent} 已存在；每个 Agent 使用独立身份")
        c.execute("INSERT INTO agents VALUES(?,?,?,?,?,?,'active',?,0)", (agent, a["id"], owner, mode, canonical(grants), sha(secret), time.time()))
    emit("identity_created", "identity", agent=agent, asset=a["id"], owner=owner, audiences=sorted(grants), user=who)
    return secret


def _has_owner(r) -> None:
    """Nobody answers for the identity of a person who left, so it stops the same day (USE-16, IAM-23)."""
    if not reviewers.accountable("identity", r["id"], r["owner"]):
        emit("token_denied", "identity", agent=r["id"], owner=r["owner"], reason="owner_left")
        raise IdentityError(f"{r['id']} 的负责人已离开，先移交、停用或批准例外（USE-16）")


def review_grace_days() -> int:
    v = os.environ.get("ADSS_REVIEW_GRACE_DAYS", "").strip()
    if v and not (v.isascii() and v.isdigit() and int(v) <= 90):
        raise IdentityError("ADSS_REVIEW_GRACE_DAYS 必须是 0 至 90 的整数")
    return int(v) if v else REVIEW_GRACE_DAYS


def _asset_valid(agent: str, asset: str) -> dict | None:
    """An approval counts only as long as its conditions hold, so it is judged again at every token (IAM-01). Only a late review gets days of
    grace: nobody decided against the asset. Returns the fields of the event that each token in the grace period writes."""
    v = assets().validity(asset)
    if v.ok:
        return None
    days = review_grace_days() if v.reason == "review_due" else 0
    due = assets().get(asset)["next_review"] if days else None
    if not due or (until := date.fromisoformat(due) + timedelta(days)) < today():
        emit("token_denied", "identity", agent=agent, asset=asset, reason=v.reason)
        raise IdentityError(f"不能签发令牌：{v.text}" + (f"，{days} 天宽限期已过" if due else "") + "（IAM-01）")
    return {"asset": asset, "review_due": due, "grace_until": until.isoformat(), "days_left": (until - today()).days}


def _agent(c, agent: str) -> dict:
    r = c.execute("SELECT * FROM agents WHERE id=?", (agent,)).fetchone()
    if not r or r["state"] != "active":
        raise IdentityError("Agent 身份不存在或已停用")
    _has_owner(r)
    return {**dict(r), "grants": json.loads(r["grants"])}


def asset_of(agent: str) -> str | None:
    """The asset number that this identity was created for. The two names need not be equal. Also for a revoked identity: an incident asks later."""
    with db(SCHEMA) as c:
        r = c.execute("SELECT asset FROM agents WHERE id=?", (agent,)).fetchone()
    return r and r["asset"]


def usable(agent: str) -> None:
    with db(SCHEMA) as c:
        _agent(c, agent)


def user_token(person: str, ttl: int = 900, audience: str = "adss-token-exchange", client: str = "") -> str:
    """Stands in for the company SSO. Issue only after the person has authenticated. audience: the service the person logs in to.
    client: the program that the person logged in with, client_id of RFC 9068."""
    reviewers.get(person)
    now = int(time.time())
    return jwt.encode({"iss": ISSUER, "sub": person, "aud": audience, "iat": now, "exp": now + min(ttl, MAX_TTL), "typ": "user", **({"client_id": client} if client else {})},
                      signing_key(), "EdDSA")


def issue(agent: str, secret: str, audience: str, scopes: list[str], subject_token: str | None = None, ttl: int = 900,
          subject_audience: str = "adss-token-exchange", elevated: bool = False) -> str:
    """Token exchange. An agent in `obo` mode gets nothing without a user token.
    elevated: this call is R3, so only an elevation that somebody approved counts, not the standing grants (IAM-07).
    subject_audience: whom the user's token was issued to, e.g. the shared MCP gateway that now exchanges it."""
    with db(SCHEMA) as c:
        a = _agent(c, agent)
        if not secrets.compare_digest(a["secret_hash"], sha(secret)):
            emit("token_denied", "identity", agent=agent, reason="secret")
            raise IdentityError("客户端凭证错误")
        grace = _asset_valid(agent, a["asset"])
        user = None
        if subject_token:
            try:
                user = jwt.decode(subject_token, public_key(), ["EdDSA"], audience=subject_audience, issuer=ISSUER,
                                  options={"require": ["exp", "sub"]})["sub"]
            except jwt.PyJWTError as e:
                raise IdentityError(f"用户令牌无效：{type(e).__name__}") from e
            reviewers.get(user)
        elif a["mode"] == "obo":
            raise IdentityError("代表用户模式需要用户令牌（IAM-02）")
        _valid(audience, scopes)
        now = time.time()
        jit_rows = rows(c.execute("SELECT id, scope, until FROM jit WHERE agent=? AND audience=? AND state='approved' AND until>? AND requested_for=?",
                                  (agent, audience, now, user or agent)))
        extra = {r["scope"]: r for r in jit_rows if _NAME.fullmatch(r["scope"])}  # rows written before scopes were checked are ignored
        allowed = set(extra) if elevated else set(a["grants"].get(audience, [])) | set(extra)
        if not scopes or not set(scopes) <= allowed:
            emit("token_denied", "identity", agent=agent, user=user, audience=audience, scopes=scopes, reason="scope")
            raise IdentityError(("这次操作是 R3，需要按次批准的临时权限：" if elevated else "范围超出授权：") + str(sorted(set(scopes) - allowed)))
        exp = int(now) + max(30, min(ttl, MAX_TTL))
        if used := set(scopes) & set(extra):
            # The elevation ends when its approval ends: the token never outlives it (IAM-07).
            exp = min(int(now) + min(ttl, 300), *(int(extra[s]["until"]) for s in used))
            if exp <= now:
                raise IdentityError("临时权限即将到期，请重新申请")
            for s in used:  # one elevation, one token
                c.execute("UPDATE jit SET state='used' WHERE id=?", (extra[s]["id"],))
        c.execute("UPDATE agents SET last_used=? WHERE id=?", (now, agent))
        claims = {"iss": ISSUER, "sub": user or agent, "act": {"sub": agent}, "aud": audience, "scope": " ".join(sorted(scopes)),
                  "iat": int(now), "exp": exp, "jti": secrets.token_hex(12), "epoch": a["epoch"], "typ": "agent"}
    emit("token_issued", "identity", agent=agent, user=user or "", audience=audience, scopes=sorted(scopes), jti=claims["jti"], exp=claims["exp"])
    if grace:
        emit("identity_grace", "identity", agent=agent, user=user or "", jti=claims["jti"], **grace)
    return jwt.encode(claims, signing_key(), "EdDSA")


def check(token: str, audience: str, scope: str | None = None) -> dict:
    """Called by a resource. A token for another audience is refused, so it cannot be passed through."""
    try:
        t = jwt.decode(token, public_key(), ["EdDSA"], audience=audience, issuer=ISSUER, options={"require": ["exp", "aud", "sub", "jti"]})
    except jwt.PyJWTError as e:
        raise IdentityError(f"令牌无效：{type(e).__name__}") from e
    if t.get("typ") != "agent" or not isinstance(t["aud"], str):
        raise IdentityError("令牌类型错误")
    if not isinstance(t.get("act"), dict) or not isinstance(t.get("scope"), str) or not isinstance(t["sub"], str):
        raise IdentityError("令牌类型错误")
    with db(SCHEMA) as c:
        a = _agent(c, t["act"]["sub"])
        if t["epoch"] != a["epoch"]:
            raise IdentityError("令牌已吊销")
    if t["sub"] != t["act"]["sub"]:  # on behalf of a person: that person must still be active
        try:
            reviewers.get(t["sub"])
        except reviewers.PeopleError as e:
            raise IdentityError("令牌代表的用户已停用") from e
    if scope and scope not in t["scope"].split(" "):
        raise IdentityError(f"令牌没有范围 {scope}")
    return t


def revoke_agent(agent: str, reason: str, case: str = "") -> None:
    """All tokens, the client secret and open elevations end now (IAM-14). `case`: the containment case that orders it; without one, a person does."""
    with db(SCHEMA) as c:
        old = c.execute("SELECT state FROM agents WHERE id=?", (agent,)).fetchone()
        if not old:
            raise IdentityError("Agent 身份不存在")
        stop_reasons.add("identity", agent, reason, case, before="早先吊销，没有记录原因" if old["state"] == "revoked" else None)
        c.execute("UPDATE agents SET state='revoked', epoch=epoch+1, secret_hash='' WHERE id=?", (agent,))
        c.execute("UPDATE jit SET state='cancelled' WHERE agent=? AND state IN ('pending','approved')", (agent,))
    emit("identity_revoked", "identity", agent=agent, reason=reason, case=case, account=reviewers.account())


def restore(agent: str, by: str, change: str = "") -> tuple[list[str], str]:
    """A person takes back what people revoked by hand. The reason of a containment case ends only with that case, see end_revocation()."""
    return end_revocation(agent, "", by, change)


def end_revocation(agent: str, case: str, by: str, change: str = "") -> tuple[list[str], str]:
    """One reason ends: that of a containment case that is undone, or, without a case, the ones that people gave by hand. Returns (the reasons that
    are left, the new client secret). The identity works again only when no reason is left, and only with a new secret: nobody can say who saw the
    old one. "" when there is nothing to restore. Old tokens stay invalid."""
    reviewers.require(by, "恢复身份", *RESTORE_ROLES)
    secret = secrets.token_urlsafe(32)
    with db(SCHEMA) as c:
        r = c.execute("SELECT id, owner, state FROM agents WHERE id=?", (agent,)).fetchone()
        if not r:
            raise IdentityError("Agent 身份不存在")
        left = stop_reasons.lift("identity", agent, case)
        if not left and not case:
            _has_owner(r)  # also for one that is active: it does not work, and the person has to hear why
        if left or r["state"] == "active":
            return left, ""
        _has_owner(r)  # raises, and the reason stays: hand the identity over, then undo again
        c.execute("UPDATE agents SET state='active', secret_hash=? WHERE id=?", (sha(secret), agent))
    reviewers.record_approval("identity_restore", agent, by, "identity", change, agent=agent, **({"case": case} if case else {}))
    return [], secret


def change_owner(agent: str, owner: str) -> str:
    """Use offboarding.transfer, which checks who may do this. Returns a new client secret for an identity in use: the old secret and tokens end."""
    reviewers.here("移交身份")
    secret = secrets.token_urlsafe(32)
    with db(SCHEMA) as c:
        c.execute("UPDATE agents SET owner=? WHERE id=?", (owner, agent))
        used = c.execute("UPDATE agents SET secret_hash=?, epoch=epoch+1 WHERE id=? AND state='active'", (sha(secret), agent)).rowcount
    return secret if used else ""


def request_jit(agent: str, audience: str, scope: str, requested_for: str, reason: str) -> str:
    """One scope for one audience. A request that names several scopes or a catch-all is refused."""
    _valid(audience, [scope])
    with db(SCHEMA) as c:
        _agent(c, agent)
        jid = new_id("JIT")
        c.execute("INSERT INTO jit VALUES(?,?,?,?,?,?,'pending',NULL,NULL)", (jid, agent, audience, scope, reason, requested_for))
    emit("jit_requested", "identity", agent=agent, user=requested_for, audience=audience, scopes=[scope], id=jid)
    return jid


def pending_jit(jid: str) -> dict:
    with db(SCHEMA) as c:
        r = c.execute("SELECT * FROM jit WHERE id=? AND state='pending'", (jid,)).fetchone()
    if not r:
        raise IdentityError("申请不存在或已处理")
    return dict(r)


def approve_jit(jid: str, approver: str) -> None:
    who = reviewers.require(approver, "批准临时权限")
    with db(SCHEMA) as c:
        r = pending_jit(jid)
        _valid(r["audience"], [r["scope"]])  # a row from before scopes were checked is not approved
        if approver == r["requested_for"] or who["role"] not in ("security", "admin"):
            raise IdentityError("批准人不能是受益用户，且必须是安全角色（IAM-08）")
        c.execute("UPDATE jit SET state='approved', approver=?, until=? WHERE id=?", (approver, time.time() + JIT_TTL, jid))
    reviewers.record_approval("elevation", jid, approver, "identity", agent=r["agent"])


def stale(days: int = 90) -> list[dict]:
    """Identities without use, or whose owner left (IAM-13). The latter have already stopped: they wait for a handover."""
    active = {p["id"] for p in reviewers.listing() if p["active"]}
    with db(SCHEMA) as c:
        return [{**r, "why": "负责人已离开" if r["owner"] not in active else f"{days} 天未使用"}
                for r in rows(c.execute("SELECT id, owner, last_used FROM agents WHERE state='active'"))
                if r["owner"] not in active or r["last_used"] < time.time() - days * 86400]


def listing() -> list[dict]:
    with db(SCHEMA) as c:
        return rows(c.execute("SELECT id, asset, owner, mode, grants, state, last_used FROM agents ORDER BY id"))


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("create")
    x.add_argument("agent")
    x.add_argument("--asset", required=True)
    x.add_argument("--owner", required=True)
    x.add_argument("--mode", choices=["obo", "service"], default="obo")
    x.add_argument("--grant", action="append", required=True, metavar="受众=范围,范围")
    reviewers.by_option(x)
    x = s.add_parser("revoke")
    x.add_argument("agent")
    x.add_argument("--reason", required=True)
    x = s.add_parser("restore")
    x.add_argument("agent")
    x.add_argument("--by", required=True), reviewers.change_option(x)
    x = s.add_parser("request-jit", help="申请一次临时权限，由另一人批准")
    x.add_argument("agent")
    x.add_argument("--audience", required=True)
    x.add_argument("--scope", required=True)
    x.add_argument("--for", dest="user", required=True, help="使用这次权限的用户")
    x.add_argument("--reason", required=True)
    x = s.add_parser("approve-jit")
    x.add_argument("id")
    x.add_argument("--by", required=True)
    s.add_parser("list")
    s.add_parser("stale")

    def run(a) -> int:
        if a.action == "create":
            reviewers.login_as(a.by)
            grants = {k: v.split(",") for k, _, v in (g.partition("=") for g in a.grant)}
            print("客户端凭证（只显示一次）：", create(a.agent, a.asset, a.owner, grants, a.mode))
        elif a.action == "revoke":
            revoke_agent(a.agent, a.reason)
            print("已吊销")
        elif a.action == "restore":
            reviewers.login(a.by)
            left, secret = restore(a.agent, a.by, a.change)
            if left:
                print(f"人工吊销已解除，但身份仍然停用：{'；'.join(printable(x, 200) for x in left)}。处置单用 incident-response containment undo <处置编号> --by <人员> 解除", file=sys.stderr)
                return 1
            print(f"新的客户端凭证（只显示一次）： {secret}" if secret else "身份正在使用，没有改动")
        elif a.action == "request-jit":
            print(f"等待批准：{request_jit(a.agent, a.audience, a.scope, a.user, a.reason)}")
        elif a.action == "approve-jit":
            r = pending_jit(a.id)
            for k in ("agent", "audience", "scope", "requested_for", "reason"):
                print(f"{k:>13}: {printable(r[k])}")
            reviewers.login(a.by)
            approve_jit(a.id, a.by)
            print(f"已批准，{JIT_TTL // 60} 分钟内可以使用一次")
        else:
            for r in listing() if a.action == "list" else stale():
                print("  ".join(f"{k}={v}" for k, v in r.items()))
        return 0
    p.set_defaults(fn=run)
