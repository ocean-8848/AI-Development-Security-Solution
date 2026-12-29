"""K12 non-human identities. Short tokens for one audience, on behalf of one user, revocable per identity at once.

Claims follow RFC 8693: `sub` is the user (or the agent itself), `act.sub` the agent, `aud` exactly one resource.
When agent A hands work to agent B, B's token holds both: `act: {sub: B, act: {sub: A}}`. `sub` stays the person who started it (IAM-23).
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
from execution_control import agent_stop, stop_reasons
from inspection_runtime.data_types import printable
from inspection_runtime.local_keys import public_key, signing_key
from inspection_runtime.state_store import canonical, db, emit, new_id, rows, sha, today
from . import company_login
from .other_tools import assets

ISSUER = "adss-identity"
MAX_TTL = 3600
JIT_TTL = 900
EXCHANGE = "adss-token-exchange"
MAX_CHAIN = 3  # agents in one chain: user -> A -> B -> C
RESTORE_ROLES = ("security", "admin")
REVIEW_GRACE_DAYS = 7  # a proposal: how long tokens go on after the review of the asset was due (IAM-01). ADSS_REVIEW_GRACE_DAYS changes it, 0 means none
SCHEMA = """CREATE TABLE IF NOT EXISTS agents(id TEXT PRIMARY KEY, asset TEXT, owner TEXT, mode TEXT, grants TEXT, secret_hash TEXT,
 state TEXT, last_used REAL, epoch INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS jit(id TEXT PRIMARY KEY, agent TEXT, audience TEXT, scope TEXT, reason TEXT, requested_for TEXT, state TEXT,
 approver TEXT, until REAL);
CREATE TABLE IF NOT EXISTS agent_workloads(issuer TEXT, audience TEXT, subject TEXT, agent TEXT, PRIMARY KEY(issuer, audience, subject));"""
NO_SECRET = "-"  # in secret_hash: this agent logs in only with a bound workload. No hash has this value


class IdentityError(ValueError):
    pass


# One audience or one scope: no spaces (a token lists scopes separated by spaces), no wildcards, no catch-all names.
_NAME = re.compile(r"[a-z0-9][a-z0-9:._/-]{0,127}")
_CATCH_ALL = {"all", "admin", "root", "superuser", "any", "full", "everything", "owner"}


def check_names(audience: str, scopes) -> None:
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


def create(agent: str, asset: str, owner: str, grants: dict[str, list[str]], mode: str = "obo", secretless: bool = False) -> str:
    """Return the client secret. It is shown once and stored as a hash. grants: {audience: [scope, …]}.
    secretless: there is no client secret, and "" is returned. The agent can do nothing until bind_workload() names its workload."""
    who = reviewers.here("签发身份")
    a = assets().get(asset)
    if not (v := assets().validity(a["id"])).ok:
        raise IdentityError(f"不能签发身份：{v.text}（IAM-01）")
    reviewers.get(owner)
    if mode not in ("obo", "service"):
        raise IdentityError("mode 必须是 obo（代表用户）或 service")
    for aud, scopes in grants.items():
        check_names(aud, scopes)
    secret = "" if secretless else secrets.token_urlsafe(32)
    with db(SCHEMA) as c:
        if c.execute("SELECT 1 FROM agents WHERE id=?", (agent,)).fetchone():
            raise IdentityError(f"{agent} 已存在；每个 Agent 使用独立身份")
        c.execute("INSERT INTO agents VALUES(?,?,?,?,?,?,'active',?,0)", (agent, a["id"], owner, mode, canonical(grants), sha(secret) if secret else NO_SECRET, time.time()))
    emit("identity_created", "identity", agent=agent, secretless=secretless, asset=a["id"], owner=owner, audiences=sorted(grants), user=who)
    return secret


def _has_owner(r) -> float | None:
    """Nobody answers for the identity of a person who left, so it stops the same day (USE-16, IAM-23). Returns when an accepted exception ends;
    None while the owner is here."""
    if reviewers.active(r["owner"]):
        return None
    if not (until := reviewers.exception_until("identity", r["id"], r["owner"])):
        emit("token_denied", "identity", agent=r["id"], owner=r["owner"], reason="owner_left")
        raise IdentityError(f"{r['id']} 的负责人已离开，先移交、停用或批准例外（USE-16）")
    return until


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
    return {**dict(r), "grants": json.loads(r["grants"]), "stops": _has_owner(r)}


def _not_stopped(*agents: str) -> None:
    """The emergency stop also ends tokens (AGT-23)."""
    for a in agents:
        if agent_stop.stopped(a) is not None:
            raise IdentityError(f"{printable(a, 60)} 已被紧急停止（AGT-23）")


def asset_of(agent: str) -> str | None:
    """The asset number that this identity was created for. The two names need not be equal. Also for a revoked identity: an incident asks later."""
    with db(SCHEMA) as c:
        r = c.execute("SELECT asset FROM agents WHERE id=?", (agent,)).fetchone()
    return r and r["asset"]


def usable(agent: str) -> None:
    with db(SCHEMA) as c:
        _agent(c, agent)


def user_token(person: str, ttl: int = 900, audience: str = EXCHANGE, client: str = "") -> str:
    """Stands in for the company SSO. Issue only after the person has authenticated. audience: the service the person logs in to.
    client: the program that the person logged in with, client_id of RFC 9068."""
    reviewers.get(person)
    now = int(time.time())
    return jwt.encode({"iss": ISSUER, "sub": person, "aud": audience, "iat": now, "exp": now + min(ttl, MAX_TTL), "typ": "user", **({"client_id": client} if client else {})},
                      signing_key(), "EdDSA")


# ---------- tokens ----------

def _actors(t: dict) -> list[tuple[str, int]]:
    """(agent, epoch) from the current agent back to the first one. A chain that is broken, too long or has a loop is refused."""
    node, epoch, out = t.get("act"), t.get("epoch"), []
    while True:
        if not isinstance(node, dict) or not isinstance(node.get("sub"), str) or type(epoch) is not int:
            raise IdentityError("委托链不完整（IAM-23）")
        out.append((node["sub"], epoch))
        _check_chain([a for a, _ in out])
        if "act" not in node:
            return out
        node = node["act"]
        epoch = node.get("epoch") if isinstance(node, dict) else None


def _check_chain(agents: list[str]) -> None:
    if len(set(agents)) != len(agents):
        raise IdentityError("委托链中有循环")
    if len(agents) > MAX_CHAIN:
        raise IdentityError(f"委托链最多 {MAX_CHAIN} 个 Agent")


def _act(agent: str, before: list[tuple[str, int]]) -> dict:
    node: dict = {}
    for a, epoch in reversed(before):
        node = {"act": {"sub": a, "epoch": epoch, **node}}
    return {"sub": agent, **node}


def for_person(t: dict) -> bool:
    """Does this checked token act for a person, or for an agent that works on its own? `sub_kind` tells a person from an agent of the same name.
    Without it, a sub that is not the first agent is a person."""
    return t.get("sub_kind") == "user" or t["sub"] != _actors(t)[-1][0]


def chain(t: dict) -> list[str]:
    """The agents of a checked token, in the order in which they got the work."""
    return [a for a, _ in reversed(_actors(t))]


def _alive(t: dict, strict: bool = True) -> list[tuple[str, int]]:
    """Every agent in the chain still works and has not been revoked since, and the person is still here. Returns the chain."""
    found = _actors(t)
    if strict or len(found) > 1:
        _not_stopped(*(a for a, _ in found))
    with db(SCHEMA) as c:
        for a, epoch in found:
            if _agent(c, a)["epoch"] != epoch:
                raise IdentityError("令牌已吊销")
    if for_person(t):
        try:
            reviewers.get(t["sub"])
        except reviewers.PeopleError as e:
            raise IdentityError("令牌代表的用户已停用") from e
    return found


def _subject(token: str | None, agent: str, audience: str) -> dict:
    """Whom `agent` works for: a person's login, the hand-off of another agent, or nobody. `scopes` is None when the token before sets no limit (a login)."""
    if not token:
        return {"user": None, "sub": agent, "chain": [], "exp": None, "scopes": None, "resource": None, "from": ""}
    try:
        t = jwt.decode(token, public_key(), ["EdDSA"], audience=[audience, EXCHANGE], issuer=ISSUER, options={"require": ["exp", "sub", "aud"]})
    except jwt.PyJWTError as e:
        raise IdentityError(f"用户令牌无效：{type(e).__name__}") from e
    if t.get("typ") == "user" and t["aud"] == audience:
        reviewers.get(t["sub"])
        return {"user": t["sub"], "sub": t["sub"], "chain": [], "exp": t["exp"], "scopes": None, "resource": None, "from": ""}
    if t.get("typ") != "handoff" or t["aud"] != EXCHANGE:
        raise IdentityError("用户令牌无效：类型错误")
    to = t.get("may_act")
    if not isinstance(to, dict) or to.get("sub") != agent:
        raise IdentityError("这份委托不是给这个 Agent 的")
    if not isinstance(t.get("scope"), str) or not isinstance(t.get("resource"), str):
        raise IdentityError("委托链不完整（IAM-23）")
    before = _alive(t)
    with db(SCHEMA) as c:
        if _agent(c, agent)["epoch"] != to.get("epoch"):  # the receiver was revoked after it got this hand-off
            raise IdentityError("委托已吊销")
        for a, _ in before:  # what an agent handed on ends together with the approval of its asset
            _asset_valid(a, asset_of(a))
    _check_chain([agent, *(a for a, _ in before)])
    return {"user": t["sub"] if for_person(t) else None, "sub": t["sub"], "chain": before, "exp": t["exp"],
            "scopes": set(t["scope"].split(" ")), "resource": t["resource"], "from": t["jti"]}


def _credential(agent: str, secret: str) -> str | dict:
    """A client secret as it is, or the workload behind a platform token (Kubernetes, CI). A client secret never has a dot.
    Runs before the transaction: it may have to ask the issuer for its keys, and the emergency stop and the directory are read after that."""
    if not isinstance(secret, str) or secret.count(".") != 2:
        return secret if isinstance(secret, str) else ""
    try:
        return company_login.workload(secret)
    except company_login.OidcError as e:
        emit("token_denied", "identity", agent=agent, reason="workload")
        raise IdentityError(f"工作负载身份：{e}") from e


def _caller(c, agent: str, secret: str | dict) -> dict:
    r = c.execute("SELECT state FROM agents WHERE id=?", (agent,)).fetchone()
    if not r or r["state"] != "active":
        emit("token_denied", "identity", agent=agent, reason="inactive")
    a = _agent(c, agent)
    if isinstance(secret, dict):
        if bound_agent(secret) != agent:
            emit("token_denied", "identity", agent=agent, reason="workload", subject=printable(secret["subject"], 200))
            raise IdentityError(f"这个工作负载没有绑定到 {printable(agent, 60)}")
        return {**a, "login": f"workload:{printable(secret['subject'], 200)}"}
    if not secrets.compare_digest(a["secret_hash"], sha(secret)):
        emit("token_denied", "identity", agent=agent, reason="secret")
        raise IdentityError("客户端凭证错误")
    return {**a, "login": "secret"}


def _within(who: dict, a: dict, audience: str, scopes: list[str], allowed: set[str], elevated: bool = False) -> None:
    """Rights only shrink: the agent must have the scope itself, and so must every agent before it."""
    if a["mode"] == "obo" and not who["user"]:
        raise IdentityError("代表用户模式需要用户令牌（IAM-02）")
    check_names(audience, scopes)
    if who["scopes"] is not None:
        allowed = allowed & who["scopes"] if audience == who["resource"] else set()
    if not set(scopes) <= allowed:
        emit("token_denied", "identity", agent=a["id"], user=who["user"], audience=audience, scopes=scopes, reason="scope")
        raise IdentityError(("这次操作是 R3，需要按次批准的临时权限：" if elevated else "范围超出授权：") + str(sorted(set(scopes) - allowed)))


def _claims(who: dict, a: dict, scopes: list[str], exp: float) -> dict:
    return {"iss": ISSUER, "sub": who["sub"], "sub_kind": "user" if who["user"] else "agent", "act": _act(a["id"], who["chain"]),
            "scope": " ".join(sorted(scopes)), "iat": int(time.time()), "exp": int(min(exp, a["stops"] or exp)),
            "jti": secrets.token_hex(12), "epoch": a["epoch"]}


def _log_grace(grace: dict | None, agent: str, who: dict, jti: str) -> None:
    if grace:
        emit("identity_grace", "identity", agent=agent, user=who["user"] or "", jti=jti, **grace)


def delegate(agent: str, secret: str, to: str, audience: str, scopes: list[str], subject_token: str | None = None, ttl: int = 900,
             subject_audience: str = EXCHANGE) -> str:
    """Agent `agent` hands work to agent `to`. Returns a hand-off that only `to` can exchange with issue(), for this resource and
    these scopes. No resource accepts the hand-off itself. subject_token: the login or the hand-off that `agent` works with.
    An elevation (JIT) belongs to one agent and cannot be handed on."""
    login = _credential(agent, secret)
    _not_stopped(agent, to)
    with db(SCHEMA) as c:
        a = _caller(c, agent, login)
        grace = _asset_valid(agent, a["asset"])
        who = _subject(subject_token, agent, subject_audience)
        _check_chain([to, agent, *(x for x, _ in who["chain"])])
        b = _agent(c, to)
        _within(who, a, audience, scopes, set(a["grants"].get(audience, [])))
        exp = time.time() + max(30, min(ttl, MAX_TTL))
        claims = {**_claims(who, a, scopes, min(exp, who["exp"] or exp)), "aud": EXCHANGE, "may_act": {"sub": to, "epoch": b["epoch"]}, "resource": audience,
                  "typ": "handoff"}
    emit("token_delegated", "identity", agent=agent, to=to, user=who["user"] or "", audience=audience, scopes=sorted(scopes),
         chain=chain(claims), jti=claims["jti"], login=a["login"], parent=who["from"], exp=claims["exp"])
    _log_grace(grace, agent, who, claims["jti"])
    return jwt.encode(claims, signing_key(), "EdDSA")


def issue(agent: str, secret: str, audience: str, scopes: list[str], subject_token: str | None = None, ttl: int = 900,
          subject_audience: str = EXCHANGE, elevated: bool = False, via: str | None = None) -> str:
    """Token exchange. An agent in `obo` mode gets nothing without a user token or a hand-off that started with a user.
    secret: the client secret, or the platform token of a workload that is bound to this agent, see bind_workload().
    elevated: this call is R3, so only an elevation that somebody approved counts, not the standing grants (IAM-07).
    subject_audience: whom the user's token was issued to, e.g. the shared MCP gateway that now exchanges it.
    via: the token with which another agent called this gateway for the same user. That agent then stays in the chain."""
    login = _credential(agent, secret)
    _not_stopped(agent)
    with db(SCHEMA) as c:
        a, now = _caller(c, agent, login), time.time()
        grace = _asset_valid(agent, a["asset"])
        who = _subject(subject_token, agent, subject_audience)
        if via:
            v = check(via, subject_audience, strict=True)
            if who["chain"] or not who["user"] or v["sub"] != who["user"]:
                raise IdentityError("Agent 令牌和用户令牌不是同一个人")
            who |= {"chain": _actors(v), "exp": v["exp"], "from": v["jti"]}
            _check_chain([agent, *(x for x, _ in who["chain"])])
        jit_rows = rows(c.execute("SELECT id, scope, until FROM jit WHERE agent=? AND audience=? AND state='approved' AND until>? AND requested_for=?",
                                  (agent, audience, now, who["sub"])))
        extra = {r["scope"]: r for r in jit_rows if _NAME.fullmatch(r["scope"])}  # rows written before scopes were checked are ignored
        _within(who, a, audience, scopes, set(extra) if elevated else set(a["grants"].get(audience, [])) | set(extra), elevated)
        exp = int(now) + max(30, min(ttl, MAX_TTL))
        if used := set(scopes) & set(extra):
            # The elevation ends when its approval ends: the token never outlives it (IAM-07).
            exp = min(int(now) + min(ttl, 300), *(int(extra[s]["until"]) for s in used))
            if exp <= now:
                raise IdentityError("临时权限即将到期，请重新申请")
            for s in used:  # one elevation, one token
                c.execute("UPDATE jit SET state='used' WHERE id=?", (extra[s]["id"],))
        if who["chain"]:  # a later hop never lives longer than the one before
            exp = min(exp, who["exp"])
        c.execute("UPDATE agents SET last_used=? WHERE id=?", (now, agent))
        claims = {**_claims(who, a, scopes, exp), "aud": audience, "typ": "agent"}
    emit("token_issued", "identity", agent=agent, user=who["user"] or "", audience=audience, scopes=sorted(scopes), jti=claims["jti"], login=a["login"],
         exp=claims["exp"], chain=chain(claims), parent=who["from"], owner=a["owner"], **({"owner_stops": int(a["stops"])} if a["stops"] else {}))
    _log_grace(grace, agent, who, claims["jti"])
    return jwt.encode(claims, signing_key(), "EdDSA")


def check(token: str, audience: str, scope: str | None = None, agents: set[str] | None = None, strict: bool = False) -> dict:
    """Called by a resource. A token for another audience is refused, so it cannot be passed through.
    agents: when given, every agent in the chain must be in it, not only the last one.
    strict: also refuse a token of a single agent that the emergency stop holds. A delegated token is always checked. The model gateway
    looks at the switch itself, to answer 403 with the name of the agent, so this is off unless asked for."""
    try:
        t = jwt.decode(token, public_key(), ["EdDSA"], audience=audience, issuer=ISSUER, options={"require": ["exp", "aud", "sub", "jti"]})
    except jwt.PyJWTError as e:
        raise IdentityError(f"令牌无效：{type(e).__name__}") from e
    if t.get("typ") != "agent" or not isinstance(t["aud"], str):
        raise IdentityError("令牌类型错误")
    if not isinstance(t.get("scope"), str) or not isinstance(t["sub"], str):
        raise IdentityError("令牌类型错误")
    found = [a for a, _ in _alive(t, strict)]
    if agents is not None and (extra := [a for a in found if a not in agents]):
        raise IdentityError(f"委托链中有不允许的 Agent：{'、'.join(printable(a, 60) for a in extra)}")
    if scope and scope not in t["scope"].split(" "):
        raise IdentityError(f"令牌没有范围 {scope}")
    return t


# ---------- agents without a client secret ----------

def bound_agent(w: dict) -> str | None:
    with db(SCHEMA) as c:
        r = c.execute("SELECT agent FROM agent_workloads WHERE issuer=? AND audience=? AND subject=?", (w["issuer"], w["audience"], w["subject"])).fetchone()
    return r["agent"] if r else None


def bind_workload(agent: str, issuer: str, audience: str, subject: str, by: str, drop_secret: bool = False) -> None:
    """A token of this issuer, for this audience, with this subject, stands for `agent`: three exact values, one agent (IAM-05).
    drop_secret: the client secret stops working."""
    reviewers.require(by, "绑定工作负载", *RESTORE_ROLES)
    if issuer not in company_login.load().workloads:
        raise IdentityError(f"{printable(str(issuer), 120)} 不在公司登录的配置的 workload_issuers 中")
    for x in (audience, subject):
        if not isinstance(x, str) or not 0 < len(x) <= 512 or x != x.strip() or not x.isprintable() or "*" in x:
            raise IdentityError("audience 和 subject 要写完整的值，不能用通配符")
    if audience == issuer:  # the default audience of Kubernetes: every service that gets such a token could be this agent
        raise IdentityError("audience 要专用于这里，不能是签发方自己（IAM-06）")
    with db(SCHEMA) as c:
        if not c.execute("SELECT 1 FROM agents WHERE id=? AND state='active'", (agent,)).fetchone():
            raise IdentityError("Agent 身份不存在或已停用")
        if other := bound_agent({"issuer": issuer, "audience": audience, "subject": subject}):
            raise IdentityError(f"这个工作负载已经绑定到 {other}；每个 Agent 使用独立身份（IAM-01）")
        c.execute("INSERT INTO agent_workloads VALUES(?,?,?,?)", (issuer, audience, subject, agent))
        if drop_secret:
            c.execute("UPDATE agents SET secret_hash=? WHERE id=?", (NO_SECRET, agent))
    reviewers.record_approval("workload_binding", agent, by, "identity", agent=agent, issuer=issuer, audience=audience, workload=subject, secret_dropped=drop_secret)


def unbind_workload(agent: str, by: str) -> int:
    """The agent's workloads get no new tokens. revoke_agent() also ends the tokens they already have."""
    reviewers.require(by, "解除工作负载绑定", *RESTORE_ROLES)
    with db(SCHEMA) as c:
        n = c.execute("DELETE FROM agent_workloads WHERE agent=?", (agent,)).rowcount
    if n:
        emit("workload_unbound", "identity", agent=agent, user=by, count=n)
    return n


def workloads() -> list[dict]:
    with db(SCHEMA) as c:
        return rows(c.execute("SELECT agent, issuer, audience, subject FROM agent_workloads ORDER BY agent, issuer, subject"))


def workload_only(agent: str) -> bool:
    """Whether this agent has no client secret, so that only a bound workload can log in for it."""
    with db(SCHEMA) as c:
        r = c.execute("SELECT secret_hash FROM agents WHERE id=?", (agent,)).fetchone()
    return bool(r) and r["secret_hash"] == NO_SECRET


def revoke_agent(agent: str, reason: str, case: str = "") -> None:
    """All tokens, the client secret, the bound workloads and open elevations end now (IAM-14). `case`: the containment case that orders it; without one, a person does."""
    with db(SCHEMA) as c:
        old = c.execute("SELECT state FROM agents WHERE id=?", (agent,)).fetchone()
        if not old:
            raise IdentityError("Agent 身份不存在")
        stop_reasons.add("identity", agent, reason, case, before="早先吊销，没有记录原因" if old["state"] == "revoked" else None)
        c.execute("UPDATE agents SET state='revoked', epoch=epoch+1, secret_hash=CASE secret_hash WHEN ? THEN ? ELSE '' END WHERE id=?", (NO_SECRET, NO_SECRET, agent))
        c.execute("DELETE FROM agent_workloads WHERE agent=?", (agent,))
        c.execute("UPDATE jit SET state='cancelled' WHERE agent=? AND state IN ('pending','approved')", (agent,))
    emit("identity_revoked", "identity", agent=agent, reason=reason, case=case, account=reviewers.account())


def restore(agent: str, by: str, change: str = "") -> tuple[list[str], str]:
    """A person takes back what people revoked by hand. The reason of a containment case ends only with that case, see end_revocation()."""
    return end_revocation(agent, "", by, change)


def end_revocation(agent: str, case: str, by: str, change: str = "") -> tuple[list[str], str]:
    """One reason ends: that of a containment case that is undone, or, without a case, the ones that people gave by hand. Returns (the reasons that
    are left, the new client secret). The identity works again only when no reason is left, and only with a new secret: nobody can say who saw the
    old one. "" when there is nothing to restore, and for an agent without a client secret: its workload must be bound again. Old tokens stay invalid."""
    reviewers.require(by, "恢复身份", *RESTORE_ROLES)
    with db(SCHEMA) as c:
        r = c.execute("SELECT id, owner, state, secret_hash FROM agents WHERE id=?", (agent,)).fetchone()
        if not r:
            raise IdentityError("Agent 身份不存在")
        left = stop_reasons.lift("identity", agent, case)
        if not left and not case:
            _has_owner(r)  # also for one that is active: it does not work, and the person has to hear why
        if left or r["state"] == "active":
            return left, ""
        _has_owner(r)  # raises, and the reason stays: hand the identity over, then undo again
        secret = "" if r["secret_hash"] == NO_SECRET else secrets.token_urlsafe(32)
        c.execute("UPDATE agents SET state='active', secret_hash=? WHERE id=?", (sha(secret) if secret else NO_SECRET, agent))
    reviewers.record_approval("identity_restore", agent, by, "identity", change, agent=agent, **({"case": case} if case else {}))
    return [], secret


def change_owner(agent: str, owner: str) -> str:
    """Use offboarding.transfer, which checks who may do this. Returns a new client secret for an identity in use: the old secret and tokens end.
    An agent without a client secret keeps its workload, and "" is returned."""
    reviewers.here("移交身份")
    secret = secrets.token_urlsafe(32)
    with db(SCHEMA) as c:
        c.execute("UPDATE agents SET owner=? WHERE id=?", (owner, agent))
        c.execute("UPDATE agents SET epoch=epoch+1 WHERE id=? AND state='active'", (agent,))
        used = c.execute("UPDATE agents SET secret_hash=? WHERE id=? AND state='active' AND secret_hash<>?", (sha(secret), agent, NO_SECRET)).rowcount
    return secret if used else ""


def request_jit(agent: str, audience: str, scope: str, requested_for: str, reason: str) -> str:
    """One scope for one audience. A request that names several scopes or a catch-all is refused."""
    check_names(audience, [scope])
    _not_stopped(agent)
    with db(SCHEMA) as c:
        _agent(c, agent)
        jid = new_id("JIT")
        c.execute("INSERT INTO jit VALUES(?,?,?,?,?,?,'pending',NULL,NULL)", (jid, agent, audience, scope, reason, requested_for))
    emit("jit_requested", "identity", agent=agent, user=requested_for, audience=audience, scopes=[scope], id=jid)
    return jid


def open_elevations(agent: str) -> int:
    """Approved, and neither used nor past their end."""
    with db(SCHEMA) as c:
        return c.execute("SELECT count(*) FROM jit WHERE agent=? AND state='approved' AND until>?", (agent, time.time())).fetchone()[0]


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
        check_names(r["audience"], [r["scope"]])  # a row from before scopes were checked is not approved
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


def _create_arguments(s) -> None:
    """A new identity."""
    x = s.add_parser("create")
    x.add_argument("agent")
    x.add_argument("--asset", required=True)
    x.add_argument("--owner", required=True)
    x.add_argument("--mode", choices=["obo", "service"], default="obo")
    x.add_argument("--grant", action="append", required=True, metavar="受众=范围,范围")
    x.add_argument("--no-secret", action="store_true", help="没有客户端凭证，只用工作负载身份登录，见 agent bind-workload")
    reviewers.by_option(x)


def _workload_arguments(s) -> None:
    """The identity of a workload in place of a client secret."""
    x = s.add_parser("bind-workload", help="把平台签发的工作负载身份（Kubernetes、CI）绑定到一个 Agent，代替客户端凭证")
    x.add_argument("agent")
    x.add_argument("--issuer", required=True, help="公司登录的配置中 workload_issuers 的一个")
    x.add_argument("--audience", required=True, help="专用的受众，例如 nonhuman-identity，不能是签发方自己")
    x.add_argument("--subject", required=True, help="完整的 sub，例如 system:serviceaccount:agents:coder")
    x.add_argument("--drop-secret", action="store_true", help="同时作废这个 Agent 的客户端凭证")
    x.add_argument("--by", required=True, help="办理的安全人员或管理员")
    x = s.add_parser("unbind-workload", help="删除一个 Agent 的全部工作负载绑定")
    x.add_argument("agent")
    x.add_argument("--by", required=True)
    s.add_parser("workloads", help="列出工作负载绑定")


def _stop_arguments(s) -> None:
    """Stop an identity, and start it again."""
    x = s.add_parser("revoke")
    x.add_argument("agent")
    x.add_argument("--reason", required=True)
    x = s.add_parser("restore")
    x.add_argument("agent")
    x.add_argument("--by", required=True), reviewers.change_option(x)


def _jit_arguments(s) -> None:
    """A permission for one time: one person asks, another one approves."""
    x = s.add_parser("request-jit", help="申请一次临时权限，由另一人批准")
    x.add_argument("agent")
    x.add_argument("--audience", required=True)
    x.add_argument("--scope", required=True)
    x.add_argument("--for", dest="user", required=True, help="使用这次权限的用户")
    x.add_argument("--reason", required=True)
    x = s.add_parser("approve-jit")
    x.add_argument("id")
    x.add_argument("--by", required=True)


def _list_arguments(s) -> None:
    """All identities, and those that nobody uses or answers for."""
    s.add_parser("list")
    s.add_parser("stale")


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    _create_arguments(s)
    _workload_arguments(s)
    _stop_arguments(s)
    _jit_arguments(s)
    _list_arguments(s)
    p.set_defaults(fn=run)


def run(a) -> int:
    if a.action == "create":
        reviewers.login_as(a.by)
        grants = {k: v.split(",") for k, _, v in (g.partition("=") for g in a.grant)}
        secret = create(a.agent, a.asset, a.owner, grants, a.mode, a.no_secret)
        print(f"客户端凭证（只显示一次）： {secret}" if secret else f"已创建，没有客户端凭证。用 nonhuman-identity agent bind-workload … 绑定工作负载")
    elif a.action == "bind-workload":
        print(f"{printable(a.agent)} ← {printable(a.issuer)}  {printable(a.audience)}  {printable(a.subject, 512)}")
        reviewers.login(a.by)
        bind_workload(a.agent, a.issuer, a.audience, a.subject, a.by, a.drop_secret)
        print("已绑定" + ("，客户端凭证已作废" if a.drop_secret else ""))
    elif a.action == "unbind-workload":
        reviewers.login(a.by)
        print(f"已删除 {unbind_workload(a.agent, a.by)} 个绑定。已签发的短期令牌到期才失效；要立即失效，用 nonhuman-identity agent revoke …")
    elif a.action == "workloads":
        for r in workloads():
            print("  ".join(f"{k}={printable(v, 512)}" for k, v in r.items()))
    elif a.action == "revoke":
        revoke_agent(a.agent, a.reason)
        print("已吊销")
    elif a.action == "restore":
        reviewers.login(a.by)
        was = next((r["state"] for r in listing() if r["id"] == a.agent), "")
        left, secret = restore(a.agent, a.by, a.change)
        if left:
            print(f"人工吊销已解除，但身份仍然停用：{'；'.join(printable(x, 200) for x in left)}。处置单用 incident-response containment undo <处置编号> --by <人员> 解除", file=sys.stderr)
            return 1
        print(f"新的客户端凭证（只显示一次）： {secret}" if secret else "身份正在使用，没有改动" if was == "active" else
              "已恢复，没有客户端凭证。请重新绑定工作负载：nonhuman-identity agent bind-workload …")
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
