"""K12 non-human identities. Short tokens for one audience, on behalf of one user, revocable per identity at once.

Claims follow RFC 8693: `sub` is the user (or the agent itself), `act.sub` the agent, `aud` exactly one resource.
When agent A hands work to agent B, B's token holds both: `act: {sub: B, act: {sub: A}}`. `sub` stays the first operator (IAM-23).
"""
from __future__ import annotations

import json
import re
import secrets
import time
import unicodedata
from datetime import date, datetime, timedelta

import jwt

from . import assets, people
from .keys import public_key, signing_key
from .models import printable
from .store import canonical, db, emit, in_transaction, new_id, rows, sha

ISSUER = "adss-identity"
MAX_TTL = 3600
JIT_TTL = 900
EXCHANGE = "adss-token-exchange"
MAX_CHAIN = 3   # agents in one chain: user -> A -> B -> C
MAX_GRACE = 30  # days
SCHEMA = """CREATE TABLE IF NOT EXISTS agents(id TEXT PRIMARY KEY, asset TEXT, owner TEXT, mode TEXT, grants TEXT, secret_hash TEXT,
 state TEXT, last_used REAL, epoch INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS jit(id TEXT PRIMARY KEY, agent TEXT, audience TEXT, scope TEXT, reason TEXT, requested_for TEXT, state TEXT,
 approver TEXT, until REAL);
CREATE TABLE IF NOT EXISTS identity_settings(name TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS user_grants(who TEXT, audience TEXT, scope TEXT, PRIMARY KEY(who, audience, scope));
CREATE TABLE IF NOT EXISTS agent_workloads(issuer TEXT, audience TEXT, subject TEXT, agent TEXT, PRIMARY KEY(issuer, audience, subject));"""
NO_SECRET = "-"  # in secret_hash: this agent logs in only with a bound workload. No hash has this value.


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


def create(agent: str, asset: str, owner: str, grants: dict[str, list[str]], mode: str = "obo", secretless: bool = False) -> str:
    """Return the client secret. It is shown once and stored as a hash. grants: {audience: [scope, …]}.
    secretless: there is no client secret, and "" is returned. The agent can do nothing until bind() names its workload."""
    a = assets.get(asset)
    if a["state"] != "approved":
        raise IdentityError("资产尚未批准，不能签发身份（IAM-01）")
    people.get(owner)
    if mode not in ("obo", "service"):
        raise IdentityError("mode 必须是 obo（代表用户）或 service")
    for aud, scopes in grants.items():
        _valid(aud, scopes)
    secret = "" if secretless else secrets.token_urlsafe(32)
    with db(SCHEMA) as c:
        if c.execute("SELECT 1 FROM agents WHERE id=?", (agent,)).fetchone():
            raise IdentityError(f"{agent} 已存在；每个 Agent 使用独立身份")
        c.execute("INSERT INTO agents VALUES(?,?,?,?,?,?,'active',?,0)", (agent, a["id"], owner, mode, canonical(grants), sha(secret) if secret else NO_SECRET, time.time()))
    emit("identity_created", "identity", agent=agent, secretless=secretless, asset=a["id"], owner=owner, audiences=sorted(grants))
    return secret


def _agent(c, agent: str) -> dict:
    r = c.execute("SELECT * FROM agents WHERE id=?", (agent,)).fetchone()
    if not r or r["state"] != "active":
        raise IdentityError("Agent 身份不存在或已停用")
    if (stops := _owner_stops(r["owner"])) is not None and stops <= time.time():
        raise IdentityError(f"{printable(agent, 60)} 的负责人已离开，身份已停用。请安全人员转交：adss id transfer（IAM-23）")
    return {**dict(r), "grants": json.loads(r["grants"]), "stops": stops}


def _not_killed(*agents: str) -> None:
    """The kill switch also stops tokens (AGT-23). State refuses to work inside a transaction, because it could be rolled back.
    A resource such as `spend` checks a token inside its own, so this reads the table directly."""
    from . import gate
    if not in_transaction():
        gate.State()  # moves the state of an older version into the shared file
    with db(gate.SCHEMA) as c:
        for a in agents:
            if c.execute("SELECT 1 FROM gate_killed WHERE agent IN (?, '*')", (a,)).fetchone():
                raise IdentityError(f"{printable(a, 60)} 已被紧急停止（AGT-23）")


# ---------- the owner left ----------

def owner_grace(days: int | None = None, by: str = "") -> int:
    """Whole days after the day the owner left. The default 0 means: until the end of that day, as IAM-23 asks."""
    if days is not None:
        if type(days) is not int or not 0 <= days <= MAX_GRACE:
            raise IdentityError(f"宽限期必须是 0–{MAX_GRACE} 天")
        _authorised(by)
        with db(SCHEMA) as c:
            c.execute("INSERT OR REPLACE INTO identity_settings VALUES('owner_grace_days',?)", (str(days),))
        people.record_approval("owner_grace", "K12", by, "identity", days=days)
    with db(SCHEMA) as c:
        r = c.execute("SELECT value FROM identity_settings WHERE name='owner_grace_days'").fetchone()
    return min(max(int(r[0]), 0), MAX_GRACE) if r else 0


def _owner_stops(owner: str) -> float | None:
    """When agents of this owner stop. None while the owner is here; 0 when nobody knows when the owner left."""
    left = people.left_at(owner)
    if not left:
        return left
    return datetime.combine(date.fromtimestamp(left) + timedelta(1 + owner_grace()), datetime.min.time()).timestamp()


def _owner_note(owner: str) -> str:
    stops = _owner_stops(owner)
    if stops is None:
        return ""
    if stops <= time.time():
        return "负责人已离开，身份已停用"
    return f"负责人已离开，{datetime.fromtimestamp(stops):%Y-%m-%d %H:%M} 起停用，请先运行 adss id transfer"


def owned_by(person: str) -> list[dict]:
    return [r for r in listing() if r["owner"] == person and r["state"] == "active"]


def _authorised(by: str) -> dict:
    who = people.get(by)
    if who["role"] not in ("security", "admin"):
        raise IdentityError("只有安全人员或管理员可以办理（IAM-08）")
    return who


def transfer(agent: str, to: str, by: str) -> None:
    """Give the agent a new owner. The caller has authenticated `by`. Somebody else than the new owner decides."""
    _authorised(by)
    people.get(to)
    if to == by:
        raise IdentityError("不能把 Agent 转给自己，需要另一人办理（IAM-08）")
    with db(SCHEMA) as c:
        r = c.execute("SELECT owner FROM agents WHERE id=?", (agent,)).fetchone()
        if not r:
            raise IdentityError("Agent 身份不存在")
        if r["owner"] == to:
            raise IdentityError(f"{to} 已经是负责人")
        c.execute("UPDATE agents SET owner=? WHERE id=?", (to, agent))
    people.record_approval("identity_transfer", agent, by, "identity", agent=agent, owner_before=r["owner"], owner=to)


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


def _for_person(t: dict, chain: list) -> bool:
    """`sub_kind` tells a person from an agent of the same name. Without it, a sub that is not the first agent is a person."""
    return t.get("sub_kind") == "user" or t["sub"] != chain[-1][0]


def for_person(t: dict) -> bool:
    """Does this checked token act for a person, or for an agent that works on its own?"""
    return _for_person(t, _actors(t))


def _alive(t: dict, strict: bool = True) -> list[tuple[str, int]]:
    """Every agent in the chain still works and has not been revoked since, and the person is still here. Returns the chain."""
    chain = _actors(t)
    if strict or len(chain) > 1:
        _not_killed(*(a for a, _ in chain))
    with db(SCHEMA) as c:
        for a, epoch in chain:
            if _agent(c, a)["epoch"] != epoch:
                raise IdentityError("令牌已吊销")
    if _for_person(t, chain):
        try:
            people.get(t["sub"])
        except people.PeopleError as e:
            raise IdentityError("令牌代表的用户已停用") from e
    return chain


def _subject(token: str | None, agent: str, audience: str) -> dict:
    """Whom `agent` works for: a person's login, the hand-off of another agent, or nobody.
    `scopes` is None when the token before sets no limit (a login)."""
    if not token:
        return {"user": None, "sub": agent, "chain": [], "exp": None, "scopes": None, "resource": None, "from": ""}
    try:
        t = jwt.decode(token, public_key(), ["EdDSA"], audience=[audience, EXCHANGE], issuer=ISSUER, options={"require": ["exp", "sub", "aud"]})
    except jwt.PyJWTError as e:
        raise IdentityError(f"用户令牌无效：{type(e).__name__}") from e
    if t.get("typ") == "user" and t["aud"] == audience:
        people.get(t["sub"])
        return {"user": t["sub"], "sub": t["sub"], "chain": [], "exp": t["exp"], "scopes": None, "resource": None, "from": ""}
    if t.get("typ") != "handoff" or t["aud"] != EXCHANGE:
        raise IdentityError("用户令牌无效：类型错误")
    to = t.get("may_act")
    if not isinstance(to, dict) or to.get("sub") != agent:
        raise IdentityError("这份委托不是给这个 Agent 的")
    if not isinstance(t.get("scope"), str) or not isinstance(t.get("resource"), str):
        raise IdentityError("委托链不完整（IAM-23）")
    chain = _alive(t)
    with db(SCHEMA) as c:
        if _agent(c, agent)["epoch"] != to.get("epoch"):  # the receiver was revoked after it got this hand-off
            raise IdentityError("委托已吊销")
    _check_chain([agent, *(a for a, _ in chain)])
    return {"user": t["sub"] if _for_person(t, chain) else None, "sub": t["sub"], "chain": chain, "exp": t["exp"],
            "scopes": set(t["scope"].split(" ")), "resource": t["resource"], "from": t["jti"]}


def _credential(agent: str, secret: str) -> str | dict:
    """A client secret as it is, or the workload behind a platform token (Kubernetes, CI). A client secret never has a dot.
    Runs first: it may have to ask the issuer for its keys, and the kill switch and the directory are read after that."""
    if not isinstance(secret, str) or secret.count(".") != 2:
        return secret if isinstance(secret, str) else ""
    from . import oidc
    try:
        return oidc.workload(secret)
    except oidc.OidcError as e:
        emit("token_denied", "identity", agent=agent, reason="workload")
        raise IdentityError(f"工作负载身份：{e}") from e


def _caller(c, agent: str, secret: str | dict) -> dict:
    try:
        a = _agent(c, agent)
    except IdentityError:
        emit("token_denied", "identity", agent=agent, reason="inactive")
        raise
    if isinstance(secret, dict):
        if bound_agent(secret) != agent:
            emit("token_denied", "identity", agent=agent, reason="workload", subject=printable(secret["subject"], 200))
            raise IdentityError(f"这个工作负载没有绑定到 {printable(agent, 60)}")
        return {**a, "login": f"workload:{printable(secret['subject'], 200)}"}
    if not secrets.compare_digest(a["secret_hash"], sha(secret)):
        emit("token_denied", "identity", agent=agent, reason="secret")
        raise IdentityError("客户端凭证错误")
    return {**a, "login": "secret"}


# ---------- agents without a client secret ----------

def bound_agent(w: dict) -> str | None:
    with db(SCHEMA) as c:
        r = c.execute("SELECT agent FROM agent_workloads WHERE issuer=? AND audience=? AND subject=?", (w["issuer"], w["audience"], w["subject"])).fetchone()
    return r["agent"] if r else None


def bind(agent: str, issuer: str, audience: str, subject: str, by: str, drop_secret: bool = False) -> None:
    """A token of this issuer, for this audience, with this subject, stands for `agent`: three exact values, one agent (IAM-05).
    The caller has authenticated `by`. drop_secret: the client secret stops working."""
    from . import oidc
    _authorised(by)
    if issuer not in oidc.load().workloads:
        raise IdentityError(f"{printable(str(issuer), 120)} 不在 OIDC 配置的 workload_issuers 中")
    for x in (audience, subject):
        if not isinstance(x, str) or not 0 < len(x) <= 512 or x != x.strip() or not x.isprintable() or "*" in x:
            raise IdentityError("audience 和 subject 要写完整的值，不能用通配符")
    if audience == issuer:  # the default audience of Kubernetes: every service that gets such a token could be this agent
        raise IdentityError("audience 要专用于 ADSS，不能是签发方自己（IAM-06）")
    with db(SCHEMA) as c:
        if not c.execute("SELECT 1 FROM agents WHERE id=? AND state='active'", (agent,)).fetchone():
            raise IdentityError("Agent 身份不存在或已停用")
        if other := bound_agent({"issuer": issuer, "audience": audience, "subject": subject}):
            raise IdentityError(f"这个工作负载已经绑定到 {other}；每个 Agent 使用独立身份（IAM-01）")
        c.execute("INSERT INTO agent_workloads VALUES(?,?,?,?)", (issuer, audience, subject, agent))
        if drop_secret:
            c.execute("UPDATE agents SET secret_hash=? WHERE id=?", (NO_SECRET, agent))
    people.record_approval("identity_bind", agent, by, "identity", agent=agent, issuer=issuer, audience=audience, workload=subject, secret_dropped=drop_secret)


def unbind(agent: str, by: str) -> int:
    """The agent's workloads get no new tokens. revoke_agent() also ends the tokens they already have."""
    _authorised(by)
    with db(SCHEMA) as c:
        n = c.execute("DELETE FROM agent_workloads WHERE agent=?", (agent,)).rowcount
    if n:
        people.record_approval("identity_unbind", agent, by, "identity", agent=agent)
    return n


def workloads() -> list[dict]:
    with db(SCHEMA) as c:
        return rows(c.execute("SELECT agent, issuer, audience, subject FROM agent_workloads ORDER BY agent, issuer, subject"))


def _within(who: dict, a: dict, audience: str, scopes: list[str], allowed: set[str]) -> None:
    """Rights only shrink: the agent must have the scope itself, and so must every agent before it."""
    if a["mode"] == "obo" and not who["user"]:
        raise IdentityError("代表用户模式需要用户令牌（IAM-02）")
    _valid(audience, scopes)
    if who["scopes"] is not None:
        allowed = allowed & who["scopes"] if audience == who["resource"] else set()
    if not set(scopes) <= allowed:
        emit("token_denied", "identity", agent=a["id"], user=who["user"], audience=audience, scopes=scopes, reason="scope")
        raise IdentityError(f"范围超出授权：{sorted(set(scopes) - allowed)}")


def _claims(who: dict, a: dict, scopes: list[str], exp: float) -> dict:
    return {"iss": ISSUER, "sub": who["sub"], "sub_kind": "user" if who["user"] else "agent", "act": _act(a["id"], who["chain"]),
            "scope": " ".join(sorted(scopes)), "iat": int(time.time()), "exp": int(min(exp, a["stops"] or exp)),
            "jti": secrets.token_hex(12), "epoch": a["epoch"]}


def _names(claims: dict) -> list[str]:
    """For the log: the agents in the order in which they got the work."""
    return [a for a, _ in reversed(_actors(claims))]


def user_token(person: str, ttl: int = 900, audience: str = EXCHANGE) -> str:
    """Stands in for the company SSO. Issue only after the person has authenticated. audience: the service the person logs in to."""
    people.get(person)
    now = int(time.time())
    return jwt.encode({"iss": ISSUER, "sub": person, "aud": audience, "iat": now, "exp": now + min(ttl, MAX_TTL), "typ": "user"},
                      signing_key(), "EdDSA")


def delegate(agent: str, secret: str, to: str, audience: str, scopes: list[str], subject_token: str | None = None, ttl: int = 900,
             subject_audience: str = EXCHANGE) -> str:
    """Agent `agent` hands work to agent `to`. Returns a hand-off that only `to` can exchange with issue(), for this resource and
    these scopes. No resource accepts the hand-off itself. subject_token: the login or the hand-off that `agent` works with.
    An elevation (JIT) belongs to one agent and cannot be handed on."""
    secret = _credential(agent, secret)
    who = _subject(subject_token, agent, subject_audience)
    _check_chain([to, agent, *(a for a, _ in who["chain"])])
    _not_killed(agent, to)
    with db(SCHEMA) as c:
        a = _caller(c, agent, secret)
        b = _agent(c, to)
        _within(who, a, audience, scopes, set(a["grants"].get(audience, [])))
        exp = time.time() + max(30, min(ttl, MAX_TTL))
        claims = {**_claims(who, a, scopes, min(exp, who["exp"] or exp)), "aud": EXCHANGE, "may_act": {"sub": to, "epoch": b["epoch"]}, "resource": audience,
                  "typ": "handoff"}
    emit("token_delegated", "identity", agent=agent, to=to, user=who["user"] or "", audience=audience, scopes=sorted(scopes),
         chain=_names(claims), jti=claims["jti"], login=a["login"], parent=who["from"], exp=claims["exp"])
    return jwt.encode(claims, signing_key(), "EdDSA")


def issue(agent: str, secret: str, audience: str, scopes: list[str], subject_token: str | None = None, ttl: int = 900,
          subject_audience: str = EXCHANGE, via: str | None = None) -> str:
    """Token exchange. An agent in `obo` mode gets nothing without a user token or a hand-off that started with a user.
    secret: the client secret, or the platform token of a workload that is bound to this agent, see bind().
    subject_audience: whom the user's token was issued to, e.g. the shared MCP gateway that now exchanges it.
    via: the token with which another agent called this gateway for the same user. That agent then stays in the chain."""
    secret = _credential(agent, secret)
    who = _subject(subject_token, agent, subject_audience)
    if via:
        v = check(via, subject_audience, strict=True)
        if who["chain"] or not who["user"] or v["sub"] != who["user"]:
            raise IdentityError("Agent 令牌和用户令牌不是同一个人")
        who |= {"chain": _actors(v), "exp": v["exp"], "from": v["jti"]}
        _check_chain([agent, *(a for a, _ in who["chain"])])
    _not_killed(agent)
    with db(SCHEMA) as c:
        a, now = _caller(c, agent, secret), time.time()
        jit_rows = rows(c.execute("SELECT id, scope, until FROM jit WHERE agent=? AND audience=? AND state='approved' AND until>? AND requested_for=?",
                                  (agent, audience, now, who["sub"])))
        extra = {r["scope"]: r for r in jit_rows if _NAME.fullmatch(r["scope"])}  # rows written before scopes were checked are ignored
        _within(who, a, audience, scopes, set(a["grants"].get(audience, [])) | set(extra))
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
         exp=claims["exp"], chain=_names(claims), parent=who["from"], owner=a["owner"], **({"owner_stops": int(a["stops"])} if a["stops"] else {}))
    return jwt.encode(claims, signing_key(), "EdDSA")


def check(token: str, audience: str, scope: str | None = None, agents: set[str] | None = None, strict: bool = False) -> dict:
    """Called by a resource. A token for another audience is refused, so it cannot be passed through.
    agents: when given, every agent in the chain must be in it, not only the last one.
    strict: also refuse a token of a single agent that the kill switch stopped. A delegated token is always checked. The model gateway
    looks at the switch itself, to answer 403 with the name of the agent, so this is off unless asked for."""
    try:
        t = jwt.decode(token, public_key(), ["EdDSA"], audience=audience, issuer=ISSUER, options={"require": ["exp", "aud", "sub", "jti"]})
    except jwt.PyJWTError as e:
        raise IdentityError(f"令牌无效：{type(e).__name__}") from e
    if t.get("typ") != "agent" or not isinstance(t["aud"], str):
        raise IdentityError("令牌类型错误")
    if not isinstance(t.get("scope"), str) or not isinstance(t["sub"], str):
        raise IdentityError("令牌类型错误")
    chain = [a for a, _ in _alive(t, strict)]
    if agents is not None and (extra := [a for a in chain if a not in agents]):
        raise IdentityError(f"委托链中有不允许的 Agent：{'、'.join(printable(a, 60) for a in extra)}")
    if scope and scope not in t["scope"].split(" "):
        raise IdentityError(f"令牌没有范围 {scope}")
    return t


# ---------- both must be allowed ----------

def grant_user(who: str, audience: str, scopes: list[str], by: str, remove: bool = False) -> None:
    """What a person (`ann`) or a role (`role:employee`) may do. The caller has authenticated `by`. Nobody grants to themselves."""
    boss = _authorised(by)
    _valid(audience, scopes)
    if who.startswith("role:"):
        if who[5:] not in people.ROLES:
            raise IdentityError(f"未知的角色：{printable(who, 60)}")
    elif not remove:
        people.get(who)
    if not remove and who in (by, f"role:{boss['role']}"):
        raise IdentityError("不能给自己或自己的角色授权（IAM-08）")
    with db(SCHEMA) as c:
        c.executemany("DELETE FROM user_grants WHERE who=? AND audience=? AND scope=?" if remove else "INSERT OR IGNORE INTO user_grants VALUES(?,?,?)",
                      [(who, audience, s) for s in scopes])
    people.record_approval("user_grant", who, by, "identity", audience=audience, scopes=sorted(scopes), removed=remove)


def user_scopes(person: dict, audience: str) -> set[str]:
    with db(SCHEMA) as c:
        return {r[0] for r in c.execute("SELECT scope FROM user_grants WHERE audience=? AND who IN (?,?)",
                                        (audience, person["id"], f"role:{person['role']}"))}


def authorise(token: str | None, right: str, audience: str, person: str | None = None, user_rights=None) -> dict:
    """Allowed only when the agent AND the person it works for both have `right` (a tool name or a scope). Returns user, agent, chain.
    person: the login that came with the request; the agent's token must be for the same person.
    user_rights: function from the person to a collection of rights, for a resource with its own role table. Default: grant_user()."""
    if not token:
        raise IdentityError("没有 Agent 令牌")
    t = check(token, audience, strict=True)
    agent, why = t["act"]["sub"], ""
    if not _for_person(t, _actors(t)):
        why = "令牌不代表任何用户"
    elif person is not None and t["sub"] != person:
        why = "Agent 令牌和登录的用户不是同一个人"
    elif right not in t["scope"].split(" "):
        why = f"Agent {agent} 没有权限 {right}"
    else:
        who = people.get(t["sub"])
        have = user_rights(who) if user_rights else user_scopes(who, audience)
        if not isinstance(have, (set, frozenset, list, tuple)) or right not in have:  # `in` on a text would match a part of a name
            why = f"用户 {t['sub']} 没有权限 {right}"
    if why:
        emit("authorise_denied", "identity", agent=agent, user=t["sub"], audience=audience, right=right, reason=why)
        raise IdentityError(printable(why, 200))
    return {"user": t["sub"], "agent": agent, "chain": _names(t), "jti": t["jti"]}


def revoke_agent(agent: str, reason: str) -> None:
    """All tokens, the client secret, the bound workloads and open elevations end now (IAM-14)."""
    with db(SCHEMA) as c:
        n = c.execute("UPDATE agents SET state='revoked', epoch=epoch+1, secret_hash=CASE secret_hash WHEN ? THEN ? ELSE '' END WHERE id=?",
                      (NO_SECRET, NO_SECRET, agent)).rowcount
        c.execute("DELETE FROM agent_workloads WHERE agent=?", (agent,))
        c.execute("UPDATE jit SET state='cancelled' WHERE agent=? AND state IN ('pending','approved')", (agent,))
    if not n:
        raise IdentityError("Agent 身份不存在")
    emit("identity_revoked", "identity", agent=agent, reason=reason)


def restore(agent: str, by: str) -> str:
    """Re-enable after an incident, with a new secret. Old tokens stay invalid. An agent without a secret gets none: "" is returned,
    and its workload must be bound again."""
    people.get(by)
    with db(SCHEMA) as c:
        r = c.execute("SELECT secret_hash FROM agents WHERE id=?", (agent,)).fetchone()
        if not r:
            raise IdentityError("Agent 身份不存在")
        secret = "" if r["secret_hash"] == NO_SECRET else secrets.token_urlsafe(32)
        c.execute("UPDATE agents SET state='active', secret_hash=? WHERE id=?", (sha(secret) if secret else NO_SECRET, agent))
    people.record_approval("identity_restore", agent, by, "identity", agent=agent)
    return secret


def request_jit(agent: str, audience: str, scope: str, requested_for: str, reason: str) -> str:
    """One scope for one audience. A request that names several scopes or a catch-all is refused."""
    _valid(audience, [scope])
    _not_killed(agent)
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
    who = people.get(approver)
    with db(SCHEMA) as c:
        r = pending_jit(jid)
        _valid(r["audience"], [r["scope"]])  # a row from before scopes were checked is not approved
        if approver == r["requested_for"] or who["role"] not in ("security", "admin"):
            raise IdentityError("批准人不能是受益用户，且必须是安全角色（IAM-08）")
        c.execute("UPDATE jit SET state='approved', approver=?, until=? WHERE id=?", (approver, time.time() + JIT_TTL, jid))
    people.record_approval("elevation", jid, approver, "identity", agent=r["agent"])


def stale(days: int = 90) -> list[dict]:
    """Identities without use, or whose owner left (IAM-13)."""
    active = {p["id"] for p in people.listing() if p["active"]}
    with db(SCHEMA) as c:
        return [{**r, "why": _owner_note(r["owner"]) if r["owner"] not in active else f"{days} 天未使用"}
                for r in rows(c.execute("SELECT id, owner, last_used FROM agents WHERE state='active'"))
                if r["owner"] not in active or r["last_used"] < time.time() - days * 86400]


def listing() -> list[dict]:
    with db(SCHEMA) as c:
        return [{**r, **({"owner_note": n} if (n := _owner_note(r["owner"])) else {})}
                for r in rows(c.execute("SELECT id, asset, owner, mode, grants, state, last_used FROM agents ORDER BY id"))]


def register(sub) -> None:
    p = sub.add_parser("id", help="K12 Agent 身份与短期令牌")
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("create")
    x.add_argument("agent")
    x.add_argument("--asset", required=True)
    x.add_argument("--owner", required=True)
    x.add_argument("--mode", choices=["obo", "service"], default="obo")
    x.add_argument("--grant", action="append", required=True, metavar="受众=范围,范围")
    x.add_argument("--no-secret", action="store_true", help="没有客户端凭证，只用工作负载身份登录（adss id bind）")
    x = s.add_parser("bind", help="把平台签发的工作负载身份（Kubernetes、CI）绑定到一个 Agent，代替客户端凭证")
    x.add_argument("agent")
    x.add_argument("--issuer", required=True, help="OIDC 配置中 workload_issuers 的一个")
    x.add_argument("--audience", required=True, help="专用于 ADSS 的受众，例如 adss-identity")
    x.add_argument("--subject", required=True, help="完整的 sub，例如 system:serviceaccount:agents:coder")
    x.add_argument("--drop-secret", action="store_true", help="同时作废这个 Agent 的客户端凭证")
    x.add_argument("--by", required=True, help="办理的安全人员或管理员")
    x = s.add_parser("unbind", help="删除一个 Agent 的全部工作负载绑定")
    x.add_argument("agent")
    x.add_argument("--by", required=True)
    s.add_parser("workloads", help="列出工作负载绑定")
    x = s.add_parser("revoke")
    x.add_argument("agent")
    x.add_argument("--reason", required=True)
    x = s.add_parser("restore")
    x.add_argument("agent")
    x.add_argument("--by", required=True)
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
    x = s.add_parser("transfer", help="把 Agent 转交给新的负责人")
    x.add_argument("agent")
    x.add_argument("--to", required=True, help="新的负责人")
    x.add_argument("--by", required=True, help="办理的安全人员或管理员")
    x = s.add_parser("owner-grace", help="负责人离开后还能签发令牌的天数；不写天数时显示现在的值")
    x.add_argument("days", type=int, nargs="?")
    x.add_argument("--by")
    x = s.add_parser("user-grant", help="写明一个人或一个角色能做什么，与 Agent 的授权取交集")
    x.add_argument("who", help="人员编号，或 role:<角色>")
    x.add_argument("--audience", required=True)
    x.add_argument("--scope", action="append", required=True)
    x.add_argument("--by", required=True)
    x.add_argument("--remove", action="store_true")
    x = s.add_parser("risk", help="每个 Agent 的风险和原因：暴露面、影响范围、告警。只报告，不拦截")
    x.add_argument("agent", nargs="?")
    x.add_argument("--json", action="store_true")

    def run(a) -> int:
        if a.action == "create":
            grants = {k: v.split(",") for k, _, v in (g.partition("=") for g in a.grant)}
            secret = create(a.agent, a.asset, a.owner, grants, a.mode, a.no_secret)
            print(f"客户端凭证（只显示一次）： {secret}" if secret else f"已创建，没有客户端凭证。请运行 adss id bind {a.agent} 绑定工作负载")
        elif a.action == "bind":
            print(f"{printable(a.agent)} ← {printable(a.issuer)}  {printable(a.audience)}  {printable(a.subject, 512)}")
            people.login(a.by)
            bind(a.agent, a.issuer, a.audience, a.subject, a.by, a.drop_secret)
            print("已绑定" + ("，客户端凭证已作废" if a.drop_secret else ""))
        elif a.action == "unbind":
            people.login(a.by)
            print(f"已删除 {unbind(a.agent, a.by)} 个绑定。已签发的短期令牌到期才失效；要立即失效，用 adss id revoke")
        elif a.action == "workloads":
            for r in workloads():
                print("  ".join(f"{k}={printable(v, 512)}" for k, v in r.items()))
        elif a.action == "revoke":
            revoke_agent(a.agent, a.reason)
            print("已吊销")
        elif a.action == "restore":
            people.login(a.by)
            secret = restore(a.agent, a.by)
            print(f"新的客户端凭证（只显示一次）： {secret}" if secret else "已恢复，没有客户端凭证。请重新运行 adss id bind")
        elif a.action == "request-jit":
            print(f"等待批准：{request_jit(a.agent, a.audience, a.scope, a.user, a.reason)}")
        elif a.action == "approve-jit":
            r = pending_jit(a.id)
            for k in ("agent", "audience", "scope", "requested_for", "reason"):
                print(f"{k:>13}: {printable(r[k])}")
            people.login(a.by)
            approve_jit(a.id, a.by)
            print(f"已批准，{JIT_TTL // 60} 分钟内可以使用一次")
        elif a.action == "transfer":
            old = next((r["owner"] for r in listing() if r["id"] == a.agent), "-")
            print(f"{printable(a.agent)}：{old} → {a.to}")
            people.login(a.by)
            transfer(a.agent, a.to, a.by)
            print(f"已转交。{old} 可能知道客户端凭证：请运行 adss id restore {a.agent} --by <人员> 换发（IAM-21）。"
                  "资产卡片中的责任人要另外更新（GOV-02）")
        elif a.action == "owner-grace":
            if a.days is not None:
                if not a.by:
                    raise IdentityError("需要 --by <安全人员或管理员>")
                people.login(a.by)
            n = owner_grace(a.days, a.by or "")
            print(f"宽限期 {n} 天：负责人离开当天结束后再过 {n} 天停用" if n else "宽限期 0 天：负责人离开当天结束时停用（IAM-23）")
            if n:
                print("⚠️ IAM-23 要求当天转移或停用。更长的宽限期要登记为例外")
        elif a.action == "user-grant":
            people.login(a.by)
            grant_user(a.who, a.audience, a.scope, a.by, a.remove)
            print("已删除" if a.remove else "已授权")
        elif a.action == "risk":
            from . import agentrisk
            return agentrisk.show(a.agent, a.json)
        else:
            for r in listing() if a.action == "list" else stale():
                print("  ".join(f"{k}={v}" for k, v in r.items()))
        return 0
    p.set_defaults(fn=run)
