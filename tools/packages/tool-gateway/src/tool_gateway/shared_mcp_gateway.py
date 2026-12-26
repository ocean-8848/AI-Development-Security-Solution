"""K07 shared MCP gateway for many employees: company OAuth login, tools by role, a downstream token for each call, no business token on the laptop.

Employees point their agents at one address. The gateway checks the token that the company OAuth platform issued to it, shows each
person only the tools of their role, decides each call with the T x R matrix of K07, and gets a token for the one internal MCP
server that is called: by token exchange (K12) where the server accepts it, otherwise from the vault. The person's own token is
never passed through (IAM-06).
"""
from __future__ import annotations

import asyncio
import re
import secrets
import time
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from urllib.parse import urlparse

import jwt

from human_approval import reviewers
from inspection_runtime import config_files
from inspection_runtime.data_types import Severity, printable
from inspection_runtime.local_keys import public_key
from inspection_runtime.state_store import db, emit, sha
from security_policies import content_inspection, tool_call_policy
from . import call_gateway
from .other_tools import company_login, components, identities, vault
from .result_cleaning import clean_call

HUB_AUD = "adss-mcp-hub"          # the audience of the tokens the company OAuth platform issues to the gateway
AUTH = ("exchange", "personal", "service")
EVERYONE = "all"
IDLE_RESET = 8 * 3600             # a person's trust level starts again at T1 after a working day without calls
RISKS = ("R0", "R1", "R2", "R3")
# Which task a request belongs to. Only the digest of the task credential is kept: a task number in a header could be written by any agent
SCHEMA = """CREATE TABLE IF NOT EXISTS hub_task_credentials(digest TEXT PRIMARY KEY, task TEXT, person TEXT, role TEXT, client TEXT, issued REAL, expires REAL,
 revoked REAL)"""
CLIENT_FROM = ("token", "label")  # what a task credential is bound to: the client that the login token names, or the name in a header, which anybody can write
TASK_HOURS, TASK_HOURS_MAX = 8, 24  # a proposal: one working day


class HubError(RuntimeError):
    pass


@dataclass
class HubTool:
    server: str
    risk: str
    name: str = ""                        # the tool's name on the internal server; defaults to the part after the dot
    scope: str = ""                       # OAuth scope for token exchange
    roles: list[str] = field(default_factory=lambda: [EVERYONE])
    description: str = ""
    params: dict = field(default_factory=lambda: {"type": "object", "properties": {}})
    result_trust: str = "T4"              # tickets and reports carry text that anyone could have written
    # The facts of gate.ToolPolicy. What is not declared counts as the riskier answer
    writes: bool | None = None
    external: bool | dict | None = None
    reversible: bool | None = None
    snapshot: bool = False
    production: bool | dict | None = None
    change: str | None = None
    amount_arg: str | None = None
    records_arg: str | None = None
    store: str | None = None
    repeatable: bool = False
    references: dict = field(default_factory=dict)
    free_text: list[str] = field(default_factory=list)
    result_level: str | None = None       # data levels, as in the policy of one agent
    max_level: str | None = None
    over_level: str = "needs_approval"

    def policy(self) -> tool_call_policy.ToolPolicy:
        return tool_call_policy.ToolPolicy(self.risk, self.result_trust, **{k: getattr(self, k) for k in tool_call_policy.DECLARED})


@dataclass
class Catalog:
    agent: str                            # the gateway's own identity in K12
    servers: dict[str, dict]
    tools: dict[str, HubTool]
    calls_per_session: int = 300
    resource_hosts: list[str] = field(default_factory=list)
    repeat_minutes: float = tool_call_policy.REPEAT_MINUTES
    repeat_uses: int = tool_call_policy.REPEAT_USES
    task_client: str = CLIENT_FROM[0]
    trial_until: date | None = None       # up to and including this day, what the matrix says about R0-R2 is only recorded
    require_agent: bool = False           # every call needs the agent's own token too: a right counts only when both have it

    @classmethod
    @config_files.named
    def load(cls, path: Path) -> "Catalog":
        raw = config_files.mapping(path)
        if unknown := set(raw) - {"agent", "servers", "tools", "limits", "resource_hosts", "task_client", "require_agent", "trial_until"}:
            raise HubError(f"未知的字段：{', '.join(sorted(unknown))}")
        if raw.get("task_client", CLIENT_FROM[0]) not in CLIENT_FROM:
            raise HubError(f"task_client 必须是 {'、'.join(CLIENT_FROM)} 之一")
        if not isinstance(raw.get("require_agent", False), bool):
            raise HubError("require_agent 必须是 true 或 false")
        servers = raw.get("servers") or {}
        for n, s in servers.items():
            if s.get("auth") not in AUTH:
                raise HubError(f"{n}：auth 必须是 {'、'.join(AUTH)} 之一")
            if not str(s.get("url", "")).startswith(("https://", "http://localhost", "http://127.0.0.1")):
                raise HubError(f"{n}：url 必须是 https")
            if s["auth"] == "exchange" and not s.get("audience"):
                raise HubError(f"{n}：令牌交换需要 audience")
            if s["auth"] == "personal" and "{user}" not in str(s.get("token", "")):
                raise HubError(f"{n}：个人令牌的 token 写密钥库中的名称，并含 {{user}}，例如 jira-pat/{{user}}")
            if s["auth"] == "service" and not s.get("token"):
                raise HubError(f"{n}：服务账号需要 token（密钥库中的名称）")
        tools = {}
        for name, t in (raw.get("tools") or {}).items():
            try:
                tp = HubTool(**t)
            except TypeError as e:
                raise HubError(f"{name}：{e}") from e
            try:
                tool_call_policy.check_facts(name, tp)
            except tool_call_policy.PolicyError as e:
                raise HubError(str(e)) from e
            srv = servers.get(tp.server)
            if not srv:
                raise HubError(f"{name}：没有对应的 Server")
            if tp.risk not in RISKS:
                raise HubError(f"{name}：risk 必须是 R0–R3")
            if bad := [r for r in tp.roles if r != EVERYONE and r not in reviewers.ROLES]:
                raise HubError(f"{name}：未知的角色 {'、'.join(bad)}")
            if srv["auth"] == "exchange" and not tp.scope:
                raise HubError(f"{name}：令牌交换需要 scope")
            risk, why = tool_call_policy.fixed_risk(tp.policy())  # the level that every call has at least, not only the one that is written down
            if bad := unfit(srv["auth"], risk):
                raise HubError(f"{name}：{'；'.join([*why, bad])}")
            tp.name = tp.name or name.partition(".")[2]
            tools[name] = tp
        if len({n.replace(".", "_") for n in tools}) != len(tools):
            raise HubError("工具对外名称冲突")
        limits = raw.get("limits") or {}
        try:
            tool_call_policy.check_references(tools)
            repeats, trial = tool_call_policy.repeat_limits(limits), tool_call_policy.trial_end(raw.get("trial_until"))
        except tool_call_policy.PolicyError as e:
            raise HubError(str(e)) from e
        return cls(str(raw.get("agent", "")), servers, tools, int(limits.get("calls_per_session", 300)),
                   content_inspection.resource_hosts(raw, "resource_hosts"), *repeats, raw.get("task_client", CLIENT_FROM[0]), trial, raw.get("require_agent", False))

    def visible(self, role: str) -> list[str]:
        return sorted(n for n, t in self.tools.items() if EVERYONE in t.roles or role in t.roles)


def unfit(auth: str, risk: str) -> str:
    """Why this kind of credential cannot carry a call of this level, or ""."""
    if auth == "service" and risk not in ("R0", "R1"):  # it sees everyone's data; only the gateway's filter stands between people
        return "服务账号只能用于只读工具（R0、R1），写操作要用令牌交换或个人令牌"
    if auth != "exchange" and risk == "R3":  # an elevation approved by another person (IAM-07) fits only into an exchanged token
        return "R3 工具只能经令牌交换调用，才能按次提权"
    return ""


async def _send(server: dict, headers: dict, tool: str, args: dict):
    """Call one internal MCP server with the credentials of this call only."""
    from fastmcp import Client
    from fastmcp.client.transports import StreamableHttpTransport
    async with Client(StreamableHttpTransport(server["url"], headers=headers)) as c:
        r = await c.call_tool(tool, args, raise_on_error=False)
    blocks = [b.model_dump(mode="json", by_alias=True, exclude_none=True) for b in r.content]
    return {"content": blocks, "structured": r.structured_content, "is_error": r.is_error}


def start_task(state: call_gateway.State, task: str, person: str, source: str | None = None, checked: str = "", client: str = "", hours: float = TASK_HOURS) -> tuple[str, str]:
    """Register a business task of this person and return (level, credential). The rules are those of State.start_task. The credential is for one client of
    this person, in the role of today, and for some hours. `client`: the id that the login platform gave the client (azp or client_id in its token)."""
    role = reviewers.require(person, "登记任务")["role"]
    if not client.strip():
        raise HubError("任务凭证要写明给哪个客户端使用：--client <客户端名称>")
    if not 0 < hours <= TASK_HOURS_MAX:
        raise HubError(f"任务凭证的期限最长 {TASK_HOURS_MAX} 小时")
    trust, secret, now = state.start_task(task, person, source, checked), secrets.token_urlsafe(24), time.time()
    with db(SCHEMA) as c:
        c.execute("INSERT INTO hub_task_credentials VALUES(?,?,?,?,?,?,?,NULL)", (sha(secret), task, person, role, client, now, now + hours * 3600))
    emit("hub_task", "mcphub", user=person, task=task, trust=trust, client=client, hours=hours)
    return trust, secret


def end_task(task: str, by: str) -> int:
    """The credentials of a task stop now. A request that already went to an internal server cannot be called back. The person whose task it is may do it, and the security team. Returns how many there were."""
    who = reviewers.require(by, "吊销任务凭证")
    with db(SCHEMA) as c:
        n = c.execute("UPDATE hub_task_credentials SET revoked=? WHERE task=? AND revoked IS NULL AND (person=? OR ?)",
                      (time.time(), task, by, who["role"] in ("security", "admin"))).rowcount
    emit("hub_task_ended", "mcphub", user=by, task=task, credentials=n)
    return n


def task_of(credential: str, person: str, client: str) -> str:
    """The task of a credential that is good now, for this person and this client. A bad one is refused, never read as "no task". `client`: "" when the
    login does not say which client it is."""
    with db(SCHEMA) as c:
        r = c.execute("SELECT * FROM hub_task_credentials WHERE digest=? AND person=?", (sha(credential), person)).fetchone()
    why = "无效，或者不属于你" if not r else "已吊销" if r["revoked"] else "已过期" if r["expires"] <= time.time() else \
        "是在你的旧角色中登记的" if not reviewers.holds(person, r["role"]) else \
        "不能使用：登录令牌没有写明客户端（azp 或 client_id），请求头中的名称可以伪造。请管理员在登录平台中加上它" if not client else \
        f"属于另一个客户端（登记的是 {printable(r['client'], 60)}）" if r["client"] != client else ""
    if why:
        emit("hub_denied", "mcphub", user=person, client=client, task=r["task"] if r else "", reason="task_credential")
        raise HubError(f"任务凭证{why}。登记任务：tool-gateway shared-mcp task <任务编号> --by <本人> --client <客户端名称>，继续原来的任务时加 --from <原任务>。"
                       "去掉 X-ADSS-Task 时，按没有登记任务处理")
    return r["task"]


class Hub:
    def __init__(self, catalog: Catalog, secret, send=None, state: call_gateway.State | None = None):
        """secret: the gateway's client secret, or a function that returns its current workload token (K12)."""
        self.cat, self.secret, self.send = catalog, secret, send or _send
        self.state = state or call_gateway.State()
        self.engines: dict[str | tuple[str, str], call_gateway.Engine] = {}
        self.last: dict[str | tuple[str, str], float] = {}

    def user(self, token: str | None) -> dict:
        """The token comes from the company OAuth platform, issued to this gateway. A person who has left is refused at once."""
        if not token:
            raise HubError("没有登录：请先通过公司统一登录获取令牌")
        if company := self._company(token):
            try:
                return company.mcp_user(token) | {"client": _client_in(token)}
            except company.OidcError as e:
                raise HubError(str(e)) from e
        try:
            t = jwt.decode(token, public_key(), ["EdDSA"], audience=HUB_AUD, issuer=identities().ISSUER, options={"require": ["exp", "sub", "aud"]})
        except jwt.PyJWTError as e:
            raise HubError(f"令牌无效：{type(e).__name__}") from e
        if t.get("typ") != "user":
            raise HubError("令牌类型错误：网关只接受员工本人的登录令牌")
        try:
            return reviewers.get(t["sub"]) | {"client": str(t.get("azp") or t.get("client_id") or "")}
        except reviewers.PeopleError as e:
            raise HubError(str(e)) from e

    @staticmethod
    def _company(token: str):
        """The company login, when the token says that it is from there. Only a choice of the check, not a check."""
        company = company_login()
        return company if company and company.issuer_of(token) not in (None, identities().ISSUER) else None

    def tools(self, token: str | None) -> list[str]:
        return self.cat.visible(self.user(token)["role"])

    def _engine(self, person: dict, task: str | None = None) -> call_gateway.Engine:
        """One trust level and one data level for each registered task, and one per person for everything without a task, shared by all their agents. Streamable HTTP
        here keeps no session, and a client name is only a header: an agent that read a hostile ticket could reset its taint by renaming itself or
        reconnecting. The level of a task is stored, so neither a pause nor a restart raises it.
        The policy is made anew for each call, from the catalog and the role of now. Only the trust level, the session and the count of calls last."""
        key, now = person["id"] if task is None else (person["id"], task), time.time()
        if now - self.last.get(key, now) > IDLE_RESET:
            self.engines.pop(key, None)
        self.last[key] = now
        pol = tool_call_policy.Policy(f"{self.cat.agent}:{person['id']}", self.cat.servers, {n: self.cat.tools[n].policy() for n in self.cat.visible(person["role"])},
                          "T1", calls_per_session=self.cat.calls_per_session, resource_hosts=self.cat.resource_hosts,
                          repeat_minutes=self.cat.repeat_minutes, repeat_uses=self.cat.repeat_uses, trial_until=self.cat.trial_until)
        if key not in self.engines:
            self.engines[key] = call_gateway.Engine(pol, self.state, task=task)
        self.engines[key].policy = pol
        return self.engines[key]

    def credentials(self, person: dict, token: str, tool: str, risk: str, via: str | None = None) -> tuple[dict, str]:
        """Headers for the internal server, and what to write in the log. `risk` is the level of this very call, after all upgrades: it decides
        which credential is enough. The person's own token never goes out. `via`: the token of the calling agent. An exchanged token then names it, so the
        internal server sees the whole chain."""
        t = self.cat.tools[tool]
        s, uid = self.cat.servers[t.server], person["id"]
        if why := unfit(s["auth"], risk):
            raise HubError(f"ADSS 拒绝：{why}")
        try:
            if s["auth"] == "exchange":
                if self._company(token):  # user() has checked it; K12 gets its own statement of who the person is
                    token = identities().user_token(uid, 60, HUB_AUD)
                secret = self.secret() if callable(self.secret) else self.secret
                tok = identities().issue(self.cat.agent, secret, s["audience"], [t.scope], subject_token=token, subject_audience=HUB_AUD, elevated=risk == "R3",
                                         **({"via": via} if via else {}))
                return {"Authorization": f"Bearer {tok}"}, jwt.decode(tok, options={"verify_signature": False})["jti"]
            if s["auth"] == "personal":
                lid, val = vault().lease(s["token"].format(user=uid), self.cat.agent, ttl=60)
                return {s.get("header", "Authorization"): f"{s.get('prefix', 'Bearer')} {val}".strip()}, lid
            lid, val = vault().lease(s["token"], self.cat.agent, ttl=60)
            return {s.get("header", "Authorization"): f"{s.get('prefix', 'Bearer')} {val}".strip(), "X-ADSS-User": uid}, lid
        except (OSError, UnicodeError) as e:
            raise HubError(f"读不出网关自己的凭证：{type(e).__name__}") from e
        except identities().IdentityError as e:
            if risk == "R3":
                raise HubError(f"{e}。R3 操作要先申请临时权限：nonhuman-identity agent request-jit {self.cat.agent} --audience {s['audience']} "
                               f"--scope {t.scope} --for {uid} --reason <理由>，由安全人员批准") from e
            raise HubError(str(e)) from e
        except vault().SecretError as e:
            hint = f"。请先在网关登记你的个人令牌：tool-gateway shared-mcp token-put {t.server} --catalog <目录文件> --by {uid}" if s["auth"] == "personal" else ""
            raise HubError(f"{e}{hint}") from e

    async def _versions(self, person: dict, token: str | None, tool: str, args: dict) -> dict[str, str]:
        """As in call_gateway: what the references of a repeatable call lead to now, read with the rights of this person."""
        t, out = self.cat.tools[tool], {}
        for arg, how in tool_call_policy.references(t, args).items() if t.repeatable else ():
            if how == tool_call_policy.UNRESOLVED or how not in self.cat.visible(person["role"]):
                continue
            by, asked = self.cat.tools[how], {arg: args[arg]}
            try:
                headers, _ = self.credentials(person, token, how, by.risk)
                r = await self.send(self.cat.servers[by.server], headers, by.name, asked)
            except Exception:  # noqa: BLE001 - no answer is no version
                continue
            if not r.get("is_error"):
                out[arg] = call_gateway.version_of([r.get("content"), r.get("structured")])
        return out

    async def call(self, token: str | None, client: str, tool: str, args: dict, task: str | None = None, agent_token: str | None = None) -> dict:
        """client: the name that the agent gives itself, only a label for the log. When the login token says which client it was issued to, that one counts.
        task: the credential of a registered task; without one, the call counts to the person.
        agent_token: proves which agent calls. It must work for the same person."""
        person = self.user(token)
        person["client"] = person["client"] or (client if self.cat.task_client == "label" else "")
        client = person["client"] or client
        name = task_of(task, person["id"], person["client"]) if task else None
        with self.state.running(f"{self.cat.agent}:{person['id']}", "工具调用"):
            return await self._call(person, token, client, tool, args, name, task, agent_token)

    async def _call(self, person: dict, token: str | None, client: str, tool: str, args: dict, task: str | None, credential: str | None, agent_token: str | None) -> dict:
        if why := self.state.killed(self.cat.agent):  # one switch stops the gateway for everyone (AGT-23)
            raise HubError(f"ADSS 拒绝：网关已停用：{why}")
        if tool not in self.cat.visible(person["role"]):
            emit("hub_denied", "mcphub", user=person["id"], client=client, tool=tool, reason="role")
            raise HubError(f"{tool} 不在你的角色（{person['role']}）可用的工具中")
        if agent_token or self.cat.require_agent:
            try:
                client = identities().authorise(agent_token, tool, HUB_AUD, person["id"], lambda p: self.cat.visible(p["role"]))["agent"]
            except ValueError as e:
                raise HubError(str(e)) from e
        eng = self._engine(person, task)
        risk, why, _ = eng.grade(tool, args)
        if bad := unfit(self.cat.servers[self.cat.tools[tool].server]["auth"], risk):  # before anybody is asked to confirm a call that cannot go out
            emit("hub_denied", "mcphub", user=person["id"], client=client, tool=tool, reason="credential", risk=risk)
            raise HubError(f"ADSS 拒绝：{'；'.join([*why, bad])}")
        d = eng.decide(tool, args, await self._versions(person, token, tool, args))
        if d.action == "deny":
            hint = ""
            if d.trust in ("T3", "T4") and d.risk in ("R2", "R3"):  # what lifts it, and what does not
                hint = (f"。{'这个任务' if task else '你没有登记任务的会话'}读过来源不可信的内容，换客户端或重新连接不改变等级。请本人用独立来源核对对象、动作和参数，再重新授权："
                        f"tool-gateway shared-mcp task <新任务> --by {person['id']} --client <客户端> --from <原任务> --checked <独立来源>"
                        + ("" if task else f"。与读过的内容无关的工作，登记为新任务：tool-gateway shared-mcp task <任务编号> --by {person['id']} --client <客户端>"))
            raise HubError(f"ADSS 拒绝：{'；'.join(d.reasons)}{hint}")
        if d.action == "needs_approval":
            raise HubError(f"ADSS 等待人工确认（{'；'.join(d.reasons)}）。{self.state.how_to_approve(d.approval)}，然后用相同的参数重试")
        headers, ref = self.credentials(person, token, tool, d.risk, agent_token)
        t = self.cat.tools[tool]
        if why := self.state.killed(eng.policy.agent):  # last look before something goes out
            raise HubError(f"ADSS 拒绝：Kill Switch 已启用：{why}")
        if credential:  # it may have ended while the call was judged. What went out after this line cannot be called back
            task_of(credential, person["id"], person["client"])
        own = [w for k, v in headers.items() if k != "X-ADSS-User" for w in v.split()[-1:] if len(w) >= 8]
        try:
            r = await self.send(self.cat.servers[t.server], headers, t.name, args)
        except Exception as e:  # an error message is content from the server too
            text, _, injected, hits = clean_call([{"type": "text", "text": str(e)}], None, self.cat.resource_hosts, own=own)
            eng.observe(tool, injected, hits, text)
            raise HubError(f"工具出错：{text}") from None
        text, structured, injected, hits = clean_call(r.get("content"), r.get("structured"), self.cat.resource_hosts, own=own)
        eng.observe(tool, injected, hits, [text, structured], [*(b.get("text") for b in r.get("content") or []), r.get("structured")])
        emit("hub_call", "mcphub", user=person["id"], client=client, tool=tool, server=t.server, auth=self.cat.servers[t.server]["auth"],
             credential=ref, decision=d.action, risk=d.risk, trust=eng.trust, task=task or "")
        return {"content": [{"type": "text", "text": text}], "structured": structured, "is_error": bool(r.get("is_error"))}


def put_personal(catalog: Catalog, server: str, user: str, value: str) -> str:
    """The person's own token for a system without token exchange goes into the vault, readable only by the gateway."""
    s = catalog.servers.get(server)
    if not s or s["auth"] != "personal":
        raise HubError(f"{server} 不使用个人令牌")
    reviewers.require(user, "登记个人令牌")
    name = s["token"].format(user=user)
    vault().put(name, value, [catalog.agent], max_age_days=int(s.get("max_age_days", 90)), owner=user)
    emit("hub_personal_token", "mcphub", user=user, server=server)
    return name


# ---------- the laptop ----------

def bypass(config: Path, catalog: Catalog) -> list[dict]:
    """An agent configuration that reaches an internal MCP server without the gateway, or that holds a token itself (AGT-05)."""
    servers = components().load_mcp_config(config)
    internal = {urlparse(s["url"]).hostname: n for n, s in catalog.servers.items()}
    out = []
    for name, s in servers.items():
        host = urlparse(str(s.get("url", ""))).hostname
        if host in internal:
            out.append({"server": name, "rule": "H001", "title": f"直连内部 MCP（{internal[host]}），没有经过网关"})
    out += [{"server": f.evidence.partition(":")[0], "rule": f.rule, "title": f.title} for f in components().scan_mcp_servers(servers, config.name)
            if f.rule == "M003" or f.severity >= Severity.HIGH and f.rule.startswith("M")]
    return out


# ---------- serving ----------

def _bearer() -> str | None:
    from fastmcp.server.dependencies import get_http_headers
    h = get_http_headers(include={"authorization"}).get("authorization", "")
    return h[7:] if h.lower().startswith("bearer ") else None


def _client_name() -> str:
    from fastmcp.server.dependencies import get_http_headers
    h = get_http_headers(include={"user-agent", "x-adss-client"})
    return re.sub(r"[^\w./ -]", "", h.get("x-adss-client") or h.get("user-agent") or "unknown")[:60]


def _agent_token() -> str | None:
    from fastmcp.server.dependencies import get_http_headers
    return get_http_headers(include={"x-adss-agent-token"}).get("x-adss-agent-token") or None


def _client_in(token: str) -> str:
    """The client that a login token names. Only for a token whose signature was checked."""
    t = jwt.decode(token, options={"verify_signature": False})
    return str(t.get("azp") or t.get("client_id") or "")


def _login(hub: Hub):
    """Over HTTP, a request without a valid login gets 401. With a company provider, the answer also says where to log in, as the MCP
    authorization specification asks: WWW-Authenticate names the protected resource metadata (RFC 9728), which names the provider."""
    from fastmcp.server.auth import AccessToken, RemoteAuthProvider, TokenVerifier

    class Login(TokenVerifier):
        async def verify_token(self, token):
            try:
                who = await asyncio.to_thread(hub.user, token)
            except HubError:
                return None
            return AccessToken(token=token, client_id=who["id"], subject=who["id"], scopes=[])  # one session belongs to one person

    m = company.mcp() if (company := company_login()) else None
    if not m:
        return Login()
    u = urlparse(m["resource"])
    return RemoteAuthProvider(Login(), [m["issuer"]], f"{u.scheme}://{u.netloc}", scopes_supported=m["scopes"], challenge_scopes=m["scopes"])


def _task() -> str | None:
    from fastmcp.server.dependencies import get_http_headers
    return get_http_headers(include={"x-adss-task"}).get("x-adss-task") or None


def build(hub: Hub):
    """A FastMCP server. Tools are named <server>_<tool>. Each person lists and calls only the tools of their role."""
    from fastmcp import FastMCP
    from fastmcp.exceptions import ToolError
    from fastmcp.server.middleware import Middleware
    from fastmcp.tools import Tool, ToolResult

    public = {n.replace(".", "_"): n for n in hub.cat.tools}

    class Proxied(Tool):
        async def run(self, arguments):
            try:
                r = await hub.call(_bearer(), _client_name(), public[self.name], arguments or {}, _task(), _agent_token())
            except HubError as e:
                raise ToolError(str(e)) from None
            return ToolResult(content=r["content"][0]["text"], structured_content=r["structured"], is_error=r["is_error"])

    class Visible(Middleware):
        async def on_list_tools(self, context, call_next):
            try:
                mine = set(hub.tools(_bearer()))
            except HubError:
                return []
            return [t for t in await call_next(context) if public.get(t.name) in mine]

    srv = FastMCP("adss-mcp-hub", auth=_login(hub))
    for pub, n in public.items():
        t = hub.cat.tools[n]
        srv.add_tool(Proxied(name=pub, description=t.description or n, parameters=t.params))
    srv.add_middleware(Visible())
    return srv


def _register(task: str, by: str, source: str | None, checked: str, client: str, hours: float) -> int:
    import sys
    if checked and not source:
        print("新授权还需要 --from：它代替哪个任务", file=sys.stderr)
        return 2
    said = (f"对象、动作和最终参数已用独立来源核对，来源是 {printable(checked, 400)}。原任务的内容不能算独立来源。" if checked else
            f"继续任务 {printable(source)}，保留它的来源等级。" if source else "这是全新的任务，不使用其他任务、工单或对话的内容。")
    print(f"{by} 确认：{said}")
    reviewers.login(by)
    state = call_gateway.State()
    trust, secret = start_task(state, task, by, source, checked, client, hours)
    reviewers.record_approval("task", task, by, "gate", agent="", source=source or "", checked=checked, trust=trust)
    print(f"已登记任务 {printable(task)}，等级 {trust}。任务凭证（只显示一次）：{secret}\n{hours:g} 小时内有效。只在做这个任务的客户端中设置请求头 X-ADSS-Task，值是这个凭证。"
          f"网关只接受登录令牌中的客户端是 {printable(client, 60)} 的请求。"
          f"做别的任务时，登记另一个。做完后吊销：tool-gateway shared-mcp task-end {printable(task)} --by {by}")
    return 0


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("check", help="检查目录，并列出每个角色能用的工具")
    x.add_argument("catalog", type=Path)
    x = s.add_parser("bypass", help="检查本机的 Agent 配置是否绕过网关或存放令牌")
    x.add_argument("config", type=Path), x.add_argument("--catalog", type=Path, required=True)
    x = s.add_parser("token-put", help="登记本人在不支持令牌交换的系统中的个人令牌")
    x.add_argument("server"), x.add_argument("--catalog", type=Path, required=True), x.add_argument("--by", required=True)
    x = s.add_parser("task", help="登记本人的一个业务任务，得到任务凭证；每个任务有自己的来源等级")
    x.add_argument("task"), x.add_argument("--by", required=True, help="本人在终端登录")
    x.add_argument("--from", dest="source", help="继续哪个任务，或使用哪个任务的结果")
    x.add_argument("--checked", default="", help="核对对象、动作和最终参数时用的独立可信来源；写了它就是新授权")
    x.add_argument("--client", required=True, help="使用凭证的客户端在登录平台中的编号，即登录令牌中的 azp 或 client_id")
    x.add_argument("--hours", type=float, default=TASK_HOURS, help=f"凭证的期限，默认 {TASK_HOURS} 小时，最长 {TASK_HOURS_MAX} 小时")
    x = s.add_parser("task-end", help="吊销一个任务的凭证；已经发往内部系统的请求撤不回")
    x.add_argument("task"), x.add_argument("--by", required=True, help="登记任务的本人或安全人员，在终端登录")
    x = s.add_parser("serve", help="以 HTTP 运行网关")
    x.add_argument("catalog", type=Path), x.add_argument("--host", default="127.0.0.1"), x.add_argument("--port", type=int, default=8765)
    x.add_argument("--token-file", type=Path, help="网关自己的工作负载令牌（例如 Kubernetes 投射的文件），代替客户端凭证")

    def run(a) -> int:
        if a.action == "check":
            cat = Catalog.load(a.catalog)
            for role in sorted(reviewers.ROLES):
                print(f"{role:<10}{'、'.join(cat.visible(role)) or '-'}")
            if todo := tool_call_policy.without_levels(cat.tools):
                print(f"⚠️  {len(todo)} 个工具的数据等级不完整：\n   " + "\n   ".join(todo))
            return 0
        if a.action == "bypass":
            bad = bypass(a.config, Catalog.load(a.catalog))
            for b in bad:
                print(f"[{b['rule']}] {b['server']}：{b['title']}")
            return 2 if bad else 0
        if a.action == "token-put":
            import getpass
            reviewers.login(a.by)
            print("已保存到", put_personal(Catalog.load(a.catalog), a.server, a.by, getpass.getpass(f"{a.server} 的个人令牌：")))
            return 0
        if a.action == "task":
            return _register(a.task, a.by, a.source, a.checked, a.client, a.hours)
        if a.action == "task-end":
            reviewers.login(a.by)
            n = end_task(a.task, a.by)
            print(f"已吊销 {n} 个凭证。之后的调用会被拒绝；已经发往内部系统的请求撤不回" if n else "没有可以吊销的凭证：任务没有登记，已经吊销，或者不是你的任务")
            return 0 if n else 1
        import getpass
        identities()  # without it nobody can log in: say so before the first call, not at each one
        cat = Catalog.load(a.catalog)
        # The platform renews the file, so it is read for every token.
        hub = Hub(cat, (lambda: a.token_file.read_text("utf-8").strip()) if a.token_file else getpass.getpass(f"网关身份 {cat.agent} 的客户端凭证："))
        emit("result_trust_claims", "mcphub", agent=cat.agent, claims=call_gateway.trust_claims(cat.tools))
        m = company.mcp() if (company := company_login()) else None
        build(hub).run(transport="http", host=a.host, port=a.port, path=urlparse(m["resource"]).path if m else None)
        return 0
    p.set_defaults(fn=run)

