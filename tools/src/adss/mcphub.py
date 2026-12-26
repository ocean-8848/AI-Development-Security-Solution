"""K07 shared MCP gateway for many employees: company login (OIDC), tools by role, a downstream token for each call, no business token on the laptop.

Employees point their agents at one address. The gateway checks the token that the company OAuth platform issued to it, shows each
person only the tools of their role, decides each call with the T x R matrix of K07, and gets a token for the one internal MCP
server that is called: by token exchange (K12) where the server accepts it, otherwise from the vault. The person's own token is
never passed through (IAM-06).
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from urllib.parse import urlparse

import jwt
import yaml

from . import gate, guard, identity, oidc, people, secretstore
from .keys import public_key
from .models import Severity
from .store import emit

HUB_AUD = "adss-mcp-hub"          # the audience of the tokens the company OAuth platform issues to the gateway
AUTH = ("exchange", "personal", "service")
EVERYONE = "all"
IDLE_RESET = 8 * 3600             # a person's trust level starts again at T1 after a working day without calls
RISKS = ("R0", "R1", "R2", "R3")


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
    result_level: str | None = None       # data levels, as in the policy of the gate
    max_level: str | None = None
    over_level: str = "needs_approval"


@dataclass
class Catalog:
    agent: str                            # the gateway's own identity in K12
    servers: dict[str, dict]
    tools: dict[str, HubTool]
    calls_per_session: int = 300
    resource_hosts: list[str] = field(default_factory=list)
    trial_until: date | None = None       # up to and including this day, R0-R2 are only recorded (K07)
    require_agent: bool = False           # every call needs the agent's own token too: a right counts only when both have it

    @classmethod
    def load(cls, path: Path) -> "Catalog":
        raw = yaml.safe_load(Path(path).read_text("utf-8")) or {}
        if unknown := set(raw) - {"agent", "servers", "tools", "limits", "resource_hosts", "require_agent", "trial_until"}:
            raise HubError(f"未知的字段：{', '.join(sorted(unknown))}")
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
            srv = servers.get(tp.server)
            if not srv:
                raise HubError(f"{name}：没有对应的 Server")
            if tp.risk not in RISKS:
                raise HubError(f"{name}：risk 必须是 R0–R3")
            if tp.result_trust not in gate.MATRIX:  # "1" sorts before every level and would switch the taint off
                raise HubError(f"{name}：result_trust 必须是 T0–T4")
            if why := gate.level_error(tp):
                raise HubError(f"{name}：{why}")
            if bad := [r for r in tp.roles if r != EVERYONE and r not in people.ROLES]:
                raise HubError(f"{name}：未知的角色 {'、'.join(bad)}")
            if srv["auth"] == "exchange" and not tp.scope:
                raise HubError(f"{name}：令牌交换需要 scope")
            # A service account sees everyone's data; only the gateway's filter stands between people. Only reading goes that way.
            if srv["auth"] == "service" and tp.risk not in ("R0", "R1"):
                raise HubError(f"{name}：服务账号只能用于只读工具（R0、R1），写操作要用令牌交换或个人令牌")
            # R3 needs an elevation approved by another person (IAM-07). Only an exchanged token can carry it.
            if tp.risk == "R3" and srv["auth"] != "exchange":
                raise HubError(f"{name}：R3 工具只能经令牌交换调用，才能按次提权")
            tp.name = tp.name or name.partition(".")[2]
            tools[name] = tp
        if len({n.replace(".", "_") for n in tools}) != len(tools):
            raise HubError("工具对外名称冲突")
        return cls(str(raw.get("agent", "")), servers, tools, int((raw.get("limits") or {}).get("calls_per_session", 300)),
                   guard.resource_hosts(raw, "resource_hosts"), gate.trial_end(raw.get("trial_until")), raw.get("require_agent", False))

    def visible(self, role: str) -> list[str]:
        return sorted(n for n, t in self.tools.items() if EVERYONE in t.roles or role in t.roles)


async def _send(server: dict, headers: dict, tool: str, args: dict):
    """Call one internal MCP server with the credentials of this call only."""
    from fastmcp import Client
    from fastmcp.client.transports import StreamableHttpTransport
    async with Client(StreamableHttpTransport(server["url"], headers=headers)) as c:
        r = await c.call_tool(tool, args, raise_on_error=False)
    blocks = [b.model_dump(mode="json", by_alias=True, exclude_none=True) for b in r.content]
    return {"content": blocks, "structured": r.structured_content, "is_error": r.is_error}


class Hub:
    def __init__(self, catalog: Catalog, secret, send=None, state: gate.State | None = None):
        """secret: the gateway's client secret, or a function that returns its current workload token (K12)."""
        self.cat, self.secret, self.send = catalog, secret, send or _send
        self.state = state or gate.State()
        self.engines: dict[str, gate.Engine] = {}
        self.last: dict[str, float] = {}

    def user(self, token: str | None) -> dict:
        """The token comes from the company OAuth platform, issued to this gateway. A person who has left is refused at once."""
        if not token:
            raise HubError("没有登录：请先通过公司统一登录获取令牌")
        if oidc.issuer_of(token) != identity.ISSUER:
            try:
                return oidc.mcp_user(token)
            except oidc.OidcError as e:
                raise HubError(str(e)) from e
        try:
            t = jwt.decode(token, public_key(), ["EdDSA"], audience=HUB_AUD, issuer=identity.ISSUER, options={"require": ["exp", "sub", "aud"]})
        except jwt.PyJWTError as e:
            raise HubError(f"令牌无效：{type(e).__name__}") from e
        if t.get("typ") != "user":
            raise HubError("令牌类型错误：网关只接受员工本人的登录令牌")
        try:
            return people.get(t["sub"])
        except people.PeopleError as e:
            raise HubError(str(e)) from e

    def tools(self, token: str | None) -> list[str]:
        return self.cat.visible(self.user(token)["role"])

    def _engine(self, person: dict) -> gate.Engine:
        """One trust level and one data level per person, shared by all their agents. Streamable HTTP here keeps no session, and a client name
        is only a header: an agent that read a hostile ticket could reset its taint by renaming itself or reconnecting."""
        key, now = person["id"], time.time()
        if now - self.last.get(key, now) > IDLE_RESET:
            self.engines.pop(key, None)
        self.last[key] = now
        tools = {n: gate.ToolPolicy(t.risk, t.result_trust, result_level=t.result_level, max_level=t.max_level, over_level=t.over_level)
                 for n, t in ((n, self.cat.tools[n]) for n in self.cat.visible(person["role"]))}
        if key not in self.engines:
            pol = gate.Policy(f"{self.cat.agent}:{person['id']}", {s: {} for s in self.cat.servers},
                              tools, "T1", calls_per_session=self.cat.calls_per_session, resource_hosts=self.cat.resource_hosts, trial_until=self.cat.trial_until)
            self.engines[key] = gate.Engine(pol, self.state)
        self.engines[key].policy.tools = tools  # the role can change; the trust level stays
        return self.engines[key]

    def credentials(self, person: dict, token: str, tool: str, via: str | None = None) -> tuple[dict, str]:
        """Headers for the internal server, and what to write in the log. The person's own token never goes out.
        via: the token of the calling agent. An exchanged token then names it, so the internal server sees the whole chain."""
        t = self.cat.tools[tool]
        s, uid = self.cat.servers[t.server], person["id"]
        try:
            if s["auth"] == "exchange":
                if oidc.issuer_of(token) != identity.ISSUER:  # user() has checked it; K12 gets its own statement of who the person is
                    token = identity.user_token(uid, 60, HUB_AUD)
                secret = self.secret() if callable(self.secret) else self.secret
                tok = identity.issue(self.cat.agent, secret, s["audience"], [t.scope], subject_token=token, subject_audience=HUB_AUD, via=via)
                return {"Authorization": f"Bearer {tok}"}, jwt.decode(tok, options={"verify_signature": False})["jti"]
            if s["auth"] == "personal":
                lid, val = secretstore.lease(s["token"].format(user=uid), self.cat.agent, ttl=60)
                return {s.get("header", "Authorization"): f"{s.get('prefix', 'Bearer')} {val}".strip()}, lid
            lid, val = secretstore.lease(s["token"], self.cat.agent, ttl=60)
            return {s.get("header", "Authorization"): f"{s.get('prefix', 'Bearer')} {val}".strip(), "X-ADSS-User": uid}, lid
        except (OSError, UnicodeError) as e:
            raise HubError(f"读不出网关自己的凭证：{type(e).__name__}") from e
        except identity.IdentityError as e:
            if t.risk == "R3":
                raise HubError(f"{e}。R3 操作要先申请临时权限：adss id request-jit {self.cat.agent} --audience {s['audience']} "
                               f"--scope {t.scope} --for {uid}，由安全人员批准") from e
            raise HubError(str(e)) from e
        except secretstore.SecretError as e:
            hint = f"。请先在网关登记你的个人令牌：adss mcphub token-put {t.server} --by {uid}" if s["auth"] == "personal" else ""
            raise HubError(f"{e}{hint}") from e

    async def call(self, token: str | None, client: str, tool: str, args: dict, agent_token: str | None = None) -> dict:
        """client: the agent's name, for the log only. agent_token: proves which agent calls. It must work for the same person."""
        person = self.user(token)
        if why := self.state.killed(self.cat.agent):  # one switch stops the gateway for everyone (AGT-23)
            raise HubError(f"ADSS 拒绝：网关已停用：{why}")
        if tool not in self.cat.visible(person["role"]):
            emit("hub_denied", "mcphub", user=person["id"], client=client, tool=tool, reason="role")
            raise HubError(f"{tool} 不在你的角色（{person['role']}）可用的工具中")
        if agent_token or self.cat.require_agent:
            try:
                client = identity.authorise(agent_token, tool, HUB_AUD, person["id"], lambda p: self.cat.visible(p["role"]))["agent"]
            except ValueError as e:
                raise HubError(str(e)) from e
        eng = self._engine(person)
        d = eng.decide(tool, args)
        if d.action == "deny":
            raise HubError(f"ADSS 拒绝：{'；'.join(d.reasons)}")
        if d.action == "needs_approval":
            raise HubError(f"ADSS 等待人工确认（{'；'.join(d.reasons)}）。{self.state.how_to_approve(d.approval)}，然后用相同的参数重试")
        headers, ref = self.credentials(person, token, tool, agent_token)
        t = self.cat.tools[tool]
        own = [w for k, v in headers.items() if k != "X-ADSS-User" for w in v.split()[-1:] if len(w) >= 8]
        try:
            r = await self.send(self.cat.servers[t.server], headers, t.name, args)
        except Exception as e:  # an error message is content from the server too
            text, _, injected, hits = gate.clean_call([{"type": "text", "text": str(e)}], None, self.cat.resource_hosts, own=own)
            eng.observe(tool, injected, hits, text)
            raise HubError(f"工具出错：{text}") from None
        text, structured, injected, hits = gate.clean_call(r.get("content"), r.get("structured"), self.cat.resource_hosts, own=own)
        eng.observe(tool, injected, hits, [text, structured])
        emit("hub_call", "mcphub", user=person["id"], client=client, tool=tool, server=t.server, auth=self.cat.servers[t.server]["auth"],
             credential=ref, decision=d.action, risk=d.risk, trust=eng.trust)
        return {"content": [{"type": "text", "text": text}], "structured": structured, "is_error": bool(r.get("is_error"))}


def put_personal(catalog: Catalog, server: str, user: str, value: str) -> str:
    """The person's own token for a system without token exchange goes into the vault, readable only by the gateway."""
    s = catalog.servers.get(server)
    if not s or s["auth"] != "personal":
        raise HubError(f"{server} 不使用个人令牌")
    people.get(user)
    name = s["token"].format(user=user)
    secretstore.put(name, value, [catalog.agent], max_age_days=int(s.get("max_age_days", 90)), owner=user)
    emit("hub_personal_token", "mcphub", user=user, server=server)
    return name


# ---------- the laptop ----------

def bypass(config: Path, catalog: Catalog) -> list[dict]:
    """An agent configuration that reaches an internal MCP server without the gateway, or that holds a token itself (AGT-05)."""
    from .scan import load_mcp_config, scan_mcp_servers
    servers = load_mcp_config(config)
    internal = {urlparse(s["url"]).hostname: n for n, s in catalog.servers.items()}
    out = []
    for name, s in servers.items():
        host = urlparse(str(s.get("url", ""))).hostname
        if host in internal:
            out.append({"server": name, "rule": "H001", "title": f"直连内部 MCP（{internal[host]}），没有经过网关"})
    out += [{"server": f.evidence.partition(":")[0], "rule": f.rule, "title": f.title} for f in scan_mcp_servers(servers, config.name)
            if f.rule == "M003" or f.severity >= Severity.HIGH and f.rule.startswith("M")]
    return out


# ---------- serving ----------

def _bearer() -> str | None:
    from fastmcp.server.dependencies import get_http_headers
    h = get_http_headers(include={"authorization"}).get("authorization", "")
    return h[7:] if h.lower().startswith("bearer ") else None


def _agent_token() -> str | None:
    from fastmcp.server.dependencies import get_http_headers
    return get_http_headers(include={"x-adss-agent-token"}).get("x-adss-agent-token") or None


def _client_name() -> str:
    from fastmcp.server.dependencies import get_http_headers
    h = get_http_headers(include={"user-agent", "x-adss-client"})
    return re.sub(r"[^\w./ -]", "", h.get("x-adss-client") or h.get("user-agent") or "unknown")[:60]


def _auth(hub: Hub):
    """Over HTTP, a request without a valid login gets 401. With a company provider, the answer also says where to log in, as the MCP
    authorization specification asks: WWW-Authenticate names the protected resource metadata (RFC 9728), which names the provider."""
    import anyio
    from fastmcp.server.auth import AccessToken, RemoteAuthProvider, TokenVerifier

    class Login(TokenVerifier):
        async def verify_token(self, token):
            try:
                who = await anyio.to_thread.run_sync(hub.user, token)
            except HubError:
                return None
            return AccessToken(token=token, client_id=who["id"], subject=who["id"], scopes=[])  # one session belongs to one person

    if not (m := oidc.mcp()):
        return Login()
    u = urlparse(m["resource"])
    return RemoteAuthProvider(Login(), [m["issuer"]], f"{u.scheme}://{u.netloc}", scopes_supported=m["scopes"], challenge_scopes=m["scopes"])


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
                r = await hub.call(_bearer(), _client_name(), public[self.name], arguments or {}, _agent_token())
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

    srv = FastMCP("adss-mcp-hub", auth=_auth(hub))
    for pub, n in public.items():
        t = hub.cat.tools[n]
        srv.add_tool(Proxied(name=pub, description=t.description or n, parameters=t.params))
    srv.add_middleware(Visible())
    return srv


def register(sub) -> None:
    p = sub.add_parser("mcphub", help="K07 多人共用的 MCP 网关：公司统一登录，按角色可见，每次调用换取下游令牌")
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("check", help="检查目录，并列出每个角色能用的工具")
    x.add_argument("catalog", type=Path)
    x = s.add_parser("bypass", help="检查本机的 Agent 配置是否绕过网关或存放令牌")
    x.add_argument("config", type=Path), x.add_argument("--catalog", type=Path, required=True)
    x = s.add_parser("token-put", help="登记本人在不支持令牌交换的系统中的个人令牌")
    x.add_argument("server"), x.add_argument("--catalog", type=Path, required=True), x.add_argument("--by", required=True)
    x = s.add_parser("serve", help="以 HTTP 运行网关")
    x.add_argument("catalog", type=Path), x.add_argument("--host", default="127.0.0.1"), x.add_argument("--port", type=int, default=8765)
    x.add_argument("--token-file", type=Path, help="网关自己的工作负载令牌（例如 Kubernetes 投射的文件），代替客户端凭证")

    def run(a) -> int:
        if a.action == "check":
            cat = Catalog.load(a.catalog)
            for role in sorted(people.ROLES):
                print(f"{role:<10}{'、'.join(cat.visible(role)) or '-'}")
            if todo := gate.without_levels(cat.tools):
                print(f"⚠️  {len(todo)} 个工具的数据等级不完整：\n   " + "\n   ".join(todo))
            return 0
        if a.action == "bypass":
            bad = bypass(a.config, Catalog.load(a.catalog))
            for b in bad:
                print(f"[{b['rule']}] {b['server']}：{b['title']}")
            return 2 if bad else 0
        if a.action == "token-put":
            import getpass
            people.login(a.by)
            print("已保存到", put_personal(Catalog.load(a.catalog), a.server, a.by, getpass.getpass(f"{a.server} 的个人令牌：")))
            return 0
        import getpass
        cat = Catalog.load(a.catalog)
        # The platform renews the file, so it is read for every token.
        hub = Hub(cat, (lambda: a.token_file.read_text("utf-8").strip()) if a.token_file else getpass.getpass(f"网关身份 {cat.agent} 的客户端凭证："))
        m = oidc.mcp()
        build(hub).run(transport="http", host=a.host, port=a.port, path=urlparse(m["resource"]).path if m else None)
        return 0
    p.set_defaults(fn=run)

