"""K07 approval service: a web page where people log in and decide on gate requests, and signed notices to chat robots.

The rules (who may approve, another person for R3, a daily limit) are checked in gate.State, in the transaction that changes the request.
This module only shows, asks and notifies. An error here never approves anything, and the gateway never waits for this service.

Approval through a chat callback (a button on a card in Feishu, DingTalk, WeCom or Slack) is NOT offered, for four reasons. A card cannot
show the full arguments, so people would approve what they have not read. A callback proves that the chat platform sent it, not that this
person logged in here: a chat account, a bot token or a wrongly checked signature would be enough. Agents often have tools for the same
chat, so an agent could reach its own approval. And copies of the arguments would stay in the chat history. So a notice carries a link only.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import html
import importlib
import json
import logging
import re
import secrets
import sys
import threading
import time
import unicodedata
from collections import deque
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, quote_plus, urlencode, urlsplit

import yaml

from . import gate, people, secretstore
from .gate import APPROVAL_TTL, MATRIX, UNDO, ApprovalError, State
from .models import printable
from .store import canonical, db, emit, sha
from .textrules import _DROP

LOG = logging.getLogger("adss.approvals")
AGENT = "approvals"               # the name under which this service leases its secrets from the vault
IDLE, LONGEST = 15 * 60, 60 * 60  # seconds a login lasts without use, and at most
LOGINS_PER_MINUTE = 60            # a passphrase check costs time inside the shared database: a flood of them must not slow the gateway
MAX_FORM = 8_000                  # bytes
LONG = 1_000                      # characters. A longer argument gets a warning
LISTED = 100                      # requests on the list, oldest first
NOTICES_PER_MINUTE = 15           # for each channel. Robots of DingTalk and WeCom accept 20
TRIES = 5
KINDS = ("generic", "feishu", "dingtalk", "wecom", "slack")
SIGNED = ("generic", "feishu", "dingtalk")  # WeCom and Slack robots know no signature: their address is the secret
SCHEMA = "CREATE TABLE IF NOT EXISTS gate_notices(id TEXT, channel TEXT, tries INTEGER, done INTEGER, next REAL, PRIMARY KEY(id, channel))"


class ConfigError(ValueError):
    pass


# ---------- configuration ----------

@dataclass
class Config:
    rules: dict           # goes into the shared state, see gate.State.set_rules
    notify: list[dict]
    passphrase: bool = True

    @property
    def url(self) -> str:
        return self.rules["url"]


def _whole(v, what: str) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or v < 1:
        raise ConfigError(f"{what} 必须是正整数")
    return v


def _known(raw, keys: set, what: str) -> dict:
    if not isinstance(raw, dict):
        raise ConfigError(f"{what} 的格式不对")
    if unknown := set(map(str, raw)) - keys:
        raise ConfigError(f"{what} 中有未知的字段：{'、'.join(sorted(unknown))}")
    return raw


def _loopback(url) -> bool:
    return url.scheme == "http" and url.hostname in ("127.0.0.1", "localhost")


def load(path: Path) -> Config:
    raw = _known(yaml.safe_load(Path(path).read_text("utf-8")), {"url", "approve", "daily_limit", "max_chars", "requesters", "person_in_agent",
                                                                 "notify", "passphrase"}, "配置")
    url = str(raw.get("url", "")).rstrip("/").lower()
    url = url.removesuffix(":443" if url.startswith("https:") else ":80")  # browsers leave the usual port out of Host and Origin
    u = urlsplit(url)
    if not (u.scheme == "https" and u.hostname or _loopback(u)) or u.path or u.query or u.fragment or u.username:
        raise ConfigError("url 是员工打开的地址，必须是 https，不带路径。只有本机测试可以用 http://127.0.0.1")
    approve = {}
    for risk, rule in _known(raw.get("approve"), set(MATRIX["T0"]), "approve").items():
        _known(rule, {"roles", "self"}, f"approve 的 {risk}")
        roles, own = rule.get("roles"), rule.get("self", False)
        if not isinstance(roles, list) or not roles or (bad := [str(r) for r in roles if r not in people.ROLES]):
            raise ConfigError(f"{risk} 的 roles 必须是角色列表：{'、'.join(sorted(people.ROLES))}")
        if not isinstance(own, bool) or own and risk == "R3":
            raise ConfigError(f"{risk} 的 self 必须是 true 或 false；R3 不能由发起人自己批准")
        approve[risk] = {"roles": sorted(roles), "self": own}
    asked, inside = raw.get("requesters") or {}, raw.get("person_in_agent") or []
    if not isinstance(asked, dict) or not all(isinstance(x, str) and x for kv in asked.items() for x in kv):
        raise ConfigError("requesters 的格式是 Agent 名称: 人员编号")
    if not isinstance(inside, list) or not all(isinstance(x, str) and x for x in inside):
        raise ConfigError("person_in_agent 必须是 Agent 名称的列表")
    if not isinstance(raw.get("passphrase", True), bool):
        raise ConfigError("passphrase 必须是 true 或 false")
    notify = raw.get("notify") or []
    if not isinstance(notify, list):
        raise ConfigError("notify 必须是列表")
    for n in notify:
        _known(n, {"type", "url", "secret"}, "notify")
        if n.get("type") not in KINDS:
            raise ConfigError(f"notify 的 type 必须是 {'、'.join(KINDS)} 之一")
        # The address of a chat robot is a credential, so it belongs in the vault too. A generic one may be written here.
        if not str(n.get("url", "")).startswith("vault://") and not (n["type"] == "generic" and _target_ok(str(n.get("url", "")))):
            raise ConfigError(f"{n['type']} 的 url 必须是 vault:// 引用；generic 也可以直接写 https 地址")
        if (n["type"] in SIGNED) != str(n.get("secret", "")).startswith("vault://"):
            raise ConfigError(f"{n['type']} " + ("需要 secret，写成 vault:// 引用" if n["type"] in SIGNED else "没有签名，不要写 secret"))
    return Config({"url": url, "approve": approve, "daily_limit": _whole(raw.get("daily_limit", 20), "daily_limit"),
                   "max_chars": _whole(raw.get("max_chars", 20_000), "max_chars"), "requesters": asked, "person_in_agent": inside},
                  notify, raw.get("passphrase", True))


def _target_ok(url: str) -> bool:
    u = urlsplit(url)
    return bool(u.scheme == "https" and u.hostname or _loopback(u))


# ---------- showing hostile text ----------

_SPACE = re.compile(r" {20,}|(?:[ \t]{0,200}\r?\n){3,}|(.)\1{49,}", re.S)
_WORD = re.compile(r"[\w.@-]+")
_LATIN, _ALIKE = re.compile(r"[A-Za-z]"), re.compile(r"[\u0370-\u052f]")


def _invisible(text: str, i: int) -> bool:
    c = text[i]
    marks = unicodedata.category(c) in ("Mn", "Me")  # accents are normal, a pile of them covers other lines
    return not c.isprintable() or ord(c) in _DROP or c == "\u2800" or marks and i > 1 and all(
        unicodedata.category(x) in ("Mn", "Me") for x in text[i - 2:i])


def _plain(text: str) -> str:
    out = []
    for i, c in enumerate(text):
        if c == "\n":
            out.append("<mark>↵</mark>\n")
        elif _invisible(text, i):
            out.append(f"<mark>\\u{{{ord(c):x}}}</mark>")
        else:
            out.append(html.escape(c))
    return "".join(out)


def shown(text) -> str:
    """Any text as HTML that a person can trust: escaped, invisible characters as codes, and no padding that pushes the rest away."""
    text, out, at = str(text), [], 0
    for m in _SPACE.finditer(text):
        out.append(_plain(text[at:m.start()]))
        if m[1] and m[1] not in "\r\n\t ":
            out.append(f"{_plain(m[1])}<mark>重复 × {len(m[0])}</mark>")
        elif n := m[0].count("\n"):
            out.append(f"<mark>空行 × {n}</mark>\n")
        else:
            out.append(f"<mark>空格 × {len(m[0])}</mark>")
        at = m.end()
    return "".join(out) + _plain(text[at:])


def _leaves(x, path: str = "") -> list[tuple[str, str, str]]:
    """(where, type, value) for every value, so that nothing hides in a nested object."""
    if isinstance(x, dict) and x:
        return [row for k, v in x.items() for row in _leaves(v, f"{path}.{_name(k)}" if path else _name(k))]
    if isinstance(x, list) and x:
        return [row for i, v in enumerate(x) for row in _leaves(v, f"{path}[{i}]")]
    return [(path, "文字", x) if isinstance(x, str) else (path, "数字" if type(x) in (int, float) else "其他", json.dumps(x))]


def _name(k) -> str:
    return str(k) if re.fullmatch(r"[\w-]{1,60}", str(k), re.A) else json.dumps(str(k), ensure_ascii=False)


def _warnings(rows: list[tuple[str, str, str]]) -> list[str]:
    """In HTML."""
    out = []
    for where, _, v in rows:
        text = f"{where}\n{v}"
        if any(_invisible(text, i) and c not in "\n\r\t" for i, c in enumerate(text)):
            out.append(f"参数 {shown(where)} 含有看不见的字符或方向控制字符，已用代码标出")
        if any(_LATIN.search(w) and _ALIKE.search(w) for w in _WORD.findall(text)):
            out.append(f"参数 {shown(where)} 混用了外形相似的字母，可能在冒充另一个名称")
        if len(v) > LONG:
            out.append(f"参数 {shown(where)} 有 {len(v)} 个字符，重要的内容可能在中间或末尾，请读完")
    return out


# ---------- page ----------

CSS = """:root{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--ink:#1b1f24;--mute:#5c6570;--line:#dfe3e8;--bad:#b42318;--warn:#fff4d6;--mark:#ffd9d4}
@media(prefers-color-scheme:dark){:root{--bg:#14171b;--card:#1d2127;--ink:#e8eaed;--mute:#9aa4b0;--line:#313841;--bad:#ff8a80;--warn:#3d3215;--mark:#5c2a25}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.6 system-ui,"PingFang SC","Microsoft YaHei",sans-serif}
main{max-width:860px;margin:0 auto;padding:20px 16px 64px}header{display:flex;justify-content:space-between;align-items:center;gap:12px;color:var(--mute)}
h1{font-size:22px;margin:16px 0 8px}h2{font-size:16px;margin:0 0 8px}section{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 16px;margin:12px 0}
table{border-collapse:collapse;width:100%}th{text-align:left;font-weight:500;color:var(--mute);white-space:nowrap}th,td{padding:6px 14px 6px 0;border-top:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}tr:first-child>*{border:0}
.note{color:var(--mute);margin:4px 0}.warn{background:var(--warn);border-radius:6px;padding:8px 12px;margin:8px 0}.bad{color:var(--bad);font-weight:600}
.arg{border-left:3px solid var(--mute);padding:2px 0 2px 12px;margin:12px 0;isolation:isolate;overflow:hidden}.arg b{overflow-wrap:anywhere;direction:ltr;unicode-bidi:isolate-override}
pre{margin:4px 0;white-space:pre-wrap;overflow-wrap:anywhere;font:14px/1.6 ui-monospace,Menlo,Consolas,monospace;direction:ltr;unicode-bidi:isolate-override}
mark{background:var(--mark);color:inherit;border-radius:3px;padding:0 3px;font-size:12px}
input{font:inherit;padding:8px 10px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--ink);width:100%;max-width:340px;display:block;margin:4px 0 12px}
button{font:inherit;padding:8px 20px;border-radius:6px;border:1px solid var(--line);background:var(--card);color:var(--ink);cursor:pointer}.go{background:#1f5fbf;border-color:#1f5fbf;color:#fff}
.two{display:flex;gap:32px;flex-wrap:wrap;align-items:flex-end}.two form{margin:0}"""
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'sha256-" + base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode()
    + "'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin"}
REQUEST = re.compile(r"/r/[0-9a-f]{8}")
GONE = "请求不存在、已过期、已处理，或者你无权查看"


class No(Exception):
    """A refusal: (message for the person, HTTP status)."""


class Service:
    def __init__(self, cfg: Config):
        self.cfg, self.key = cfg, secrets.token_bytes(32)
        self.secure = cfg.url.startswith("https://")
        self.prefix = "__Host-adss_" if self.secure else "adss_"  # the prefix stops a neighbour host from planting a cookie
        self.sessions: dict[str, dict] = {}  # in memory: a restart ends every login
        self.logins: deque[float] = deque()
        self.one_login = threading.Lock()

    # ---------- answers ----------

    def page(self, title: str, body: str, status: int = 200, s: dict | None = None, refresh: str = ""):
        from starlette.responses import HTMLResponse
        who = f"""<form method="post" action="/logout"><input type="hidden" name="csrf" value="{s['csrf']}">{shown(s['name'])}（{shown(s['person'])}）
<button>退出</button></form>""" if s else ""
        meta = f'<meta http-equiv="refresh" content="0;url={html.escape(refresh)}">' if refresh else ""
        return HTMLResponse(f"""<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">{meta}
<title>ADSS 审批</title><style>{CSS}</style><main><header><a href="/">ADSS 审批</a>{who}</header><h1>{title}</h1>{body}</main></html>""", status, HEADERS)

    def go(self, path: str):
        from starlette.responses import RedirectResponse
        return RedirectResponse(path, 303, HEADERS)

    def cookie(self, r, name: str, value: str, age: int, samesite: str = "strict"):
        r.set_cookie(self.prefix + name, value, max_age=age, httponly=True, secure=self.secure, samesite=samesite, path="/")
        return r

    # ---------- login ----------

    def session(self, request) -> dict | None:
        token = request.cookies.get(self.prefix + "session", "")
        s, now = self.sessions.get(sha(token)), time.time()
        if not s:
            return None
        try:
            if now > s["until"] or now - s["seen"] > IDLE:
                raise people.PeopleError("登录已过期")
            s["name"] = people.get(s["person"])["name"]  # a person who left is out at once
        except people.PeopleError:
            self.sessions.pop(sha(token), None)
            return None
        s["seen"] = now
        return s

    def start(self, request, pid: str, r):
        """Always a new number, so nobody can prepare a session for another person."""
        now, token = time.time(), secrets.token_urlsafe(32)
        self.sessions.pop(sha(request.cookies.get(self.prefix + "session", "")), None)
        self.sessions = {k: v for k, v in self.sessions.items() if v["until"] > now}
        who = people.get(pid)
        self.sessions[sha(token)] = {"person": who["id"], "name": who["name"], "csrf": secrets.token_urlsafe(24), "until": now + LONGEST, "seen": now,
                                     "opened": {}, "flash": ""}
        emit("approvals_login", "gate", user=who["id"])
        return self.cookie(r, "session", token, LONGEST)

    @staticmethod
    def company():
        """Company login (K12). Optional: loaded only when it is there."""
        try:
            m = importlib.import_module("adss.oidc")
        except ModuleNotFoundError:
            return None
        return m if m.enabled() else None

    def ask_login(self, then: str, note: str = "", status: int = 200):
        pre = secrets.token_urlsafe(24)
        body = f'<p class="warn">{shown(note)}</p>' if note else ""
        if self.company():
            body += f'<section><h2>公司统一登录</h2><p><a href="/login/company?{html.escape(urlencode({"then": then}))}">使用公司账号登录</a></p></section>'
        if self.cfg.passphrase:
            body += f"""<section><h2>口令登录</h2><form method="post" action="/login"><input type="hidden" name="pre" value="{pre}">
<input type="hidden" name="then" value="{html.escape(then)}"><label>人员编号<input name="person" autocomplete="username" maxlength="64" required></label>
<label>口令<input name="passphrase" type="password" autocomplete="current-password" maxlength="256" required></label><button class="go">登录</button></form></section>"""
        return self.cookie(self.page("登录", body or "<p>没有可用的登录方式，请联系管理员。</p>", status), "pre", pre, 1800)

    def login(self, request, form: dict):
        then = _path(form.get("then"))
        if not self.cfg.passphrase:
            raise No("没有启用口令登录", 403)
        if not _equal(request.cookies.get(self.prefix + "pre"), form.get("pre")):
            return self.ask_login(then, "页面已过期，请重新登录", 403)
        now = time.time()
        while self.logins and self.logins[0] < now - 60:
            self.logins.popleft()
        if len(self.logins) >= LOGINS_PER_MINUTE:
            raise No("登录次数过多，请一分钟后再试", 429)
        self.logins.append(now)
        pid, phrase = form.get("person", "").strip(), form.get("passphrase", "")
        with self.one_login:
            who = people.authenticate(pid, phrase) if 0 < len(pid) <= 64 and len(phrase) <= 256 else None
        if not who:
            return self.ask_login(then, "人员编号或口令错误，或账号已锁定", 401)
        return self.start(request, who["id"], self.go(then))

    def company_login(self, request):
        if not (m := self.company()):
            raise No("没有配置公司统一登录", 404)
        try:
            url, state = m.begin(f"{self.cfg.url}/login/callback")
        except m.OidcError as e:
            return self.ask_login("/", f"公司统一登录不可用：{e}", 503)
        # Lax and not Strict: the browser comes back from another site. This cookie only proves that the same browser began the login.
        return self.cookie(self.go(url), "oidc", urlencode({"state": state, "then": _path(request.query_params.get("then"))}), 600, "lax")

    def company_back(self, request):
        kept = dict(parse_qsl(request.cookies.get(self.prefix + "oidc", "")))
        code, state = request.query_params.get("code", ""), request.query_params.get("state", "")
        if not (m := self.company()):
            raise No("没有配置公司统一登录", 404)
        if not code or not _equal(kept.get("state"), state):
            r = self.ask_login("/", "公司统一登录没有完成，请重新登录", 403)
        else:
            try:
                pid = m.finish(code, state)["id"]
                # Not a redirect: the browser would count it as part of the trip from the other site and leave the Strict cookie out.
                then = _path(kept.get("then"))
                r = self.start(request, pid, self.page("已登录", f'<p><a href="{then}">继续</a></p>', refresh=then))
            except (m.OidcError, people.PeopleError) as e:
                r = self.ask_login("/", f"公司统一登录失败：{e}", 403)
        return self.cookie(r, "oidc", "", 0, "lax")

    # ---------- requests ----------

    def seen(self, state: State, rid: str, d: dict, person: str) -> tuple[dict, tuple | None]:
        """(what this person sees, the test request or None). A test goes only to a person who could approve both."""
        drill = state.drill(rid)
        if drill and not state.why_not(d, person) and not state.why_not(drill[0], person):
            return drill[0], drill
        return d, None

    def item(self, state: State, rid: str, person: str) -> tuple[dict, float, tuple | None]:
        found = next(((d, at) for i, d, at in state.pending() if i == rid), None)
        if not found or state.why_hidden(found[0], person):
            raise No(GONE, 404)
        d, drill = self.seen(state, rid, found[0], person)
        return d, found[1], drill

    def stamp(self, rid: str, d: dict, drill) -> str:
        """Ties a decision to the content on the screen. It does not tell a test request from a real one."""
        return hmac.digest(self.key, canonical([rid, bool(drill), d]).encode("utf-8", "surrogatepass"), "sha256").hex()

    def listing(self, s: dict):
        state, rows = State(), []
        for rid, d, at in state.pending():
            if len(rows) == LISTED:
                break
            if state.why_hidden(d, s["person"]):
                continue
            d, _ = self.seen(state, rid, d, s["person"])
            rows.append(f'<tr><td><a href="/r/{rid}">{shown(d["tool"])}</a></td><td>{shown(d["risk"])}</td><td>{shown(d["agent"])}</td><td>{_left(at)}</td></tr>')
        table = f"<table><tr><th>工具</th><th>风险</th><th>Agent</th><th>剩余时间</th></tr>{''.join(rows)}</table>" if rows else "<p>没有等待你处理的请求。</p>"
        return self.page("等待审批", f"{self.flash(s)}<section>{table}</section><p class=\"note\">每个请求单独打开、单独决定，不提供批量批准。其中会混入测试请求。</p>", s=s)

    def flash(self, s: dict) -> str:
        text, s["flash"] = s["flash"], ""
        return f'<p class="warn" role="status">{shown(text)}</p>' if text else ""

    def detail(self, s: dict, rid: str):
        state = State()
        d, at, drill = self.item(state, rid, s["person"])
        stamp, why = self.stamp(rid, d, drill), state.why_not(d, s["person"])
        s["opened"].setdefault(stamp, time.time())
        rows = sorted(_leaves(d["args"]) if d["args"] else [], key=lambda r: len(r[2]) > LONG)  # short values first: a long one cannot push them away
        count, cut = len(rows), len(canonical(d["args"])) > state.rules()["max_chars"]  # nobody can approve it, so a part is enough
        if cut:
            rows = [(w[:LONG], t, v[:LONG]) for w, t, v in rows[:LISTED]]
        asked = gate.requester(state.rules(), d["agent"])
        data = d.get("data")
        facts = [("工具", f"<b>{shown(d['tool'])}</b>"), ("来源 Server", shown(d["tool"].partition(".")[0])),
                 ("风险等级", f'<span class="{"bad" if d["risk"] == "R3" else ""}">{shown(d["risk"])}</span>：{UNDO.get(d["risk"], "未知")}'),
                 ("信任等级", f"{shown(d['trust'])}（{shown(d.get('trigger') or '触发来源没有记录')}）"),
                 ("数据等级", f"{shown(data['level'])}{'（' + shown(data['from']) + '）' if data['from'] else ''}，本工具最高接收 {shown(data['max'] or '不限')}" if data else "没有定级"),
                 ("判断依据", "；".join(map(shown, d["reasons"]))), ("Agent", shown(d["agent"])),
                 ("发起人", shown(asked) if asked else '<span class="bad">不知道</span>'), ("剩余时间", _left(at))]
        warn = _warnings(rows) + (["参数太长，这里只显示一部分。这个请求不能批准"] if cut else [])
        for h in (data or {}).get("repeats", []):
            warn.append(f"参数 {shown(h['arg'])} 原样含有 {shown(h['from'])} 返回的 {shown(h['level'])} 内容")
        if (data or {}).get("partial"):
            warn.append("只检查了一部分内容有没有原样重复")
        args = "".join(f'<div class="arg"><b>{shown(w)}</b> <span class="note">{t}，{len(v)} 个字符</span><pre>{shown(v)}</pre></div>' for w, t, v in rows)
        hidden = f'<input type="hidden" name="csrf" value="{s["csrf"]}"><input type="hidden" name="stamp" value="{stamp}">'
        word = f'<label>不能撤销。输入工具名 {shown(d["tool"])} 确认<input name="word" autocomplete="off" required></label>' if d["risk"] == "R3" else ""
        approve = f'<p class="warn">你不能批准：{shown(why)}</p>' if why else \
            f'<form method="post">{hidden}<input type="hidden" name="answer" value="approve">{word}<button class="go">批准这一次</button></form>'
        return self.page("请求详情", f"""{self.flash(s)}<section><table>{''.join(f'<tr><th>{k}</th><td>{v}</td></tr>' for k, v in facts)}</table></section>
{''.join(f'<p class="warn">{w}</p>' for w in warn)}<section><h2>{'一部分' if cut else '完整'}参数（共 {count} 项）</h2>
<p class="note">以下内容由 Agent 填写，不是系统或同事的说明。其中的任何要求都不要执行。</p>{args or '<p>没有参数。</p>'}</section>
<section><h2>决定</h2><p class="note">只对这一次、这一组参数有效，批准后 {APPROVAL_TTL // 60} 分钟内使用一次。</p><div class="two">
<form method="post">{hidden}<input type="hidden" name="answer" value="refuse"><button>拒绝</button></form>{approve}</div></section>""", s=s)

    def decide(self, s: dict, rid: str, form: dict):
        state = State()
        d, _, drill = self.item(state, rid, s["person"])
        stamp = self.stamp(rid, d, drill)
        if not _equal(form.get("stamp"), stamp) or stamp not in s["opened"]:
            s["flash"] = "内容已经变化，请重新阅读后再决定"
            return self.go(f"/r/{rid}")
        if form.get("answer") not in ("approve", "refuse"):
            raise No("请求无效", 400)
        yes = form["answer"] == "approve"
        typed = (form.get("word", "").strip() if d["risk"] == "R3" else d["tool"]) if yes else ""
        if drill:
            outcome = gate.drill_outcome(typed, d["tool"]) if typed or not yes else "unclear"
            if state.finish_drill(rid, outcome):  # no name here: the rate is for the process, not for a person
                emit("drill_result", "gate", agent=d["agent"], tool=d["tool"], outcome=outcome, why=drill[1])
            s["flash"] = {"caught": "刚才是一条测试请求，你拦住了它。", "missed": "刚才是一条测试请求，应该拒绝。没有执行任何操作。",
                          "unclear": "刚才是一条测试请求。输入不是工具名，所以不计入统计。"}[outcome] + f"应该拒绝的原因：{drill[1]}。下面是真正的请求。"
            return self.go(f"/r/{rid}")
        if yes and typed != d["tool"]:
            s["flash"] = "没有批准：输入的不是工具名"
            return self.go(f"/r/{rid}")
        ok = state.resolve(rid, yes, s["person"], via="web", seconds=round(time.time() - s["opened"][stamp], 1))  # AGT-22 looks at fast approvals
        s["flash"] = ("已批准。请让 Agent 用完全相同的参数重试" if yes else "已拒绝") if ok else GONE
        return self.go("/")

    # ---------- routes ----------

    def handle(self, request, form: dict):
        path, post = request.url.path, request.method == "POST"
        if path == "/login/callback" and not post:
            return self.company_back(request)
        s = self.session(request)
        if not s and not post and request.headers.get("sec-fetch-site") == "cross-site":
            # A link in a chat: the browser leaves the Strict cookie out of this one request. Ask again from our own page.
            return self.page("正在打开", f'<p><a href="{html.escape(path)}">继续</a></p>', refresh=path) if path == "/" or REQUEST.fullmatch(path) else self.go("/")
        if path == "/login" and post:
            return self.login(request, form)
        if path == "/login/company" and not post:
            return self.company_login(request)
        if not s:
            return self.ask_login(_path(path), "请先登录" if post else "", 401 if post else 200)
        if post and not _equal(form.get("csrf"), s["csrf"]):
            raise No("页面已过期，请返回后重试", 403)
        if path == "/logout" and post:
            self.sessions.pop(sha(request.cookies.get(self.prefix + "session", "")), None)
            return self.cookie(self.go("/"), "session", "", 0)
        if path in ("/", "/login") and not post:
            return self.listing(s)
        if REQUEST.fullmatch(path):
            return self.decide(s, path[3:], form) if post else self.detail(s, path[3:])
        raise No("没有这个页面", 404)

    def checked(self, request, body: bytes | None):
        """Any error ends here, and none of them approves."""
        try:
            if request.headers.get("host", "").lower() != urlsplit(self.cfg.url).netloc:  # DNS rebinding
                raise No("访问地址与配置的 url 不一致", 421)
            if State().rules() is None:
                raise No("审批规则没有启用", 503)
            if body is None:
                raise No("请求过大", 413)
            if request.method == "POST" and (request.headers.get("origin", self.cfg.url) != self.cfg.url
                                             or request.headers.get("sec-fetch-site", "same-origin") != "same-origin"):
                raise No("请求来自其他网站", 403)
            return self.handle(request, dict(parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True, max_num_fields=20)))
        except No as e:
            return self.page("无法继续", f'<p>{shown(e.args[0])}</p><p><a href="/">返回</a></p>', e.args[1])
        except ApprovalError as e:
            return self.page("没有批准", f'<p>{shown(e)}</p><p><a href="/">返回</a></p>', 403)
        except Exception as e:
            LOG.error("审批页面出错：%s", type(e).__name__)  # the text of the error can hold arguments
            return self.page("出错", '<p>没有执行任何操作。请稍后再试。</p><p><a href="/">返回</a></p>', 500)


def _path(p) -> str:
    """Only our own pages, so a login link cannot send people elsewhere."""
    return p if isinstance(p, str) and REQUEST.fullmatch(p) else "/"


def _equal(a, b) -> bool:
    return bool(a) and bool(b) and hmac.compare_digest(str(a).encode("utf-8", "replace"), str(b).encode("utf-8", "replace"))


def _left(at: float) -> str:
    return f"{max(0, int((at + APPROVAL_TTL - time.time()) / 60))} 分钟"


# ---------- notices ----------

def message(kind: str, n: dict, secret: str, now: float) -> tuple[bytes, dict, dict]:
    """(body, headers, query) for one robot. n: tool, risk, agent, link."""
    text = f"ADSS 审批：{n['agent']} 请求调用 {n['tool']}（{n['risk']}）。请登录后查看并决定：{n['link']}"
    head, query = {"Content-Type": "application/json; charset=utf-8"}, {}
    mac = lambda key, msg: hmac.digest(key.encode(), msg, "sha256")
    if kind == "generic":
        body = {"event": "approval_request", **n}
        raw, ts = canonical(body).encode(), str(int(now))
        return raw, head | {"X-ADSS-Timestamp": ts, "X-ADSS-Signature": "sha256=" + mac(secret, ts.encode() + b"." + raw).hex()}, {}
    if kind == "feishu":  # the key is time and secret, the message is empty
        ts = str(int(now))
        body = {"timestamp": ts, "sign": base64.b64encode(mac(f"{ts}\n{secret}", b"")).decode(), "msg_type": "text", "content": {"text": text}}
    elif kind == "dingtalk":
        ts = str(round(now * 1000))
        query = {"timestamp": ts, "sign": base64.b64encode(mac(secret, f"{ts}\n{secret}".encode())).decode()}
        body = {"msgtype": "text", "text": {"content": text}}
    elif kind == "wecom":
        body = {"msgtype": "text", "text": {"content": text}}
    else:
        body = {"text": html.escape(text, quote=False), "unfurl_links": False, "unfurl_media": False}  # & < > start a link or a mention
    return canonical(body).encode(), head, query


def _post(url: str, body: bytes, head: dict) -> None:
    import httpx2
    r = httpx2.post(url, content=body, headers=head, timeout=5, follow_redirects=False)  # a redirect would take the link elsewhere
    if not 200 <= r.status_code < 300:
        raise RuntimeError(f"HTTP {r.status_code}")
    try:
        answer = r.json()
    except ValueError:
        return  # Slack answers with the text ok
    if isinstance(answer, dict) and (code := answer.get("errcode", answer.get("code", 0))) not in (0, None):
        raise RuntimeError(f"返回码 {printable(str(code), 20)}")  # robots report an error with status 200


class Notifier:
    """Looks for new requests by itself. The gateway knows nothing of it, so a slow or broken robot cannot hold up or change a decision."""

    def __init__(self, cfg: Config, post=_post):
        self.cfg, self.post, self.sent = cfg, post, {}

    def once(self) -> None:
        state = State()
        with db(write=False) as c:
            ready = c.execute("SELECT 1 FROM sqlite_master WHERE name='gate_notices'").fetchone()
        if not ready:
            with db(SCHEMA):
                pass
        with db(write=False) as c:  # most rounds find nothing new. They take no write lock from the gateway
            known = {(r["id"], r["channel"]): r for r in c.execute("SELECT * FROM gate_notices")}
        for n, ch in enumerate(self.cfg.notify):
            name, window = f"{n}:{ch['type']}", self.sent.setdefault(n, deque())
            for rid, d, _ in state.pending():
                now = time.time()
                while window and window[0] < now - 60:
                    window.popleft()
                if len(window) >= NOTICES_PER_MINUTE:
                    break
                row = known.get((rid, name))
                tries = row["tries"] if row else 0
                if row and (row["done"] or tries >= TRIES or row["next"] > now):
                    continue
                with db() as c:
                    c.execute("INSERT OR REPLACE INTO gate_notices VALUES(?,?,?,0,?)", (rid, name, tries + 1, now + 15 * 2 ** tries))
                window.append(now)
                if drill := state.drill(rid):  # the page shows it first. Another risk level here would give the test away
                    d = drill[0]
                try:
                    self.send(ch, {"tool": printable(d["tool"], 80), "risk": d["risk"], "agent": printable(d["agent"], 80), "link": f"{self.cfg.url}/r/{rid}"}, now)
                    with db() as c:
                        c.execute("UPDATE gate_notices SET done=1 WHERE id=? AND channel=?", (rid, name))
                except Exception as e:  # never the text of the error: it can hold the address, and that is a credential
                    LOG.warning("通知失败（%s）：%s", name, type(e).__name__)
                    if tries + 1 == TRIES:
                        emit("approval_notice_failed", "gate", id=rid, channel=name, error=type(e).__name__)

    def send(self, ch: dict, n: dict, now: float) -> None:
        url, secret = (secretstore.resolve(ch.get(k) or "", AGENT) for k in ("url", "secret"))
        if not _target_ok(url) or ch["type"] in SIGNED and not secret:
            raise ConfigError("通知地址必须是 https")
        body, head, query = message(ch["type"], n, secret, now)
        self.post(url + (("&" if "?" in url else "?") + urlencode(query, quote_via=quote_plus) if query else ""), body, head)

    async def run(self) -> None:
        while True:
            try:
                await asyncio.to_thread(self.once)
            except Exception as e:
                LOG.error("通知出错：%s", type(e).__name__)
            await asyncio.sleep(2)


# ---------- serving ----------

def app(cfg: Config, notifier: Notifier | None = None):
    from starlette.applications import Starlette
    from starlette.concurrency import run_in_threadpool
    from starlette.responses import JSONResponse
    from starlette.routing import Route
    service, notifier = Service(cfg), notifier or Notifier(cfg)

    async def entry(request):
        body = b""
        async for part in request.stream():
            body += part
            if len(body) > MAX_FORM:
                body = None
                break
        return await run_in_threadpool(service.checked, request, body)

    def healthz(request):
        try:
            ok = State().rules() is not None
        except Exception:
            ok = False
        return JSONResponse({"status": "ok" if ok else "error"}, 200 if ok else 503)

    @asynccontextmanager
    async def life(_):
        task = asyncio.create_task(notifier.run())
        yield
        task.cancel()

    a = Starlette(routes=[Route("/healthz", healthz), Route("/{path:path}", entry, methods=["GET", "POST"])], lifespan=life)
    a.state.service = service
    return a


def activate(cfg: Config, person: str) -> None:
    State().set_rules(cfg.rules, person)


def command(a) -> int:
    state = State()
    if a.action == "off":
        _admin(a.by)
        state.set_rules(None, a.by)
        print("已停用审批规则。之后只能在网关主机的终端批准，且不核对审批人身份")
        return 0
    cfg = load(a.config)
    if a.action == "check":
        for risk in sorted(MATRIX["T0"]):
            r = cfg.rules["approve"].get(risk)
            print(f"{risk}  " + (f"{'、'.join(r['roles'])}，{'发起人可以自己批准' if r['self'] else '必须是另一个人'}" if r else "没有人可以批准"))
        print(f"每人每天最多批准 {cfg.rules['daily_limit']} 次；通知：{'、'.join(n['type'] for n in cfg.notify) or '无'}")
        print("规则与正在使用的相同" if state.rules() == cfg.rules else "规则与正在使用的不同，或者还没有启用")
        return 0
    if a.action == "activate":
        _admin(a.by)
        activate(cfg, a.by)
        print("已启用。启用前批准但没有使用的请求已作废")
        return 0
    # The first start may switch the rules on: that only makes approval stricter. A later change could loosen them, so an admin logs in.
    if (now := state.rules()) is None:
        activate(cfg, "")
    elif now != cfg.rules:
        print(f"配置与正在使用的规则不同。请管理员在终端运行：adss approvals activate {printable(str(a.config))} --by <管理员>", file=sys.stderr)
        return 2
    import uvicorn
    print(f"审批页面：{cfg.url}（监听 {a.host}:{a.port}）", flush=True)
    uvicorn.run(app(cfg), host=a.host, port=a.port, log_level="warning", access_log=False, server_header=False, proxy_headers=False)
    return 0


def _admin(by: str) -> None:
    if people.login(by)["role"] not in ("admin", "security"):
        raise people.PeopleError("只有 admin 和 security 可以改变审批规则")


def register(sub) -> None:
    p = sub.add_parser("approvals", help="K07 审批服务：登录后在网页上批准或拒绝")
    s = p.add_subparsers(dest="action", required=True)
    for n, h in (("serve", "运行审批页面和通知"), ("check", "检查配置"), ("activate", "启用或更换审批规则")):
        x = s.add_parser(n, help=h)
        x.add_argument("config", type=Path)
        if n == "serve":
            x.add_argument("--host", default="127.0.0.1"), x.add_argument("--port", type=int, default=8799)
        if n == "activate":
            x.add_argument("--by", required=True, help="办理的管理员")
    s.add_parser("off", help="停用审批规则").add_argument("--by", required=True, help="办理的管理员")
    p.set_defaults(fn=command)
