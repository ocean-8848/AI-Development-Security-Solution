"""K31 a self-hosted personal agent of the OpenClaw kind: takes over the result of its own security audit, and reads its configuration file for the few settings that open the computer.

It starts nothing and changes nothing. What it cannot read or does not know is "not checked" (O001) and goes to a person.
The meaning of the settings was read on 2026-12-27 in openclaw/openclaw at commit 174055317bf9 (release v2026.12.21); each rule names its page of docs.openclaw.ai."""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from functools import cache
from pathlib import Path

from inspection_runtime import config_files
from inspection_runtime.data_types import existing
from inspection_runtime.finding_output import CRIT, HIGH, LOW, MED, Found, conclude, read

CHECKS = Path(__file__).parent / "resources/openclaw_audit_checks.yaml"
SEVERITY = {"critical": CRIT, "warn": MED, "info": LOW}  # the three that src/security/audit.types.ts knows
OFFICE = "办公电脑默认不允许自托管个人 Agent。检查通过不等于批准：例外要有负责人、数据等级和到期日"


def _unread(f: Found, file: str, why: object, what: str = "") -> None:
    f.add("O001", MED, f"没有检查{what}，要由人判断", file, why, "CLD-15")


# ---------- the result of `openclaw security audit --json` ----------

@cache
def _groups() -> list[dict]:
    return config_files.mapping(CHECKS)["groups"]


def _group(check: str) -> dict | None:
    return next((g for g in _groups() if any(fnmatchcase(check, p) for p in g["checks"])), None)


def _one(f: Found, x: object, file: str) -> None:
    if not (isinstance(x, dict) and isinstance(x.get("checkId"), str) and isinstance(x.get("severity"), str) and x["severity"] in SEVERITY):
        return _unread(f, file, f"这条结果没有检查编号，或者等级不是 critical、warn、info：{x}", "这条结果")
    severity, g = SEVERITY[x["severity"]], _group(x["checkId"])
    said = " ".join(f"{x['checkId']}：{x.get('title', '')}。{x.get('detail', '')}".split())
    if g and not g.get("incomplete"):
        f.add("O002", severity, f"OpenClaw 审计：{g['title']}", file, said, g["control"])
    else:  # never less than a person has to look, and never less than OpenClaw says
        f.add("O001", max(MED, severity), g["title"] if g else "没有检查：不认识这个检查编号，要由人判断", file, said, "CLD-15")


def audit_result(path: Path) -> tuple[Found, list[str]]:
    f, file, notes = Found(), path.name, ["检查了 1 份 OpenClaw 审计结果", OFFICE]
    if existing(path).is_dir():
        raise ValueError(f"{path} 是目录。先运行 openclaw security audit --json > audit.json，再给出这个文件")
    try:
        d = json.loads(read(path).lstrip("\ufeff"))
    except (json.JSONDecodeError, RecursionError):
        _unread(f, file, "内容不是完整的 JSON。审计可能失败了，或者输出被截断", "：审计没有结果")
        return f, notes
    outer = d if isinstance(d, dict) else {}
    r = outer["report"] if "report" in outer else outer  # `--fix --json` puts the audit under `report`
    r = r if isinstance(r, dict) else {}
    found, silenced, count = r.get("findings"), r.get("suppressedFindings", []), r.get("summary")
    if not isinstance(found, list) or not isinstance(silenced, list) or not isinstance(count, dict):
        _unread(f, file, outer.get("error") or "没有 findings 和 summary。这不是一次完成的审计", "：审计没有完成")
        return f, notes
    for x in found:
        _one(f, x, file)
    # OpenClaw counts its findings and always reports this one check, so a list without them was cut or never filled
    if {s: sum(isinstance(x, dict) and x.get("severity") == s for x in found) for s in SEVERITY} != count:
        _unread(f, file, f"summary 的数目与 findings 不同：{count}", "全部内容：审计结果不完整")
    if not any(isinstance(x, dict) and x.get("checkId") == "summary.attack_surface" for x in [*found, *silenced]):
        _unread(f, file, "没有每次审计都有的 summary.attack_surface", "全部内容：审计结果是空的或不完整")
    for x in silenced:  # an agent that may run commands can write a suppression itself
        x = x if isinstance(x, dict) else {"detail": x}
        reason = x["suppression"].get("reason") if isinstance(x.get("suppression"), dict) else ""
        f.add("O003", MED, "有人让 OpenClaw 不再报告这个问题", file, f"{x.get('checkId')}（{x.get('severity')}），理由：{reason or '没有写'}。{x.get('title', '')}", "CLD-17")
    if secrets := outer.get("secretDiagnostics"):
        _unread(f, file, f"审计时有凭证没有取到：{secrets}", "依赖这些凭证的设置")
    try:
        notes.append(f"审计时间：{datetime.fromtimestamp(r['ts'] / 1000, timezone.utc):%Y-%m-%d %H:%M} UTC。之后的改动不在结果中")
    except (KeyError, TypeError, ValueError, OverflowError, OSError):
        _unread(f, file, "没有审计时间", "结果是否过期")
    if not r.get("deep"):
        notes.append("这次审计没有加 --deep：没有连接运行中的 Gateway，也没有检查插件和技能的代码")
    return f, notes


# ---------- its configuration file ----------

_JSON5 = re.compile(r"""(?P<skip>[\s\ufeff]+|//[^\n\r\u2028\u2029]*|/\*[\s\S]*?\*/)|(?P<string>"(?:\\[\s\S]|[^"\\\n\r])*"|'(?:\\[\s\S]|[^'\\\n\r])*')"""
                    r"|(?P<number>[+-]?(?:0[xX][0-9a-fA-F]+|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?|Infinity|NaN)(?![\w$.]))|(?P<word>[^\W\d][\w$]*|\$[\w$]*)|(?P<mark>[{}\[\]:,])")
_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|(\r\n|[\s\S]))")
_LETTERS = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "0": "\0", **dict.fromkeys(("\n", "\r", "\r\n", "\u2028", "\u2029"), "")}


def json5(text: str) -> object:
    """OpenClaw reads its configuration as JSON5: comments, names without quotes, single quotes, a comma at the end. Each token becomes JSON, and the JSON reader judges the order."""
    out, at = [], 0
    while at < len(text):
        m = _JSON5.match(text, at)
        if not m:
            raise ValueError(f"第 {text.count(chr(10), 0, at) + 1} 行不是 JSON5")
        at, kind, t = m.end(), m.lastgroup, m[0]
        if kind == "string":
            out.append(json.dumps(_ESCAPE.sub(lambda e: chr(int(e[1] or e[2], 16)) if e[1] or e[2] else _LETTERS.get(e[3], e[3]), t[1:-1])))
        elif kind == "number":
            hexadecimal = re.fullmatch(r"([+-]?)0[xX](\w+)", t)
            out.append(json.dumps(int(hexadecimal[1] + hexadecimal[2], 16) if hexadecimal else int(t) if re.fullmatch(r"[+-]?\d+", t) else float(t)))
        elif kind == "word":  # as a value only these three. As a name every word
            out.append(t if t in ("true", "false", "null") and not re.match(r"\s*:", text[at:at + 50]) else ("name", t))
        elif kind == "mark":
            if t in "}]" and out and out[-1] == "," and len(out) > 1 and out[-2] not in ("{", "[", ","):
                out.pop()
            if t != ":" and out and isinstance(out[-1], tuple):
                raise ValueError(f"第 {text.count(chr(10), 0, at) + 1} 行：{out[-1][1]} 没有引号")
            out.append(t)
    return json.loads("".join(json.dumps(t[1]) if isinstance(t, tuple) else t + " " for t in out))


class _Settings:
    """Reads one value at a time. A value that OpenClaw does not document is a finding and never a safe value."""

    def __init__(self, f: Found, file: str):
        self.f, self.file = f, file

    def part(self, d: dict, name: str, where: str = "") -> dict:
        v = d.get(name)
        if v is None or isinstance(v, dict):
            return v or {}
        _unread(self.f, self.file, f"{where}{name} 下面不是设置", "这一部分")
        return {}

    def choice(self, d: dict, name: str, known: tuple, default: str | None, where: str) -> str | None:
        """The value, `default` when it is not there, or "?" for one that cannot be judged, such as ${VARIABLE}."""
        v = d.get(name)
        if v is None or isinstance(v, str) and v in known:
            return v or default
        _unread(self.f, self.file, f"{where}{name} 的值不在文档中，或者来自环境变量：{v}", "这个设置")
        return "?"


def _gateway(s: _Settings, d: dict, add) -> None:
    """https://docs.openclaw.ai/gateway/security/network-exposure and src/gateway/net.ts."""
    g = s.part(d, "gateway")
    bind = s.choice(g, "bind", ("auto", "lan", "loopback", "custom", "tailnet"), "loopback", "gateway.")
    if bind == "custom":
        host = str(g.get("customBindHost") or "").strip()
        try:
            loopback, everywhere = (a := ipaddress.IPv4Address(host)).is_loopback, a.is_unspecified
        except ValueError:
            loopback, everywhere = False, True  # OpenClaw listens on 0.0.0.0 when it cannot use the address
        bind = "loopback" if loopback else "lan" if everywhere else "custom"
    if bind == "lan":
        add("O010", HIGH, "Gateway 监听全部网卡，同一网络的电脑都能连接", f"gateway.bind={g['bind']}{' ' + str(g.get('customBindHost')) if g['bind'] == 'custom' else ''}。改为 loopback", "CLD-17")
    elif bind in ("auto", "tailnet", "custom"):
        add("O010", MED, "Gateway 可能对其他电脑开放，要确认实际监听的地址", f"gateway.bind={bind}。auto 在容器中监听全部网卡", "CLD-17")
    if s.choice(s.part(g, "tailscale", "gateway."), "mode", ("off", "serve", "funnel"), "off", "gateway.tailscale.") == "funnel":
        add("O010", HIGH, "Gateway 通过 Tailscale Funnel 对互联网开放", "gateway.tailscale.mode=funnel。改为 off", "CLD-17")

    auth = s.part(g, "auth", "gateway.")
    given = [k for k in ("token", "password") if isinstance(v := auth.get(k), dict) and v or isinstance(v, str) and v.strip() not in ("", "undefined", "null")]
    mode = s.choice(auth, "mode", ("none", "token", "password", "trusted-proxy"), given[0] if given else "token", "gateway.auth.")
    if mode == "none":
        add("O011", HIGH, "Gateway 没有登录验证，能连接的程序都能指挥 Agent", "gateway.auth.mode=none。改为 token", "CLD-17")
    elif mode == "trusted-proxy":
        add("O011", MED, "登录验证交给反向代理，要由人确认代理的设置", "gateway.auth.mode=trusted-proxy", "CLD-17")
    elif mode in ("token", "password") and mode not in given and g.get("mode") != "remote":  # with "remote" the Gateway is on another computer
        add("O011", MED, "配置文件中没有登录凭证，要确认它是否来自环境变量", f"gateway.auth.mode={mode}，没有 gateway.auth.{mode}", "CLD-17")


def _can_run(*tools: dict) -> bool:
    """Is the tool `exec` there at all? https://docs.openclaw.ai/gateway/config-tools/tool-policy. The first layer is for all agents, the second for this one."""
    names = lambda t, k: [str(x).strip().lower() for x in t.get(k) or []] if isinstance(t.get(k) or [], list) else []
    has = lambda ns: any(fnmatchcase(tool, n) for n in ns for tool in ("exec", "bash", "group:runtime"))
    if any(has(names(t, "deny")) for t in tools):
        return False
    if any(names(t, "allow") and not has(names(t, "allow")) for t in tools):
        return False
    profile = next((t["profile"] for t in reversed(tools) if t.get("profile")), None)
    return profile not in ("minimal", "messaging") or any(has(names(t, k)) for t in tools for k in ("allow", "alsoAllow"))


def _execution(s: _Settings, d: dict, add) -> bool:
    """https://docs.openclaw.ai/tools/exec#modes and https://docs.openclaw.ai/gateway/sandboxing. True when an agent runs commands freely."""
    agents, tools = s.part(d, "agents"), s.part(d, "tools")
    base = s.choice(s.part(s.part(agents, "defaults", "agents."), "sandbox", "agents.defaults."), "mode", ("off", "non-main", "all"), "off", "agents.defaults.sandbox.")
    rows = agents.get("entries") or agents.get("list") or {"main": {}}  # without a list there is one agent
    pairs = list(rows.items()) if isinstance(rows, dict) else [(x.get("id") if isinstance(x, dict) else "?", x) for x in rows] if isinstance(rows, list) else [("?", rows)]
    free = False
    for name, own in pairs:
        where = f"agents.entries.{name}."
        if not isinstance(own, dict):
            _unread(s.f, s.file, f"{where[:-1]} 下面不是设置", "这个 Agent")
            continue
        mine = s.part(own, "tools", where)
        if not _can_run(tools, mine):
            continue
        policy, said, host = {"security": "full", "ask": "off"}, False, "auto"
        for part, at in ((s.part(tools, "exec", "tools."), "tools.exec."), (s.part(mine, "exec", where + "tools."), where + "tools.exec.")):
            mode = s.choice(part, "mode", ("deny", "allowlist", "ask", "auto", "full"), None, at)
            security, ask = s.choice(part, "security", ("deny", "allowlist", "full"), None, at), s.choice(part, "ask", ("off", "on-miss", "always"), None, at)
            host = s.choice(part, "host", ("auto", "sandbox", "gateway", "node"), host, at)
            if mode:
                policy, said = {"security": "full" if mode == "full" else mode, "ask": "off"}, True
            elif security or ask:
                policy, said = {"security": security or policy["security"], "ask": ask or policy["ask"]}, True
        if policy["security"] != "full" or policy["ask"] not in ("off", "on-miss"):  # with "full" there is no miss that could be asked about
            continue
        sandbox = s.choice(s.part(own, "sandbox", where), "mode", ("off", "non-main", "all"), None, where + "sandbox.") or base
        if sandbox == "?" or sandbox == "all" and host in ("auto", "sandbox"):
            continue
        free = True
        fix = "把 tools.exec.mode 设为 ask，或者把 agents.defaults.sandbox.mode 设为 all"
        if sandbox == "non-main" and host in ("auto", "sandbox"):
            add("O012", MED, "主会话在本机直接运行命令，不询问，也不在沙箱中", f"Agent {name}：sandbox.mode=non-main。{fix}", "CLD-26")
        elif said:
            add("O012", HIGH, "Agent 在本机直接运行命令，不询问，也不在沙箱中", f"Agent {name}：exec=full，sandbox.mode={sandbox}，host={host}。{fix}", "CLD-26")
        else:
            add("O012", MED, "没有设置运行命令的方式，OpenClaw 默认不询问，也不用沙箱", f"Agent {name}。{fix}", "CLD-26")
    return free


def _channels(s: _Settings, d: dict, free: bool, add) -> None:
    """https://docs.openclaw.ai/channels/pairing#dm-policies and https://docs.openclaw.ai/channels/groups."""
    def visit(c: dict, where: str, senders: bool) -> None:
        dm = s.part(c, "dm", where) if senders else {}
        policy = s.choice(c, "dmPolicy", ("pairing", "allowlist", "open", "disabled"), None, where) or s.choice(dm, "policy", ("pairing", "allowlist", "open", "disabled"), "pairing", where + "dm.")
        everyone = listed = False
        for part in (c, dm) if senders else ():
            allow = part.get("allowFrom")
            if allow is not None and not isinstance(allow, list):
                _unread(s.f, s.file, f"{where}allowFrom 不是列表", "这个设置")
                continue
            listed |= bool(allow)
            everyone |= any(str(x).strip() == "*" or str(x).strip().endswith(":*") for x in allow or [])
        if policy == "open":  # with a list that has no "*", the list decides who may write
            add("O013", MED if listed and not everyone else HIGH, "任何人都能给 Agent 发私信，消息会成为指令" if everyone or not listed else "私信设为开放，只由名单限制，要由人确认", f"{where}dmPolicy=open。改为 pairing 或 allowlist", "CLD-17")
        elif everyone and policy != "disabled":
            add("O013", MED, "允许发私信的名单中有通配符，要确认是否任何人都能发", f"{where}allowFrom 有 *。只写自己的编号", "CLD-17")
        if s.choice(c, "groupPolicy", ("open", "allowlist", "disabled"), None, where) == "open":
            add("O013", HIGH if free else MED, "群里的任何人都能指挥 Agent" + ("，它还能直接运行命令" if free else ""), f"{where}groupPolicy=open。改为 allowlist", "CLD-17")
        for name, x in c.items():
            if name == "accounts" and isinstance(x, dict):
                for account, y in x.items():
                    if isinstance(y, dict):
                        visit(y, f"{where}accounts.{account}.", True)
            elif isinstance(x, dict) and name != "dm":
                visit(x, f"{where}{name}.", False)
    for name, c in s.part(d, "channels").items():
        if isinstance(c, dict):
            visit(c, f"channels.{name}.", name != "defaults")
        elif name != "$include":
            _unread(s.f, s.file, f"channels.{name} 下面不是设置", "这个通道")


def _includes(d: object) -> bool:
    return isinstance(d, dict) and ("$include" in d or any(map(_includes, d.values()))) or isinstance(d, list) and any(map(_includes, d))


def settings(path: Path) -> tuple[Found, list[str]]:
    p = existing(path / "openclaw.json" if path.is_dir() else path)
    f, file = Found(), p.name
    notes = ["检查了 1 份 OpenClaw 配置文件", OFFICE, "只检查四类设置：监听地址、登录验证、运行命令和消息通道。完整的检查用 openclaw security audit --json，再用 import-audit 读入",
             "没有读启动参数、环境变量、会话中的临时设置和执行批准的文件。它们可以改变实际的结果"]
    try:
        d = json5(read(p))
        known = isinstance(d, dict) and d.keys() & {"gateway", "agents", "channels", "tools"}
        included = _includes(d)
    except (ValueError, RecursionError) as e:
        _unread(f, file, f"不是完整的 JSON5：{e}", "：配置文件读不出来")
        return f, notes
    if included:
        _unread(f, file, "$include 引用的文件没有读。把它们合成一个文件后再检查，或者用 import-audit", "引用的文件")
    if not known:
        _unread(f, file, "没有 gateway、agents、channels 或 tools。核对是不是 OpenClaw 的配置文件", "：没有可以判断的设置")
        return f, notes
    add = lambda rule, severity, title, evidence, control: f.add(rule, severity, title, file, evidence, control)
    s = _Settings(f, file)
    _gateway(s, d, add)
    _channels(s, d, _execution(s, d, add), add)
    return Found({(x.rule, x.title, x.evidence): x for x in f}.values()), notes  # a value of all agents is read once for each agent


def arguments(p) -> None:
    sub = p.add_subparsers(dest="action", required=True)
    for name, help_ in (("import-audit", "读入 openclaw security audit --json 的结果"), ("check-config", "检查 openclaw.json 中的几项危险设置")):
        x = sub.add_parser(name, help=help_)
        x.add_argument("path", type=Path)
        x.add_argument("--format", choices=["text", "json"], default="text")

    def run(a) -> int:
        found, notes = (audit_result if a.action == "import-audit" else settings)(a.path)
        return conclude(found, "personal-agent", str(a.path), a.format, notes)
    p.set_defaults(fn=run)
