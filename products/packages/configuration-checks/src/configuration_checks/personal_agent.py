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

from configuration_checks import personal_agent_known_settings as known_settings
from configuration_checks.personal_agent_channels import channels, shown
from configuration_checks.personal_agent_folders import broad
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


def _wrong(x: object) -> str:
    if not isinstance(x, dict):
        return "不是一条结果"
    if not (isinstance(x.get("checkId"), str) and x["checkId"].strip()):
        return "没有可用的检查编号（checkId）"
    return "" if isinstance(x.get("severity"), str) and x["severity"] in SEVERITY else "等级（severity）不是 critical、warn、info"


def _one(f: Found, x: object, file: str, at: int) -> None:
    wrong = _wrong(x)
    if wrong:  # its content is not repeated: it can hold a credential
        return _unread(f, file, f"findings 的第 {at} 条：{wrong}", "这条结果")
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
    text = read(path).lstrip("\ufeff")
    try:
        d = json.loads(text)
    except (ValueError, RecursionError):  # also a plain ValueError, for a number with thousands of digits
        _unread(f, file, "内容不是完整的 JSON。审计可能失败了，或者输出被截断", "：审计没有结果")
        return f, notes
    outer = d if isinstance(d, dict) else {}
    r = outer["report"] if "report" in outer else outer  # `--fix --json` puts the audit under `report`
    r = r if isinstance(r, dict) else {}
    found, silenced, count = r.get("findings"), r.get("suppressedFindings", []), r.get("summary")
    if not isinstance(found, list) or not isinstance(silenced, list) or not isinstance(count, dict):
        _unread(f, file, "没有 findings 和 summary。这不是一次完成的审计" + ("，审计报告了错误" if outer.get("error") else ""), "：审计没有完成")
        return f, notes
    for at, x in enumerate(found, 1):
        _one(f, x, file, at)
    # OpenClaw counts its findings and always reports this one check, so a list without them was cut or never filled
    if {s: sum(isinstance(x, dict) and x.get("severity") == s for x in found) for s in SEVERITY} != count:
        _unread(f, file, "summary 的数目与 findings 不同", "全部内容：审计结果不完整")
    if not any(isinstance(x, dict) and x.get("checkId") == "summary.attack_surface" for x in [*found, *silenced]):
        _unread(f, file, "没有每次审计都有的 summary.attack_surface", "全部内容：审计结果是空的或不完整")
    for at, x in enumerate(silenced, 1):  # an agent that may run commands can write a suppression itself
        if wrong := _wrong(x):
            _unread(f, file, f"suppressedFindings 的第 {at} 条：{wrong}", "这条结果")
            continue
        reason = x["suppression"].get("reason") if isinstance(x.get("suppression"), dict) else ""
        f.add("O003", MED, "有人让 OpenClaw 不再报告这个问题", file, f"{x['checkId']}（{x['severity']}），理由：{reason or '没有写'}。{x.get('title', '')}", "CLD-17")
    if secrets := outer.get("secretDiagnostics"):
        _unread(f, file, f"审计时有 {len(secrets) if isinstance(secrets, list) else 1} 个凭证没有取到，见 secretDiagnostics", "依赖这些凭证的设置")
    try:
        notes.append(f"审计时间：{datetime.fromtimestamp(r['ts'] / 1000, timezone.utc):%Y-%m-%d %H:%M} UTC。之后的改动不在结果中")
    except (KeyError, TypeError, ValueError, OverflowError, OSError):
        _unread(f, file, "没有审计时间", "结果是否过期")
    if not r.get("deep"):
        notes.append("这次审计没有加 --deep：没有连接运行中的 Gateway，也没有检查插件和技能的代码")
    return f, notes


# ---------- its configuration file ----------

# `++`, `*+` and `?+` never give back what they took: without them a long number that ends in a letter takes hours
_JSON5 = re.compile(r"""(?P<skip>[\s\ufeff]+|//[^\n\r\u2028\u2029]*|/\*[\s\S]*?\*/)|(?P<string>"(?:\\[\s\S]|[^"\\\n\r])*"|'(?:\\[\s\S]|[^'\\\n\r])*')"""
                    r"|(?P<number>[+-]?(?:0[xX][0-9a-fA-F]++|(?:\d++(?:\.\d*+)?+|\.\d++)(?:[eE][+-]?\d++)?+|Infinity|NaN)(?![\w$.]))|(?P<word>[^\W\d][\w$]*|\$[\w$]*)|(?P<mark>[{}\[\]:,])")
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
                raise ValueError(f"第 {text.count(chr(10), 0, at) + 1} 行有一个值没有引号")  # the value can be a credential
            out.append(t)
    return json.loads("".join(json.dumps(t[1]) if isinstance(t, tuple) else t + " " for t in out))


MOST_BYTES, MOST_STEPS, MOST_LEVELS = 1_000_000, 200_000, 40  # a real file has some kilobytes and ten levels


SPACE = "\t\n\v\f\r \xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"  # what trim() of JavaScript takes away. strip() of Python leaves U+FEFF
# Published examples (src/gateway/known-weak-gateway-secrets.ts). They are long enough, and everybody knows them
EXAMPLES = {"change-me-to-a-long-random-token", "change-me-now", "change-me-to-a-strong-password"}


class _TooMuch(ValueError):
    pass


class _Settings:
    """Reads one value at a time. A value that OpenClaw does not document is a finding and never a safe value."""

    def __init__(self, f: Found, file: str):
        self.f, self.file, self.access_groups, self.members, self.steps = f, file, {}, {}, 0
        self.for_all: dict | None = None  # what tools.deny, tools.allow and tools.alsoAllow say about `exec`
        self.not_written: list[str] = []

    def step(self, n: int = 1) -> None:
        """Counts the work. A small file can ask for the same long list once for each of many agents or accounts; one limit covers every such pair."""
        self.steps += n
        if self.steps > MOST_STEPS:
            raise _TooMuch("要比较的内容太多，没有检查完")

    def unread(self, why: str, what: str) -> None:
        _unread(self.f, self.file, why, what)

    def text(self, x: object) -> str:
        """One text that is compared. A long one costs more: a file of one megabyte can be one name that is compared again for each of many agents."""
        t = str(x)
        self.step(1 + len(t) // 100)
        return t.strip(SPACE)

    def wildcard(self, x: object) -> bool:
        return isinstance(x, str) and self.text(x).rsplit(":", 1)[-1].strip(SPACE) == "*"  # OpenClaw takes the name of the channel away and trims again

    def senders(self, v: object, where: str) -> tuple[bool, bool]:
        """A list of people: does it name anybody, and does it let everybody in? https://docs.openclaw.ai/channels/access-groups"""
        if v is None:
            return False, False
        if not isinstance(v, list):
            self.unread(f"{where} 不是列表", "这个设置")
            return True, False
        self.step()
        if not all(isinstance(x, str | int) for x in v):
            self.unread(f"{where} 中有不是编号的内容", "这个名单")
        everyone = False
        named = False
        for x in map(self.text, v):
            everyone |= self.wildcard(x)
            named |= bool(x.rsplit(":", 1)[-1].strip(SPACE))  # OpenClaw drops an empty name, and a list of empty names is an empty list
            if "${" in x:
                self.unread(f"{where} 中有来自环境变量的值", "这个名单")
            if x[:12].lower() == "accessgroup:":
                everyone |= self._access_group(x.split(":", 1)[1].strip(SPACE), where)
        return named, everyone

    def members_of(self, name: str) -> list:
        """Everybody in a group of accessGroups, for all channels. What is no fixed list was reported by _access_group."""
        g = self.access_groups.get(name)
        members = g.get("members") if isinstance(g, dict) else None
        return [m for ms in members.values() if isinstance(ms, list) for m in ms] if isinstance(members, dict) else []

    def _access_group(self, name: str, where: str) -> bool:
        """Does this group of accessGroups let everybody in? A name that is not defined lets nobody in."""
        g = self.access_groups.get(name)
        if g is None:
            return False
        if name not in self.members:
            members = g.get("members") if isinstance(g, dict) and g.get("type") == "message.senders" else None
            fixed = isinstance(members, dict) and all(isinstance(m, list) for m in members.values())
            everybody = self.members_of(name) if fixed else []
            if not fixed or any("${" in str(m) or not isinstance(m, str) for m in everybody):
                self.unread(f"{where} 引用的 accessGroups 不是固定的名单", "这个名单")
            self.members[name] = any(map(self.wildcard, everybody))
        return self.members[name]

    def part(self, d: dict, name: str, where: str = "") -> dict:
        v = d.get(name)
        if v is None or isinstance(v, dict):
            return v or {}
        _unread(self.f, self.file, f"{where}{name} 下面不是设置", "这一部分")
        return {}

    def choice(self, d: dict, name: str, known: tuple, default: str | None, where: str) -> str | None:
        """The value, `default` when it is not there, or "?" for one that cannot be judged, such as ${VARIABLE}."""
        v = d.get(name)
        self.step()
        if v is None or isinstance(v, str) and v in known:
            return v or default
        # Somebody can put a credential in the wrong place, so only the name of a variable is repeated
        shown = v if isinstance(v, str) and re.fullmatch(r"\$\{[A-Z_][A-Z0-9_]{0,60}\}", v) else f"{len(v)} 个字符" if isinstance(v, str) else "不是文字"
        _unread(self.f, self.file, f"{where}{name} 的值不在文档中，或者来自环境变量（{shown}）", "这个设置")
        return "?"


def _gateway(s: _Settings, d: dict, add) -> None:
    """https://docs.openclaw.ai/gateway/security/network-exposure and src/gateway/net.ts."""
    g = s.part(d, "gateway")
    if s.choice(g, "mode", ("local", "remote"), "local", "gateway.") == "remote":
        s.unread("gateway.mode=remote：Gateway 在另一台电脑上，它的设置不在这个文件中。到那台电脑上检查", " Gateway")
    tailscale = s.choice(s.part(g, "tailscale", "gateway."), "mode", ("off", "serve", "funnel"), "off", "gateway.tailscale.")
    bind = s.choice(g, "bind", ("auto", "lan", "loopback", "custom", "tailnet"), None, "gateway.")
    if bind is None and tailscale not in ("serve", "funnel"):  # with these two the default is loopback everywhere
        add("O010", MED, "没有写 Gateway 的监听地址，在容器中它默认监听全部网卡", "没有 gateway.bind。普通电脑默认只监听本机。写明 gateway.bind=loopback", "CLD-17")
    if bind == "custom":
        host = str(g.get("customBindHost") or "").strip(SPACE)
        try:
            loopback, everywhere = (a := ipaddress.IPv4Address(host)).is_loopback, a.is_unspecified
        except ValueError:
            loopback, everywhere = False, True  # OpenClaw listens on 0.0.0.0 when it cannot use the address
        bind = "loopback" if loopback else "lan" if everywhere else "custom"
    if bind == "lan":
        add("O010", HIGH, "Gateway 监听全部网卡，同一网络的电脑都能连接", f"gateway.bind={g['bind']}{'，customBindHost 是 0.0.0.0 或者不是 IPv4 地址' if g['bind'] == 'custom' else ''}。改为 loopback", "CLD-17")
    elif bind in ("auto", "tailnet", "custom"):
        add("O010", MED, "Gateway 可能对其他电脑开放，要确认实际监听的地址", f"gateway.bind={bind}。auto 在容器中监听全部网卡", "CLD-17")
    if tailscale == "funnel":
        add("O010", HIGH, "Gateway 通过 Tailscale Funnel 对互联网开放", "gateway.tailscale.mode=funnel。改为 off", "CLD-17")
    elif tailscale == "serve":
        add("O010", MED, "Gateway 通过 Tailscale Serve 对 tailnet 中的电脑开放", "gateway.tailscale.mode=serve。用 token 时，tailnet 中的人默认不用凭证就能打开控制界面，除非 gateway.auth.allowTailscale=false", "CLD-17")

    auth = s.part(g, "auth", "gateway.")
    given = [k for k in ("token", "password") if isinstance(v := auth.get(k), dict) and v or isinstance(v, str) and v.strip(SPACE) not in ("", "undefined", "null")]
    mode = s.choice(auth, "mode", ("none", "token", "password", "trusted-proxy"), given[0] if given else "token", "gateway.auth.")
    if mode == "none":
        add("O011", HIGH, "Gateway 没有登录验证，能连接的程序都能指挥 Agent", "gateway.auth.mode=none。改为 token", "CLD-17")
    elif mode == "trusted-proxy":
        add("O011", MED, "登录验证交给反向代理，要由人确认代理的设置", "gateway.auth.mode=trusted-proxy", "CLD-17")
    elif mode in ("token", "password") and mode not in given and g.get("mode") != "remote":  # with "remote" the Gateway is on another computer
        add("O011", MED, "配置文件中没有登录凭证，要确认它是否来自环境变量", f"gateway.auth.mode={mode}，没有 gateway.auth.{mode}", "CLD-17")
    elif mode in given and isinstance(v := auth[mode], str) and "${" not in v and (len(v := v.strip(SPACE)) < 24 or v in EXAMPLES or len(set(v)) < 6):  # 24 is the limit of OpenClaw's own audit
        add("O011", MED, "登录凭证容易被猜出", f"gateway.auth.{mode} 不到 24 个字符，或者是公开的示例，或者只重复几个字符。用 openssl rand -hex 32 生成", "CLD-17")


def _matches(p: str, name: str) -> bool:
    """`*` stands for any text. Each part is looked for once, from left to right: a regular expression with many `.*` would not end."""
    first, *rest = p.split("*")
    if not rest:
        return p == name
    if not name.startswith(first):
        return False
    at = len(first)
    for part in rest[:-1]:
        at = name.find(part, at)
        if at < 0:
            return False
        at += len(part)
    return len(name) - at >= len(rest[-1]) and name.endswith(rest[-1])


def _can_run(s: _Settings, *layers: tuple[str, dict]) -> bool:
    """Is the tool `exec` there at all? https://docs.openclaw.ai/gateway/config-tools/tool-policy. The first layer is for all agents, the second for this one."""
    def names(where: str, t: dict, key: str) -> list[str]:
        v = t.get(key) or []
        s.step()
        if not isinstance(v, list) or any(not isinstance(x, str) or "${" in x for x in v):
            s.unread(f"{where}{key} 不是文字的列表，或者有来自环境变量的值", "能不能运行命令")
        return [n for x in v if (n := s.text(x).lower())] if isinstance(v, list) else []  # OpenClaw drops an empty name, and an empty list allows everything
    # As in src/agents/tool-policy-shared.ts: "bash" and "group:runtime" are whole names, and a pattern is compared with "exec" only
    has = lambda ns: any(n in ("bash", "group:runtime") or _matches(n, "exec") for n in ns)
    def layer(where: str, t: dict) -> dict:
        n = {k: names(where, t, k) for k in ("deny", "allow", "alsoAllow")}
        return {"deny": has(n["deny"]) or bool(n["allow"]) and not has(n["allow"]), "allow": has(n["allow"] + n["alsoAllow"])}
    s.for_all = s.for_all or layer(*layers[0])  # once, and not again for each agent
    rows = [s.for_all, layer(*layers[1])]
    if any(r["deny"] for r in rows):
        return False
    profile = next((t["profile"] for _, t in reversed(layers) if t.get("profile")), None)
    return profile not in ("minimal", "messaging") or any(r["allow"] for r in rows)


def _elevated(s: _Settings, *layers: tuple[str, dict]) -> tuple[bool, bool]:
    """Who may take commands out of the sandbox with /elevated: is anybody named, and is it everybody? https://docs.openclaw.ai/tools/elevated#availability-and-allowlists"""
    named, everybody = False, []
    for where, t in layers:
        e = s.part(t, "elevated", where)
        if e.get("enabled") is False:
            return False, False
        lists = [s.senders(v, f"{where}elevated.allowFrom.{shown(k, i)}") for i, (k, v) in enumerate(s.part(e, "allowFrom", where + "elevated.").items(), 1)]
        named |= any(x[0] for x in lists)
        everybody.append(any(x[1] for x in lists) if lists else None)
    first, own = everybody
    return named, bool(first) and own is not False  # both lists must let the person in


CODE_MODE = {"enabled", "executor", "mode", "timeoutMs", "memoryLimitBytes", "maxOutputBytes", "maxSnapshotBytes", "maxPendingToolCalls", "snapshotTtlSeconds", "searchDefaultLimit", "maxSearchLimit"}


def _code_mode(s: _Settings, tools: dict, defaults: dict, own: dict, mine: dict, where: str, add) -> None:
    """Code of the model that runs in the process of the Gateway, also for an agent with a sandbox. https://docs.openclaw.ai/tools/code-mode/configuration and
    /executors, and the order of resolveCodeModeConfig in src/agents/code-mode-runtime.ts: model of the agent, agent, model for all, all, and at the end "auto"."""
    def read_one(t: dict, at: str) -> dict | None:
        v = t.get("codeMode")
        if isinstance(v, dict) and v.keys() - CODE_MODE:
            s.unread(f"{at}codeMode 中有不认识的设置", " Code Mode")
        return v if v is None or isinstance(v, dict) else {"enabled": v}

    everyone, agent = read_one(tools, "tools."), read_one(mine, where + "tools.") or {}
    executor = s.choice(everyone or {}, "executor", ("node", "quickjs"), None, "tools.codeMode.")
    if (s.choice(agent, "executor", ("node", "quickjs"), None, where + "tools.codeMode.") or executor) == "quickjs":
        return  # a virtual machine without access to this computer
    fix = "把 tools.codeMode 设为 false，或者把 executor 设为 quickjs"
    chosen = agent.get("enabled")
    for models, at in ((s.part(own, "models", where), where), (s.part(defaults, "models", "agents.defaults.") if chosen is None else {}, "agents.defaults.")):
        s.step(len(models))
        for i, m in enumerate(models.values(), 1):
            if isinstance(m, dict) and m.get("codeMode") is not None and m["codeMode"] is not False:
                add("O012", MED, "模型写的代码在 Gateway 进程中运行，不经过沙箱", f"{at}models 的第 {i} 个模型打开了 codeMode，它优先于 tools.codeMode。改为 false，或者把 executor 设为 quickjs", "CLD-26")
    at = where + "tools." if chosen is not None else "tools."
    if chosen is None:  # an object without `enabled` is off
        chosen = "auto" if everyone is None else False if everyone.get("enabled") is None else everyone["enabled"]
    if chosen is True:
        add("O012", MED, "模型写的代码在 Gateway 进程中运行，不经过沙箱", f"{at}codeMode 是打开的。{fix}", "CLD-26")
    elif chosen is not False:
        s.unread(f"{at}codeMode {'没有写，默认是 auto' if everyone is None and at == 'tools.' else '是 auto' if chosen == 'auto' else '的值不在文档中'}：对很多常用模型是打开的，模型写的代码在 Gateway 进程中运行，不经过沙箱。{fix}", " Code Mode")


def _folders(s: _Settings, own: dict, where: str, severity, add) -> None:
    box = s.part(own, "sandbox", where)
    for d, name, at in ((own, "workspace", where), (own, "cwd", where), (box, "workspaceRoot", where + "sandbox.")):
        v = d.get(name)
        s.step()
        if v is None or isinstance(v, str) and not (v := s.text(v)):  # OpenClaw takes its own folder then
            continue
        wide = broad(v) if isinstance(v, str) and len(v) < 5000 else None
        if wide is None:
            s.unread(f"{at}{name} 不是固定的完整路径，或者来自环境变量。写成完整路径，或者以 ~/ 开头", "工作目录")
        elif wide:
            add("O014", severity, "工作目录过宽，Agent 能读写其中的凭证和 OpenClaw 自己的设置",
                f"{at}{name} 是用户主目录、系统目录或其中的目录，或者保存设置和凭证的目录。改为单独的目录，例如 ~/.openclaw/workspace", "CLD-14")


def _execution(s: _Settings, d: dict, add) -> bool:
    """https://docs.openclaw.ai/tools/exec#modes and https://docs.openclaw.ai/gateway/sandboxing. True when an agent runs commands freely."""
    agents, tools = s.part(d, "agents"), s.part(d, "tools")
    defaults = s.part(agents, "defaults", "agents.")
    base = s.choice(s.part(defaults, "sandbox", "agents.defaults."), "mode", ("off", "non-main", "all"), "off", "agents.defaults.sandbox.")
    base_access = s.choice(s.part(defaults, "sandbox", "agents.defaults."), "workspaceAccess", ("none", "ro", "rw"), "none", "agents.defaults.sandbox.")
    pairs = []
    for rows in (agents.get("entries"), agents.get("list")):  # the list is the older form. Both can be there
        if isinstance(rows, dict):
            pairs += rows.items()
        elif isinstance(rows, list):
            pairs += [(x["id"] if isinstance(x, dict) and isinstance(x.get("id"), str) else f"第 {i} 个", x) for i, x in enumerate(rows, 1)]
        elif rows is not None:
            pairs.append(("?", rows))
    pairs = pairs or [("main", {})]  # without a list there is one agent
    free = False
    if any(isinstance(t, dict) and t.get("byProvider") for t in (tools, *(own.get("tools") for _, own in pairs if isinstance(own, dict)))):
        s.unread("tools.byProvider 可以为某个模型另外设置工具和运行命令的方式", " tools.byProvider")
    for at, (name, own) in enumerate(pairs, 1):
        s.step()
        name = shown(name, at)
        where = f"agents.entries.{name}."
        if not isinstance(own, dict):
            _unread(s.f, s.file, f"{where[:-1]} 下面不是设置", "这个 Agent")
            continue
        mine = s.part(own, "tools", where)
        layers = ("tools.", tools), (where + "tools.", mine)
        _code_mode(s, tools, defaults, own, mine, where, add)
        can_run = _can_run(s, *layers)
        sandbox = s.choice(s.part(own, "sandbox", where), "mode", ("off", "non-main", "all"), None, where + "sandbox.") or base
        if s.choice(own, "newSessionPermissionMode", ("read-only", "guarded", "workspace", "full"), None, where) == "full":
            # https://docs.openclaw.ai/gateway/permission-modes: then tools.exec and the file of approvals do not apply to the chat
            outside = next((h for t in (mine, tools) if (h := s.part(t, "exec").get("host"))), "auto") not in ("auto", "sandbox")
            bare = can_run and (sandbox != "all" or outside)
            free |= bare
            add("O012", HIGH if bare else MED, "新会话默认完全放行：运行命令不询问，文件不限目录", f"{where}newSessionPermissionMode=full，sandbox.mode={sandbox}。它用于有管理员权限的人新开的会话。改为 guarded", "CLD-26")
        access = s.choice(s.part(own, "sandbox", where), "workspaceAccess", ("none", "ro", "rw"), None, where + "sandbox.") or base_access
        folders = lambda severity: [_folders(s, x, at, severity, add) for x, at in ((defaults, "agents.defaults."), (own, where))]
        if not can_run:
            folders(MED)
            continue
        named, everybody = _elevated(s, *layers)
        policy, said, host = {"security": "full", "ask": "off"}, False, "auto"
        for part, at in ((s.part(tools, "exec", "tools."), "tools.exec."), (s.part(mine, "exec", where + "tools."), where + "tools.exec.")):
            mode = s.choice(part, "mode", ("deny", "allowlist", "ask", "auto", "full"), None, at)
            security, ask = s.choice(part, "security", ("deny", "allowlist", "full"), None, at), s.choice(part, "ask", ("off", "on-miss", "always"), None, at)
            host = s.choice(part, "host", ("auto", "sandbox", "gateway", "node"), host, at)
            if mode:
                policy, said = {"security": "full" if mode == "full" else mode, "ask": "off"}, True
            elif security or ask:
                policy, said = {"security": security or policy["security"], "ask": ask or policy["ask"]}, True
        asks = policy["security"] != "full" or policy["ask"] not in ("off", "on-miss")  # with "full" there is no miss that could be asked about
        folders(HIGH if not asks and (sandbox in ("off", "non-main") or access == "rw") else MED)
        if asks:
            if named:
                s.unread(f"Agent {name}：tools.elevated.allowFrom 有名单{'，而且任何人都在其中' if everybody else ''}。名单中的人可以让命令离开沙箱", " tools.elevated")
            continue
        if named and sandbox != "off":  # without a sandbox it changes nothing
            free = True
            add("O012", HIGH if everybody else MED, "任何人都能让命令在沙箱外直接运行" if everybody else "名单中的人能让命令在沙箱外直接运行", f"Agent {name}：exec=full，tools.elevated.allowFrom 有{' *' if everybody else '名单'}。把 tools.elevated.enabled 设为 false", "CLD-26")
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


def _includes(d: object, level: int = 0) -> bool:
    if level > MOST_LEVELS:
        raise ValueError(f"超过 {MOST_LEVELS} 层")
    inside = d.values() if isinstance(d, dict) else d if isinstance(d, list) else ()
    return any([_includes(x, level + 1) for x in inside]) or isinstance(d, dict) and "$include" in d  # a list, so that every level is counted


def _tell(s: _Settings, title: str, names: list[str]) -> None:
    names, rows = list(dict.fromkeys(names)), [""]
    for n in names:
        if len(rows[-1]) + len(n) > 150:  # a finding prints 160 characters
            rows.append("")
        rows[-1] += ("、" if rows[-1] else "") + n
    for row in filter(None, rows[:10]):
        s.f.add("O001", MED, title, s.file, row, "CLD-15")
    if more := sum(row.count("、") + 1 for row in rows[10:]):
        s.f.add("O001", MED, title, s.file, f"另外还有 {more} 项", "CLD-15")


def _promise(f: Found, passed_over: list[str]) -> list[str]:
    """What the result says and what it does not. The dangerous settings of this program are an open set, so an empty result is never "this file is safe"."""
    n = len(known_settings.listed()[0])
    said = f"这项检查认识 {n} 项设置的危险值，在这个文件中一个也没有找到" if not f else f"这项检查只认识 {n} 项设置的危险值"
    return [f"{said}。其他设置没有判断，所以结果不表示这份配置是安全的。{n} 项的列表：configuration-checks personal-agent list-settings",
            *([f"文件中的这些设置没有判断：{'、'.join(passed_over)}"] if passed_over else []),
            "还要运行 OpenClaw 自己的审计：openclaw security audit --deep --json > audit.json，再用 personal-agent import-audit audit.json 读入"]


def settings(path: Path) -> tuple[Found, list[str]]:
    p = existing(path / "openclaw.json" if path.is_dir() else path)
    f, file = Found(), p.name
    notes = ["检查了 1 份 OpenClaw 配置文件", OFFICE, "只判断五类设置：监听地址、登录验证、运行命令、消息通道和工作目录",
             "没有读启动参数、环境变量、会话中的临时设置、执行批准的文件和已安装的插件，也没有判断按群和按发信人设置的工具权限。它们可以改变实际的结果",
             "没有写的设置，只检查文档说明默认会放行的那些",
             "名单中写的是群的编号时，这个群的每个成员都能发消息。能认出的已经列出，其他的要由人核对"]
    try:
        d = json5(read(p, MOST_BYTES))
        known = isinstance(d, dict) and d.keys() & {"gateway", "agents", "channels", "tools"}
        included = _includes(d)
    except (ValueError, RecursionError) as e:
        _unread(f, file, f"不是完整的 JSON5，或者过大：{'嵌套过深' if isinstance(e, RecursionError) else e}", "：配置文件读不出来")
        return f, notes
    if included:
        _unread(f, file, "$include 引用的文件没有读。把它们合成一个文件后再检查，或者用 import-audit", "引用的文件")
    if not known:
        _unread(f, file, "没有 gateway、agents、channels 或 tools。核对是不是 OpenClaw 的配置文件", "：没有可以判断的设置")
        return f, notes
    add = lambda rule, severity, title, evidence, control: f.add(rule, severity, title, file, evidence, control)
    s = _Settings(f, file)
    try:
        s.access_groups = s.part(d, "accessGroups")
        _gateway(s, d, add)
        channels(s, d, _execution(s, d, add), add, known_settings.known("write_for_channels"))
        unknown, passed_over = known_settings.not_judged(s, d)
        _tell(s, "没有检查这些设置：这项检查不认识它们或它们的值，要由人判断是否安全", unknown)
        _tell(s, "没有检查这些没有写的设置：它们的默认值会放行。写成下面的值，或者由人判断", known_settings.not_written(s, d))
        notes[:0] = _promise(f, passed_over)
    except _TooMuch as e:  # what was found until here stays
        _unread(f, file, e, "全部内容")
    # A value for all agents is read once for each agent. The worst result stays
    return Found({(x.rule, x.title, x.evidence): x for x in sorted(f, key=lambda x: x.severity)}.values()), notes


def arguments(p) -> None:
    sub = p.add_subparsers(dest="action", required=True)
    for name, help_ in (("import-audit", "读入 openclaw security audit --json 的结果"), ("check-config", "检查 openclaw.json 中的几项危险设置")):
        x = sub.add_parser(name, help=help_)
        x.add_argument("path", type=Path)
        x.add_argument("--format", choices=["text", "json"], default="text")

    sub.add_parser("list-settings", help="列出 check-config 判断的设置，和读过但不判断的设置")

    def run(a) -> int:
        if a.action == "list-settings":
            return known_settings.show()
        found, notes = (audit_result if a.action == "import-audit" else settings)(a.path)
        return conclude(found, "personal-agent", str(a.path), a.format, notes)
    p.set_defaults(fn=run)
