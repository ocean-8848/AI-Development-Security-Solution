"""Claude Code and Codex hook. Scans a component before an agent installs, writes or loads it."""
from __future__ import annotations

import json
import os
import re
import shlex
import sys
from pathlib import Path

from .llm import option

_SKILL = r"\.(?:claude|agents|codex)/skills(?:/|$)"
_CONFIG = r"(?:^|/)\.mcp\.json$|(?:^|/)\.claude\.json$|\.codex/(?:config\.toml|hooks\.json)$|\.claude/settings(?:\.local)?\.json$"
_RULES = r"(?:^|/)(?:CLAUDE(?:\.local)?|AGENTS(?:\.override)?)\.md$|\.claude/(?:rules|commands|agents)/"
_STATE = r"(?:^|/)\.adss(?:/|$)"
PROTECTED = re.compile("|".join([_SKILL, _CONFIG, _STATE]))
_SEPARATORS = {";", "&&", "||", "|", "&", "\n", "(", ")", "|&"}
_REMOTE_HELP = "请改用安全安装命令，它会先隔离扫描，再安装扫描过的副本：adss install "


def _segments(command: str) -> list[list[str]]:
    lex = shlex.shlex(command.replace("\\\n", " ").replace("\n", " ; "), posix=True, punctuation_chars=";&|()<>")
    lex.whitespace_split = True
    out: list[list[str]] = [[]]
    for tok in lex:
        if tok in _SEPARATORS:
            out.append([])
        else:
            out[-1].append(tok)
    return [s for s in out if s]


def _strip(seg: list[str]) -> list[str]:
    while seg and (re.match(r"\w+=", seg[0]) or seg[0] in ("sudo", "command", "env", "exec", "nohup", "time")):
        seg = seg[1:]
    return seg


def _resolve(p: str, cwd: Path) -> Path:
    p = re.sub(r"^\$\{?HOME\}?", str(Path.home()), p)
    return (cwd / Path(p).expanduser())


def check_bash(command: str, cwd: Path) -> list[tuple]:
    """Return actions: ('deny', reason) | ('ask', reason) | ('scan', path, component)."""
    actions: list[tuple] = []
    try:
        segs = [_strip(s) for s in _segments(command)]
    except ValueError:
        return [("ask", "无法解析命令，且命令涉及 Agent 配置或 Skill 目录")] if PROTECTED.search(command) else []
    for s in filter(None, segs):
        exe, args = Path(s[0]).name, s[1:]
        words = [a for a in args if not a.startswith("-")]
        if exe in ("bash", "sh", "zsh") and "-c" in args and args.index("-c") + 1 < len(args):
            actions += check_bash(args[args.index("-c") + 1], cwd)
            continue
        if "adss" in (exe, *words[:3]) and (
                "--accept-risk" in args or re.search(r"\bgate\b.*\b(approve|pin|resume)\b", " ".join(args))):
            actions.append(("deny", "这个操作只能由用户本人在自己的终端中执行"))
        if exe in ("claude", "codex") and words[:2] in (["mcp", "add"], ["mcp", "add-json"]):
            actions.append(("deny", _REMOTE_HELP + f"mcp <名称> --client {exe} -- <启动命令>"))
        elif exe in ("claude", "codex") and words[:1] in (["plugin"], ["plugins"]) and \
                set(words[1:3]) & {"install", "i", "add", "marketplace", "update"} and "list" not in words:
            actions.append(("ask", "插件可以携带 Skill、Hook 和 MCP。先用 adss scan <插件目录> --kind plugin 扫描"))
        elif exe in ("npx", "bunx", "pnpm") and re.search(r"(^|\s)(skills|add-skill|openskills)(@\S+)?\s+(add|install|i)\b", " ".join(words)):
            actions.append(("deny", _REMOTE_HELP + "skill <来源> --client claude"))
        # Reading SKILL.md is how Codex loads a skill.
        for a in words:
            if a.endswith("SKILL.md") and exe in ("cat", "sed", "head", "less", "bat", "nl", "tail", "rg", "awk"):
                actions.append(("scan", _resolve(a, cwd).parent, "skill"))
        targets = [s[i + 1] for i, t in enumerate(s[:-1]) if t in (">", ">>", ">|", "&>", "-o", "-O", "-d", "-C", "--output", "-t")]
        if exe in ("cp", "mv", "ln", "rsync", "install", "git", "degit", "tee", "sed", "unzip", "tar", "perl", "ditto") and words:
            writes = exe not in ("sed", "perl") or any(a.startswith("-") and "i" in a for a in args)
            if exe == "git":
                writes = words[0] in ("clone", "submodule")
            if writes:
                targets += words if exe in ("tee", "sed", "perl") else words[-1:]
        hit = [t for t in targets if PROTECTED.search(t)]
        if not hit and PROTECTED.search(str(cwd) + "/") and exe in ("git", "cp", "mv", "unzip", "tar", "curl", "wget", "rsync"):
            hit = [str(cwd)] if exe != "git" or words[:1] == ["clone"] else []
        if not hit:
            continue
        if any(re.search(_STATE, t) for t in hit):
            actions.append(("deny", "Agent 不能修改 adss 的状态目录"))
        elif exe in ("cp", "rsync", "ditto") and len(words) > 1 and all(_resolve(w, cwd).exists() for w in words[:-1]):
            actions += [("scan", _resolve(w, cwd), "skill" if _resolve(w, cwd).is_dir() else "rule") for w in words[:-1]]
        else:
            actions.append(("ask", "命令会直接写入 Skill 目录或 Agent 配置。" + _REMOTE_HELP + "skill <来源>"))
    return actions


def _written(tool: str, inp: dict) -> list[tuple[str, str]]:
    """Return [(path, new text)] for Write, Edit, MultiEdit and Codex apply_patch."""
    if tool == "apply_patch":
        out: list[tuple[str, list[str]]] = []
        for line in str(inp.get("command", "")).splitlines():
            if m := re.match(r"\*\*\* (?:Add|Update) File: (.+)|\*\*\* Move to: (.+)", line):
                out.append(((m[1] or m[2]).strip(), []))
            elif line.startswith("+") and out:
                out[-1][1].append(line[1:])
        return [(p, "\n".join(t)) for p, t in out]
    text = inp.get("content") or inp.get("new_string") or "\n".join(e.get("new_string", "") for e in inp.get("edits") or [])
    return [(str(inp.get("file_path", "")), str(text))]


def find_skill(name: str, cwd: Path) -> Path | None:
    plugin, _, short = name.rpartition(":")
    if not re.fullmatch(r"[\w.-]+", short):
        return None
    if plugin:
        root = Path(os.environ.get("CLAUDE_CONFIG_DIR", Path.home() / ".claude")) / "plugins" / "installed_plugins.json"
        try:
            for key, entries in json.loads(root.read_text("utf-8"))["plugins"].items():
                for e in entries if key.split("@")[0] == plugin else []:
                    if (p := Path(e["installPath"]) / "skills" / short).is_dir():
                        return p
        except (OSError, ValueError, KeyError, TypeError):
            pass
        return None
    for base in [cwd, *cwd.parents, Path.home()]:
        if (p := base / ".claude/skills" / short / "SKILL.md").is_file():
            return p.parent
    return None


def decide(event: dict, llm: str = "on") -> tuple[str, str] | None:
    """Return (allow|ask|deny, reason), or None when the event is out of scope."""
    tool, inp, cwd = event.get("tool_name", ""), event.get("tool_input") or {}, Path(event.get("cwd") or ".")
    reports, actions = [], []
    if tool == "Bash":
        actions = check_bash(str(inp.get("command", "")), cwd)
    elif tool == "Skill":
        if p := find_skill(str(inp.get("skill") or inp.get("command") or "").lstrip("/"), cwd):
            actions = [("scan", p, "skill")]
    elif tool in ("Write", "Edit", "MultiEdit", "apply_patch"):
        from .scan import scan_snippet
        for path, text in _written(tool, inp):
            full = os.path.normpath(_resolve(path, cwd))
            if re.search(_STATE, full):
                return "deny", "Agent 不能修改 adss 的状态目录"
            if re.search(_CONFIG, full):
                actions.append(("ask", f"修改 Agent 配置：{Path(full).name}。确认其中没有新增的 MCP、Hook 或权限放宽"))
            if re.search(f"{_SKILL}|{_RULES}", full) and text:
                kind = "rule" if re.search(_RULES, full) else "doc" if full.endswith((".md", ".txt")) else "script"
                reports.append(scan_snippet(text, kind, Path(full).name, llm))
    if not actions and not reports:
        return None
    from .install import lock_load
    from .models import Verdict
    from .scan import scan_path
    approved = {v["digest"] for v in lock_load().values()}
    result, reasons = "allow", []
    rank = {"allow": 0, "ask": 1, "deny": 2}
    for a in actions:
        if a[0] != "scan":
            result = max(result, a[0], key=rank.get)
            reasons.append(a[1])
        elif a[1].exists():
            reports.append(scan_path(a[1], a[2], llm))
    for r in reports:
        if r.verdict == Verdict.PASS or r.digest in approved:
            continue
        result = max(result, "deny" if r.verdict == Verdict.REJECT else "ask", key=rank.get)
        top = sorted(r.findings, key=lambda f: -f.severity)[:3]
        # Rule titles only: evidence is attacker text and must not reach the model through this message.
        what = "；".join(f"{f.rule} {f.title if f.engine == 'rules' else '大模型判定有风险'}（{f.file}:{f.line}）" for f in top) or "；".join(r.gaps[:2])
        reasons.append(f"扫描裁决 {r.verdict.name}：{what}。用 adss scan 查看详情")
    return result, "\n".join(dict.fromkeys(reasons))


def session_start(cwd: Path) -> str | None:
    from .install import status
    from .models import Verdict, printable
    from .scan import scan_path
    lines = []
    for s in status(cwd):
        if s["state"] == "ok":
            continue
        r = scan_path(s["path"], "skill", "off")  # rules only: start-up must stay fast
        if s["state"] == "changed" or r.verdict == Verdict.REJECT:
            lines.append(f"- {printable(s['path'].name, 64)}：{'内容与登记版本不一致' if s['state'] == 'changed' else '未登记'}，规则扫描 {r.verdict.name}")
    return "ADSS：以下已安装的 Skill 需要复核，复核前不要使用：\n" + "\n".join(lines[:20]) if lines else None


def main(client: str, llm: str) -> int:
    try:
        event = json.load(sys.stdin)
        name = event.get("hook_event_name")
        if name == "SessionStart":
            if msg := session_start(Path(event.get("cwd") or ".")):
                print(json.dumps({"systemMessage": msg, "hookSpecificOutput": {"hookEventName": name, "additionalContext": msg}}, ensure_ascii=False))
            return 0
        if name != "PreToolUse" or not (d := decide(event, llm)) or d[0] == "allow":
            return 0  # no decision: the normal permission flow continues
        decision, reason = d
        if client == "codex":
            decision = "deny"  # Codex does not support "ask"; it would let the call run
        print(json.dumps({"hookSpecificOutput": {"hookEventName": name, "permissionDecision": decision,
                                                 "permissionDecisionReason": "ADSS：" + reason}}, ensure_ascii=False))
        return 0
    except Exception as e:  # fail closed: exit code 2 blocks the call in both clients
        print(f"ADSS Hook 出错，已阻断：{type(e).__name__}: {e}", file=sys.stderr)
        return 2


def register(sub) -> None:
    p = sub.add_parser("hook", help="供 Claude Code 和 Codex 调用")
    p.add_argument("--client", choices=["claude", "codex"], required=True)
    option(p)
    p.set_defaults(fn=lambda a: main(a.client, a.llm))
