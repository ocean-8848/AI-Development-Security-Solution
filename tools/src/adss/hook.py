"""Claude Code and Codex hook. Scans a component before an agent installs, writes or loads it."""
from __future__ import annotations

import json
import os
import re
import shlex
import sys
import unicodedata
from pathlib import Path

from .llm import option

_SKILL = r"\.(?:claude|agents|codex)/skills(?:/|$)"
_CONFIG = r"(?:^|/)\.mcp\.json$|(?:^|/)\.claude\.json$|\.codex/(?:config\.toml|hooks\.json)$|\.claude/settings(?:\.local)?\.json$"
_RULES = r"(?:^|/)(?:CLAUDE(?:\.local)?|AGENTS(?:\.override)?)\.md$|\.claude/(?:rules|commands|agents)/"
_STATE = r"(?:^|/)\.adss(?:/|$)"
# Case-insensitive: macOS and Windows file systems are, so .ADSS/lock.json is the same file as .adss/lock.json.
PROTECTED = re.compile("|".join([_SKILL, _CONFIG, _STATE]), re.I)
_MENTIONS_STATE = re.compile(r"(?<![\w-])\.adss(?![\w-])", re.I)  # any mention, also inside interpreter code
_GATE_SELF_APPROVE = re.compile(r"\badss\b[\s\S]{0,120}?(?:\bgate\b[\s\S]{0,80}?\b(?:approve|pin|resume)\b|--accept-risk)", re.I)
_DISABLE_GUARDS = re.compile(r"disableAllHooks|bypassPermissions|dangerously-skip-permissions|approval_policy\W{0,5}never", re.I)
_MENTIONS_CONFIG = re.compile(r"\.claude/settings(?:\.local)?\.json|\.claude\.json|\.mcp\.json|\.codex/(?:config\.toml|hooks\.json)|"
                              r"\.(?:claude|agents|codex)/(?:skills|rules|commands|agents)\b|(?<![\w-])(?:claude|agents)\.md\b", re.I)
_SHELLS = ("bash", "sh", "zsh", "dash", "ksh", "fish")
# Programs that run code given as an argument. A command that hands them protected paths is not checked token by
# token: the code can build any path. Same-user hooks cannot stop that in general (see handbook P03, K03 limits).
_INTERPRETERS = re.compile(r"^(?:python[\d.]*|pypy[\d.]*|node|nodejs|deno|bun|perl[\d.]*|ruby|php[\d.]*|lua|osascript|sqlite3|awk|gawk|jq|"
                           r"pwsh|powershell|uv|uvx|pipx)$", re.I)
_MAX_COMMAND = 100_000
_MAX_DEPTH = 4
_SEPARATORS = {";", "&&", "||", "|", "&", "\n", "(", ")", "|&"}
_REMOTE_HELP = "请改用安全安装命令，它会先隔离扫描，再安装扫描过的副本：adss install "


def _segments(command: str) -> list[list[str]]:
    lex = shlex.shlex(command.replace("\\\n", " ").replace("\n", " ; "), posix=True, punctuation_chars=";&|()<>")
    lex.whitespace_split = True
    out: list[list[str]] = [[]]
    for tok in lex:
        if tok in _SEPARATORS or tok and not tok.strip(";&|()"):  # shlex joins neighbours: ");" and "&&(" are one token
            out.append([])
        else:
            out[-1].append(tok)
    return [s for s in out if s]


# options of a wrapper that take a value; the other options stand alone
_WRAPPER_VALUES = {"sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T"}, "doas": {"-u", "-C"}, "timeout": {"-s", "-k"}, "gtimeout": {"-s", "-k"}, "nice": {"-n"},
                   "stdbuf": {"-i", "-o", "-e"}, "env": {"-u", "-C", "-S"}, "xargs": {"-I", "-n", "-P", "-L", "-d", "-s", "-E"}}


def _strip(seg: list[str]) -> list[str]:
    while seg and (re.match(r"\w+=", seg[0]) or seg[0] in ("sudo", "doas", "command", "builtin", "env", "exec", "nohup", "time",
                                                           "nice", "stdbuf", "xargs", "caffeinate", "timeout", "gtimeout")):
        wrapper, seg = seg[0], seg[1:]
        while wrapper in _WRAPPER_VALUES and seg and seg[0].startswith("-"):  # sudo -u deploy vercel
            seg = seg[2:] if seg[0] in _WRAPPER_VALUES[wrapper] else seg[1:]
        if wrapper in ("timeout", "gtimeout"):
            seg = seg[1:]  # the duration
    return seg


def _fold(text: str) -> str:
    """One spelling for matching: NFKC, no invisible characters, lower case."""
    from .textrules import normalise
    return unicodedata.normalize("NFKC", normalise(text)).casefold()


def _state_dirs() -> list[str]:
    """The adss state directory as configured (ADSS_HOME) and its real path, folded."""
    raw = os.environ.get("ADSS_HOME") or str(Path.home() / ".adss")
    out = {os.path.normpath(raw), os.path.realpath(raw)}
    return [_fold(d) for d in out]


def _views(path: str, cwd: Path) -> list[str]:
    """Spellings of one path to match: as written, resolved against cwd, and with symbolic links followed."""
    full = os.path.normpath(_resolve(path, cwd))
    try:
        real = os.path.realpath(full)
    except (OSError, ValueError):
        real = full
    return [_fold(v) for v in dict.fromkeys((path, full, real))]


def _is_state(path: str, cwd: Path) -> bool:
    for v in _views(path, cwd):
        if re.search(_STATE, v, re.I) or any(v == d or v.startswith(d.rstrip("/") + "/") for d in _state_dirs()):
            return True
    return False


def _protected(path: str, cwd: Path) -> bool:
    return any(PROTECTED.search(v) for v in _views(path, cwd)) or _is_state(path, cwd)


def _resolve(p: str, cwd: Path) -> Path:
    p = re.sub(r"^\$\{?HOME\}?", str(Path.home()), p)
    return (cwd / Path(p).expanduser())


def _inline_code(args: list[str]) -> str | None:
    """The command string of `sh -c CMD`, also with merged short options such as -lc, -ec or -xc."""
    for i, a in enumerate(args):
        if a == "--":
            return None
        if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", a) and not a.startswith("--"):
            rest = [x for x in args[i + 1:] if not x.startswith("-") or x == "-"]
            return rest[0] if rest else ""
    return None


def check_bash(command: str, cwd: Path, depth: int = 0) -> list[tuple]:
    """Return actions: ('deny', reason) | ('ask', reason) | ('scan', path, component).

    Default deny for what cannot be read: too long, too deeply nested, or not parseable while it names a protected place.
    """
    actions: list[tuple] = []
    if len(command) > _MAX_COMMAND or depth > _MAX_DEPTH:
        return [("deny", "命令过长或嵌套过深，无法检查")]
    folded = _fold(command)
    # Checks on the whole text first, so quoting, interpreters and nesting cannot hide them.
    if _MENTIONS_STATE.search(folded) or any(d in folded for d in _state_dirs()):
        actions.append(("deny", "Agent 不能读写 adss 的状态目录"))
    if _GATE_SELF_APPROVE.search(folded):
        actions.append(("deny", "这个操作只能由用户本人在自己的终端中执行"))
    if _DISABLE_GUARDS.search(folded):
        actions.append(("ask", "命令包含关闭 Hook 或权限确认的配置"))
    try:
        segs = [_strip(s) for s in _segments(command)]
    except ValueError:
        if PROTECTED.search(folded) or re.search(r"\.claude|\.codex|\.agents|\.mcp\.json", folded):
            actions.append(("ask", "无法解析命令，且命令涉及 Agent 配置或 Skill 目录"))
        return actions
    for s in filter(None, segs):
        exe, args = Path(s[0]).name, s[1:]
        words = [a for a in args if not a.startswith("-")]
        if exe in ("cd", "pushd", "chdir"):
            # Later segments run in the new directory. A failed cd is assumed to succeed: that errs on the safe side.
            target = words[0] if words else "~"
            if target != "-":
                cwd = Path(os.path.normpath(_resolve(target, cwd)))
            continue
        if _is_state(str(cwd), cwd):
            actions.append(("deny", "Agent 不能在 adss 的状态目录中执行命令"))
        if exe in _SHELLS and (code := _inline_code(args)) is not None:
            actions += check_bash(code, cwd, depth + 1)
            continue
        if exe == "eval" and args:
            actions += check_bash(" ".join(args), cwd, depth + 1)
            continue
        if _INTERPRETERS.match(exe) and any(_protected(a, cwd) or _MENTIONS_CONFIG.search(_fold(a)) for a in args):
            actions.append(("ask", "解释器的代码涉及 Skill 目录或 Agent 配置，Hook 无法逐行检查"))
            continue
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
        hit = [t for t in targets if _protected(t, cwd)]
        if not hit and _protected(str(cwd) + "/", cwd) and exe in ("git", "cp", "mv", "unzip", "tar", "curl", "wget", "rsync"):
            hit = [str(cwd)] if exe != "git" or words[:1] == ["clone"] else []
        if not hit:
            continue
        if any(_is_state(t, cwd) for t in hit):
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
            views = _views(path, cwd)
            if _is_state(path, cwd):
                return "deny", "Agent 不能修改 adss 的状态目录"
            if any(re.search(_CONFIG, v, re.I) for v in views):
                if _DISABLE_GUARDS.search(_fold(text)):
                    return "deny", f"修改 Agent 配置：{Path(full).name}。新内容关闭 Hook 或权限确认"
                actions.append(("ask", f"修改 Agent 配置：{Path(full).name}。确认其中没有新增的 MCP、Hook 或权限放宽"))
            if any(re.search(f"{_SKILL}|{_RULES}", v, re.I) for v in views) and text:
                kind = "rule" if any(re.search(_RULES, v, re.I) for v in views) else "doc" if full.lower().endswith((".md", ".txt")) else "script"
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


def after_write(event: dict) -> str | None:
    """New code against the company coding standard. The code is already on disk, so this asks the agent to correct it (OUT-07 decides later)."""
    from . import codestd
    d, cwd = codestd.load(), Path(event.get("cwd") or ".")
    changed = {}
    for path, text in _written(event.get("tool_name", ""), event.get("tool_input") or {}):
        full = Path(os.path.normpath(_resolve(path, cwd)))
        name = full.relative_to(cwd).as_posix() if full.is_relative_to(cwd) else full.name
        lines, first = text.splitlines(), 1
        try:  # the place in the file, when the new text is there once
            now = full.read_text("utf-8")
            first = now.count("\n", 0, now.index(text)) + 1 if text and now.count(text) == 1 else 1
        except (OSError, ValueError):
            pass
        changed[name] = list(enumerate(lines, first))
    found = codestd.feedback(d, changed)
    if not found:
        return None
    from .store import emit
    emit("code_standard", "hook", at="write", rules=sorted({x.rule for x in found}), session=str(event.get("session_id", ""))[:80])
    return codestd.message(d, found)


_SEEN = "CREATE TABLE IF NOT EXISTS hook_reported(session TEXT, finding TEXT, PRIMARY KEY(session, finding))"


def before_stop(event: dict) -> str | None:
    """All uncommitted changes, also those made with shell commands. Each serious finding is reported once in a session, so the agent can always stop."""
    if event.get("stop_hook_active"):
        return None
    import subprocess

    from . import codestd
    from .checks import HIGH
    from .prgate import parse_diff
    from .store import db, emit, sha
    cwd = Path(event.get("cwd") or ".")
    git = lambda *a: subprocess.run(["git", "-C", str(cwd), "-c", "core.quotepath=off", "-c", "core.fsmonitor=false", *a], capture_output=True, text=True, errors="replace", timeout=30)
    top = git("rev-parse", "--show-toplevel")
    if top.returncode:
        return None  # not a repository
    root, d = Path(top.stdout.strip()), codestd.load()
    r = git("diff", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--unified=0", "HEAD")
    changed = {k: v["added"] for k, v in parse_diff(r.stdout).items()} if not r.returncode else {}
    for name in [x for x in git("ls-files", "-z", "--others", "--exclude-standard", "--full-name", ":/").stdout.split("\0") if x][:500]:
        p = root / name
        if p.is_file() and not p.is_symlink() and p.stat().st_size < 1_000_000 and codestd.language(d, name):
            changed[name] = list(enumerate(p.read_text("utf-8", "replace").splitlines(), 1))
    found, session = [], str(event.get("session_id", ""))[:80]
    with db(_SEEN) as c:
        for x in codestd.feedback(d, changed, HIGH):
            if c.execute("INSERT OR IGNORE INTO hook_reported VALUES(?,?)", (session, sha(f"{x.rule}|{x.file}|{x.evidence}"))).rowcount:
                found.append(x)
    if not found:
        return None
    emit("code_standard", "hook", at="stop", rules=sorted({x.rule for x in found}), session=session)
    return codestd.message(d, found)


def main(client: str, llm: str) -> int:
    name = None
    try:
        event = json.load(sys.stdin)
        name = event.get("hook_event_name")
        if name == "SessionStart":
            if msg := session_start(Path(event.get("cwd") or ".")):
                print(json.dumps({"systemMessage": msg, "hookSpecificOutput": {"hookEventName": name, "additionalContext": msg}}, ensure_ascii=False))
            return 0
        if name in ("PostToolUse", "Stop"):
            if msg := (after_write if name == "PostToolUse" else before_stop)(event):
                print(json.dumps({"decision": "block", "reason": "ADSS：" + msg}, ensure_ascii=False))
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
        if name in ("PostToolUse", "Stop"):  # nothing left to block, and blocking Stop would never end. The merge request audit checks the code again
            print(f"ADSS 编码规范检查没有完成：{type(e).__name__}: {e}", file=sys.stderr)
            return 1
        print(f"ADSS Hook 出错，已阻断：{type(e).__name__}: {e}", file=sys.stderr)
        return 2


def register(sub) -> None:
    p = sub.add_parser("hook", help="供 Claude Code 和 Codex 调用")
    p.add_argument("--client", choices=["claude", "codex"], required=True)
    option(p)
    p.set_defaults(fn=lambda a: main(a.client, a.llm))
