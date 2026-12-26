"""Claude Code and Codex hook. Scans a component before an agent installs, writes or loads it."""
from __future__ import annotations

import getpass
import itertools
import json
import os
import platform
import re
import sys
import time
import traceback
from pathlib import Path

from inspection_runtime.cli_support import llm_option
from inspection_runtime.changed_lines import parse_diff
from inspection_runtime.data_types import printable
from inspection_runtime.tool_links import MissingTool
from inspection_runtime import result_outlet
from inspection_runtime.state_store import Audit, emit, new_id, now_iso, today
from security_policies import coding_rules, instruction_files
from security_policies.redaction import redact_sensitive
from security_policies.text_security import front_matter
from .agent_files import Deadline, TooSlow, fold, is_config, is_skill_file, is_state, path_views, resolve, watched
from .command_checks import DISABLE_GUARDS, check_bash, generated
from .other_tools import components

MAX_SECONDS = 20  # for one command


def _written(tool: str, inp: dict) -> list[tuple[str, str]]:
    """Return [(path, new text)] for Write, Edit, MultiEdit and Codex apply_patch."""
    if tool == "apply_patch":
        out: list[tuple[str, list[str]]] = []
        for line in str(inp.get("command") or inp.get("input") or inp.get("patch") or "").splitlines():
            if m := re.match(r"\s*\*\*\* (?:Add|Update|Delete) File: (.+)|\s*\*\*\* Move to: (.+)", line):
                out.append(((m[1] or m[2]).strip(), []))
            elif line.startswith("+") and out:
                out[-1][1].append(line[1:])
        return [(p, "\n".join(t)) for p, t in out]
    text = inp.get("content") or inp.get("new_string") or "\n".join(e.get("new_string", "") for e in inp.get("edits") or [])
    return [(str(inp.get("file_path", "")), str(text))]


def find_skills(name: str, cwd: Path) -> list[Path]:
    """Every directory the client may load for this name. More than one place can hold it, so all of them are scanned."""
    prefix, _, short = name.rpartition(":")
    if not re.fullmatch(r"[\w.-]+", short) or short in (".", ".."):
        return []
    config = Path(os.environ.get("CLAUDE_CONFIG_DIR", Path.home() / ".claude"))
    out: list[Path] = []
    bases = [b / ".claude/skills" for b in [cwd, *cwd.parents]] + [config / "skills"]
    if prefix:
        try:
            for key, entries in json.loads((config / "plugins" / "installed_plugins.json").read_text("utf-8"))["plugins"].items():
                for e in entries if key.split("@")[0] == prefix else []:
                    root = Path(e["installPath"])
                    out.append(p if (p := root / "skills" / short).is_dir() else root)  # the manifest may name another folder
        except (OSError, ValueError, KeyError, TypeError):
            pass
        # apps/web:deploy is the skill deploy in apps/web/.claude/skills
        bases = [b / prefix / ".claude/skills" for b in [cwd, *cwd.parents]] if ".." not in Path(prefix).parts and not Path(prefix).is_absolute() else []
    for base in bases:
        if (base / short / "SKILL.md").is_file():
            out.append(base / short)
        elif base.is_dir():  # the name in the front matter can differ from the directory
            for m in itertools.islice(sorted(base.glob("*/SKILL.md")), 500):
                try:
                    with open(m, "rb") as f:
                        if str(front_matter(f.read(20_000).decode("utf-8", "replace")).get("name", "")) == short:
                            out.append(m.parent)
                except OSError:
                    continue
        for kind in ("commands", "agents"):
            if (f := base.parent / kind / f"{short}.md").is_file() and kind == "commands":
                out.append(f)
    return list(dict.fromkeys(out))


def _edited(inp: dict, full: str) -> tuple[str, str] | None:
    """(text now, text after the edits) of an existing file."""
    try:
        now = Path(full).read_text("utf-8", "replace") if Path(full).stat().st_size < 1_000_000 else None
    except OSError:
        return None
    if now is None:
        return None
    new = now
    for e in inp.get("edits") or [inp]:
        old = str(e.get("old_string") or "")
        if old:
            new = new.replace(old, str(e.get("new_string") or ""), -1 if e.get("replace_all") else 1)
    return now, new


def _command_actions(command: str, cwd: Path) -> list[tuple]:
    Deadline.at = time.monotonic() + MAX_SECONDS
    try:
        return check_bash(command, cwd)
    except TooSlow:
        return [("deny", "命令过于复杂，没有在限定时间内检查完")]
    finally:
        Deadline.at = float("inf")


def _check_write(tool: str, inp: dict, path: str, text: str, cwd: Path, llm: str) -> tuple[list[tuple], list]:
    """(actions, reports) for one file that a tool of the client writes."""
    actions, reports, full = [], [], os.path.normpath(resolve(path, cwd))
    if is_state(path, cwd):
        return [("deny", "Agent 不能修改 adss 的状态目录")], []
    if not full.lower().endswith((".md", ".txt", ".rst", ".adoc")):  # a document that explains an attack runs nothing
        actions += generated(text, tool)
    if is_config(path, cwd):
        if DISABLE_GUARDS.search(fold(text)):
            return [("deny", f"修改 Agent 配置：{Path(full).name}。新内容关闭 Hook 或权限确认")], []
        actions.append(("ask", f"修改 Agent 配置：{Path(full).name}。确认其中没有新增的 MCP、Hook 或权限放宽"))
    elif why := watched(path, cwd):
        actions.append(("ask", why))
    rule = any(instruction_files.kind_of(v) == "rule" for v in path_views(path, cwd))
    if (rule or is_skill_file(path, cwd)) and text:
        kind, scan = "rule" if rule else "doc" if full.lower().endswith((".md", ".txt")) else "script", components().scan_snippet
        reports.append(scan(text, kind, Path(full).name, llm))
        if tool in ("Edit", "MultiEdit") and (pair := _edited(inp, full)):  # a sentence put together from several edits
            before, after = (scan(t, kind, Path(full).name, "off") for t in pair)
            after.findings = [f for f in after.findings if f.rule not in {x.rule for x in before.findings}]
            after.gaps = []
            reports.append(after)
    return actions, reports


def decide(event: dict, llm: str = "on") -> tuple[str, str] | None:
    """Return (allow|ask|deny, reason), or None when the event is out of scope."""
    tool, inp, cwd = event.get("tool_name", ""), event.get("tool_input") or {}, Path(event.get("cwd") or ".")
    reports, actions = [], []
    if tool == "Bash":
        actions = _command_actions(str(inp.get("command", "")), cwd)
        if "*** Begin Patch" in str(inp.get("command", "")):
            tool = "apply_patch"  # Codex also takes a patch through the shell
    elif tool == "Skill":
        actions = [("scan", p, "rule" if p.is_file() else "skill" if (p / "SKILL.md").is_file() else "plugin")
                   for p in find_skills(str(inp.get("skill") or inp.get("command") or "").lstrip("/"), cwd)]
    if tool in ("Write", "Edit", "MultiEdit", "apply_patch"):
        for path, text in _written(tool, inp):
            more, found = _check_write(tool, inp, path, text, cwd, llm)
            actions += more
            reports += found
    if not actions and not reports:
        return None
    result, reasons = "allow", []
    rank = {"allow": 0, "ask": 1, "deny": 2}
    for a in actions:
        if a[0] == "text":
            reports.append(components().scan_snippet(a[1], "rule", a[2], llm))
        elif a[0] != "scan":
            result = max(result, a[0], key=rank.get)
            reasons.append(a[1])
        elif a[1].exists():
            reports.append(components().scan_path(a[1], a[2], llm))
    return _with_reports(result, reasons, reports)


RULES_ONLY = "组件只用规则检查过，没有让大模型判断"


def _with_reports(result: str, reasons: list[str], reports: list) -> tuple[str, str]:
    """The decision after the scans. A copy that somebody approved passes, unless it has something in .git: the fingerprint does not cover that."""
    from inspection_runtime.data_types import Verdict
    rank = {"allow": 0, "ask": 1, "deny": 2}
    rules_only = False
    approved = {v["digest"] for v in components().lock_load().values()} if reports else set()
    for r in reports:
        if r.verdict == Verdict.PASS or r.digest in approved and not any(".git" in Path(f.file).parts for f in r.findings):
            continue
        # --llm off is a choice for speed: then the rules decide, and the message says that they did it alone
        full, r = r, components().by_rules(r)
        rules_only |= full != r
        if r.verdict == Verdict.PASS:
            continue
        result = max(result, "deny" if r.verdict == Verdict.REJECT else "ask", key=rank.get)
        top = sorted(r.findings, key=lambda f: -f.severity)[:3]
        # Rule titles only: evidence is attacker text and must not reach the model through this message.
        what = "；".join(f"{f.rule} {f.title if f.engine == 'rules' else '大模型判定有风险'}（{f.file}:{f.line}）" for f in top) or "；".join(r.gaps[:2])
        reasons.append(f"扫描裁决 {r.verdict.name}：{what}。用 component-trust scan 查看详情")
    return result, "\n".join(dict.fromkeys([*reasons, *([RULES_ONLY] if rules_only else [])]))


def standard_state() -> str:
    """Empty when the company standard is there and can be read. The checks after a write use it, so a person learns at the start when they will not."""
    try:
        return coding_rules.notice(coding_rules.load())
    except (OSError, ValueError, KeyError) as e:
        return f"编码规范读不出来，写代码后的检查不能完成。{e}"


def session_start(cwd: Path) -> str | None:
    lines = [x for x in (_components_state(cwd), standard_state()) if x]
    return "ADSS：" + "\n".join(lines) if lines else None


def _components_state(cwd: Path) -> str:
    from inspection_runtime.data_types import Verdict
    lines = []
    try:
        found = components().status(cwd)
    except MissingTool as e:
        return f"没有检查已安装的 Skill。{e}"
    for s in found:
        if s["state"] == "ok":
            continue
        r = components().by_rules(components().scan_path(s["path"], "skill", "off"))  # rules only: start-up must stay fast
        if s["state"] == "changed" or r.verdict == Verdict.REJECT:
            lines.append(f"- {printable(s['path'].name, 64)}：{'内容与登记版本不一致' if s['state'] == 'changed' else '未登记'}，规则扫描 {r.verdict.name}")
    return "以下已安装的 Skill 需要复核，复核前不要使用：\n" + "\n".join(lines[:20]) if lines else ""


def after_write(event: dict) -> str | None:
    """New code against the company coding standard. The code is already on disk, so this asks the agent to correct it (OUT-07 decides later)."""
    d, cwd = coding_rules.load(), Path(event.get("cwd") or ".")
    changed, now_there = {}, {}
    for path, text in _written(event.get("tool_name", ""), event.get("tool_input") or {}):
        full = Path(os.path.normpath(resolve(path, cwd)))
        name = full.relative_to(cwd).as_posix() if full.is_relative_to(cwd) else full.name
        lines, first = text.splitlines(), 1
        try:  # the place in the file, when the new text is there once
            now = now_there[name] = full.read_text("utf-8")
            first = now.count("\n", 0, now.index(text)) + 1 if text and now.count(text) == 1 else 1
        except (OSError, ValueError):
            pass
        changed[name] = list(enumerate(lines, first))
    found = coding_rules.feedback(d, changed, whole=now_there.get)
    if not found:
        return None
    emit("code_standard", "hook", at="write", rules=sorted({x.rule for x in found}), standard=d["source"]["version"], origin=d["source"]["origin"], session=str(event.get("session_id", ""))[:80])
    return coding_rules.message(d, found)


def _hand_over(number: str, result: str, events: list[dict], findings: list[dict] = [], now: bool = False) -> None:
    """The events of this computer for the company, by the outlet that RESULT_OUTLET names. Without one they stay here. A decision is only kept: it must not wait for a receiver, because
    a client that gives up on the hook goes on without it. The start and the end of a turn and a dispute send what is kept."""
    result_outlet.publish(lambda: result_outlet.envelope(number, "coding-agent-hooks", number, result, findings, covered=(),
                                                         events=[{**e, "time": now_iso(), "device": platform.node()[:80]} for e in events]), now=now)


def note_actions(event: dict) -> None:
    """Which place a command sends something to, or which data it deletes, with the Makefile, the scripts and the settings of git and rclone of this folder. A gateway cannot read those.
    It is written down and nothing is stopped. TOOL_CALL_NORMS names the file with the norms of the company; without it only what nobody can read is written down."""
    if event.get("tool_name") != "Bash":
        return
    from security_policies import repository_files, tool_call_intent
    norms = tool_call_intent.Norms.load(Path(name)) if (name := os.environ.get("TOOL_CALL_NORMS")) else None
    found = [{**e, "account": getpass.getuser(), "day": today().isoformat(), "session": str(event.get("session_id", ""))[:80]}
             for e in repository_files.seen("Bash", event.get("tool_input") or {}, Path(event.get("cwd") or "."), norms) if e["finding"] in ("violation", "unclear")]
    for e in found:
        emit("tool_action", "hook", **e)
    if found:
        _hand_over(new_id("HA"), "review", [{"event": "tool_action", **e} for e in found])


SEND_AT_ONCE = 20  # envelopes for each sink at the start of a session and at the end of a turn
_SEEN = "CREATE TABLE IF NOT EXISTS hook_reported(session TEXT, finding TEXT, PRIMARY KEY(session, finding))"


def before_stop(event: dict) -> str | None:
    """All uncommitted changes, also those made with shell commands. Each serious finding is reported once in a session, so the agent can always stop."""
    if event.get("stop_hook_active"):
        return None
    import subprocess

    from inspection_runtime.finding_output import HIGH
    from inspection_runtime.state_store import db, sha
    cwd = Path(event.get("cwd") or ".")
    git = lambda *a: subprocess.run(["git", "-C", str(cwd), "-c", "core.quotepath=off", "-c", "core.fsmonitor=false", *a], capture_output=True, text=True, errors="replace", timeout=30)
    top = git("rev-parse", "--show-toplevel")
    if top.returncode:
        return None  # not a repository
    root, d = Path(top.stdout.strip()), coding_rules.load()
    r = git("diff", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--unified=0", "HEAD")
    changed = {k: v["added"] for k, v in parse_diff(r.stdout).items()} if not r.returncode else {}
    for name in [x for x in git("ls-files", "-z", "--others", "--exclude-standard", "--full-name", ":/").stdout.split("\0") if x][:500]:
        p = root / name
        if p.is_file() and not p.is_symlink() and p.stat().st_size < 1_000_000 and coding_rules.language(d, name):
            changed[name] = list(enumerate(p.read_text("utf-8", "replace").splitlines(), 1))
    found, session = [], str(event.get("session_id", ""))[:80]
    with db(_SEEN) as c:
        for x in coding_rules.feedback(d, changed, HIGH, lambda name: (root / name).read_text("utf-8", "replace") if (root / name).is_file() and not (root / name).is_symlink() else None):
            if c.execute("INSERT OR IGNORE INTO hook_reported VALUES(?,?)", (session, sha(f"{x.rule}|{x.file}|{x.evidence}"))).rowcount:
                found.append(x)
    if not found:
        return None
    emit("code_standard", "hook", at="stop", rules=sorted({x.rule for x in found}), standard=d["source"]["version"], origin=d["source"]["origin"], session=session)
    return coding_rules.message(d, found)


# What the clients send and this hook has nothing to say about: the pages of Claude Code (code.claude.com/docs/en/hooks) and Codex (learn.chatgpt.com/docs/hooks), opened in December 2026
OTHER_EVENTS = frozenset("""ConfigChange CwdChanged DirectoryAdded Elicitation ElicitationResult FileChanged InstructionsLoaded Interrupt MessageDisplay Notification PermissionDenied PermissionRequest PostCompact
 PostModelRequest PostModelSwitch PostToolBatch PostToolUseFailure PreCompact PreModelRequest PreModelSwitch PreSkillShellCommand SessionEnd Setup StopFailure SubagentStart SubagentStop TaskCompleted TaskCreated
 TeammateIdle UserPromptExpansion UserPromptSubmit WorktreeCreate WorktreeRemove""".split())


def _name_of(event) -> str:
    if not isinstance(event, dict):
        raise ValueError("事件不是 JSON 对象")
    if not isinstance(name := event.get("hook_event_name"), str) or not name.strip():
        raise ValueError("事件中没有 hook_event_name")
    return name


def _complete(event: dict) -> None:
    """A call without the fields that decide() and after_write() read cannot be judged. That is a fault, and not a call with nothing in it."""
    tool, inp = event.get("tool_name"), event.get("tool_input")
    if not isinstance(tool, str) or not tool.strip():
        raise ValueError("事件中没有 tool_name")
    if not isinstance(inp, dict):
        raise ValueError("事件的 tool_input 不是对象")
    said = lambda key: isinstance(inp.get(key), str) and bool(inp[key].strip())
    text = lambda x, key: isinstance(x, dict) and isinstance(x.get(key), str)  # may be empty: an empty file, or text that is taken out
    edits = inp.get("edits")
    changed = text(inp, "new_string") or isinstance(edits, list) and bool(edits) and all(text(x, "new_string") for x in edits)
    needs = {"Bash": ("command", said("command")), "apply_patch": ("command", said("command")), "Skill": ("skill", said("skill") or said("command")), "Write": ("file_path 或 content", said("file_path") and text(inp, "content")),
             **dict.fromkeys(("Edit", "MultiEdit"), ("file_path 或新的内容", said("file_path") and changed))}
    if tool in needs and not needs[tool][1]:
        raise ValueError(f"{tool} 的 tool_input 中没有 {needs[tool][0]}")


def main(client: str, llm: str) -> int:
    name = None
    try:
        event = json.load(sys.stdin)
        name = _name_of(event)
        if name in ("PreToolUse", "PostToolUse"):
            _complete(event)
        if name == "SessionStart":
            if msg := session_start(Path(event.get("cwd") or ".")):
                print(json.dumps({"systemMessage": msg, "hookSpecificOutput": {"hookEventName": name, "additionalContext": msg}}, ensure_ascii=False), flush=True)
            result_outlet.catch_up(SEND_AT_ONCE)
            return 0
        if name in ("PostToolUse", "Stop"):
            if msg := (after_write if name == "PostToolUse" else before_stop)(event):
                print(json.dumps({"decision": "block", "reason": "ADSS：" + msg}, ensure_ascii=False), flush=True)
            if name == "Stop":
                result_outlet.catch_up(SEND_AT_ONCE)
            return 0
        if name != "PreToolUse":
            if name not in OTHER_EVENTS:  # a newer client, or a wrong setting. There is nothing to stop, and somebody can see it
                try:
                    emit("hook_unhandled", "hook", during=printable(name, 40), client=client)
                except Exception as e:  # noqa: BLE001 - the same as for note_actions
                    _fault(e, client, name, "continue")
            return 0
        d = decide(event, llm)
        try:
            note_actions(event)
        except Exception as e:  # noqa: BLE001 - it only writes down; the check above has its answer
            _fault(e, client, "note_actions", "continue")
        if not d or d[0] == "allow":
            if d and d[1] == RULES_ONLY:
                print(json.dumps({"systemMessage": f"ADSS：{RULES_ONLY}"}, ensure_ascii=False))
            return 0  # no decision: the normal permission flow continues
        decision, reason = d
        if client == "codex" and decision == "ask":
            decision = "deny"  # Codex does not support "ask"; it would let the call run
            reason += "\nCodex 不能在这里询问你，所以没有执行。让 Agent 把改动写成补丁文件或列出命令，由你看过后在自己的编辑器或终端中完成"
        number = new_id("HK")
        # The reason can hold a path or a title, never the command: that is what somebody works on
        said = {"id": number, "decision": decision, "tool": str(event.get("tool_name", ""))[:80], "reasons": [printable(x, 160) for x in reason.split("\n")][:10],
                "client": client, "session": str(event.get("session_id", ""))[:80]}
        emit("hook_decision", "hook", **said)
        _hand_over(number, "reject" if decision == "deny" else "review", [{"event": "hook_decision", **said, "account": getpass.getuser()}])
        reason += f"\n认为这是误报：在自己的终端中运行 coding-agent-hooks --dispute {number} --note <为什么>。由安全团队处理，这一次不会自动放行"
        print(json.dumps({"hookSpecificOutput": {"hookEventName": name, "permissionDecision": decision,
                                                 "permissionDecisionReason": "ADSS：" + reason}}, ensure_ascii=False))
        return 0
    except Exception as e:  # noqa: BLE001 - what went wrong in the check itself is no judgement about the call
        if name == "SessionStart":
            print(f"ADSS 启动时的检查没有完成：{_fault(e, client, name, 'continue')}", file=sys.stderr)
            return 2
        if name in ("PostToolUse", "Stop"):  # nothing left to block, and blocking Stop would never end. The merge request audit checks the code again
            print(f"ADSS 编码规范检查没有完成：{_fault(e, client, name, 'continue')}", file=sys.stderr)
            return 1
        return _broken(e, client, name)


# ---------- the check itself does not work ----------

ON_FAULT = ("block", "ask", "continue")


def _fault(e: Exception, client: str, name: str | None, mode: str) -> str:
    """Write it down for the people who run the tool, and say in one line where."""
    number, at = new_id("HF"), next((f"{Path(f.filename).name}:{f.lineno}" for f in reversed(traceback.extract_tb(e.__traceback__))), "")
    what = printable(f"{type(e).__name__}: {e}", 300)
    log = os.path.join(os.environ.get("ADSS_HOME") or str(Path.home() / ".adss"), "audit.jsonl")
    try:
        said = {"id": number, "error": type(e).__name__, "detail": printable(redact_sensitive(str(e))[0], 300), "at": at, "client": client, "during": str(name or "")[:40], "mode": mode, "account": getpass.getuser()}
        emit("hook_fault", "hook", **said)
        _hand_over(number, "review", [{"event": "hook_fault", **said}])
        return f"{what}（{at}）。日志：{log}，编号 {number}"
    except Exception as x:  # noqa: BLE001 - a full disk must not hide the first error
        return f"{what}（{at}）。日志也写不进去：{log}，{type(x).__name__}"


def _broken(e: Exception, client: str, name: str | None) -> int:
    """HOOK_ON_FAULT, from the managed settings, says what happens to a call that could not be checked. `block` is the default: a call that breaks the hook on purpose must not be
    the way around it. `ask` leaves it to the person; Codex cannot ask, so there it blocks. `continue` goes on with the normal permissions of the client, and says so."""
    mode = os.environ.get("HOOK_ON_FAULT", "block")
    mode = "block" if mode not in ON_FAULT or client == "codex" and mode == "ask" or name != "PreToolUse" else mode  # without the name of the event nobody knows what to ask about
    said = f"安全检查工具自身出了故障，这不是对你的操作的判定。{_fault(e, client, name, mode)}"
    if mode == "block":
        print(f"ADSS：{said}\n没有检查过，所以没有执行。下一步：在自己的终端中运行 coding-agent-hooks --help 确认工具能启动，再把编号交给管理员；急用时由你本人在自己的终端中执行。"
              "管理员可以用 HOOK_ON_FAULT 改变故障时的处理", file=sys.stderr)
        return 2
    if mode == "ask":
        print(json.dumps({"hookSpecificOutput": {"hookEventName": name, "permissionDecision": "ask", "permissionDecisionReason": f"ADSS：{said}\n这一步没有检查过，由你决定是否执行"}}, ensure_ascii=False))
    else:
        print(json.dumps({"systemMessage": f"ADSS：{said}\n这一步没有检查过，按客户端自己的权限设置继续"}, ensure_ascii=False))
    return 0


# ---------- "this is wrong" ----------

def dispute(number: str, note: str) -> int:
    """The developer says that a decision was wrong. It is an entry in the log, an alert for the security team (UC-42) and a result for the outlet of the company. It allows nothing."""
    entries = Audit().read()
    found = next((e for e in reversed(entries) if e.get("event") == "hook_decision" and e.get("id") == number), None)
    if not found:
        raise ValueError(f"没有编号为 {printable(number, 40)} 的判定。编号在拦截提示的最后一行，以 HK- 开头。要在同一台电脑、同一个账号下运行")
    if not note.strip():
        raise ValueError("用 --note 写一句为什么这是误报。不要粘贴密钥或客户数据")
    if any(e.get("event") == "hook_disputed" and e.get("id") == number for e in entries):
        print(f"{number} 已经登记过，等待安全团队处理")
        return 0
    about = str(next(iter(found.get("reasons") or []), "")).partition("：")[0]
    text = printable(redact_sensitive(note)[0], 300)
    said = {"id": number, "about": about, "reasons": found.get("reasons"), "decision": found.get("decision"), "tool": found.get("tool"), "note": text, "account": getpass.getuser()}
    emit("hook_disputed", "hook", **said)
    sent = f"{number}-D"  # the decision has the number itself, and a receiver drops the second envelope with one number
    _hand_over(sent, "review", [{"event": "hook_disputed", **said}], [
        {"id": result_outlet.finding_id("coding-agent-hooks", number, "dispute"), "rule": "hook-dispute", "severity": "LOW", "title": f"开发者认为这是误报：{about}。{text}", "file": "", "line": 0,
         "control": "", "owner": "", "owner_from": "", "source": "person"}], now=True)
    where = (f"没有配置结果出口，这条申诉只在本机，安全团队看不到。把编号 {number} 和原因发给安全团队" if not os.environ.get("RESULT_OUTLET") else
             "还没有送到公司的系统。用 coding-agent-hooks --status 查看原因" if result_outlet.undelivered(sent) else "已经送到公司的系统，由安全团队处理（告警 UC-42）")
    print(f"已登记 {number}。{where}。这一次没有放行：急用时由你本人在自己的终端中执行")
    return 0


def status() -> int:
    """Where the events of this hook go. 1 when nobody but this computer has them."""
    log = os.path.join(os.environ.get("ADSS_HOME") or str(Path.home() / ".adss"), "audit.jsonl")
    if not (name := os.environ.get("RESULT_OUTLET")):
        print(f"没有配置结果出口（变量 RESULT_OUTLET）。Hook 的拒绝、询问、故障、申诉和看不清的动作，这些事件只在本机：{log}\n"
              "下一步：管理员在托管基线中写 result_outlet，再下发一次。在那之前，把申诉的编号和原因直接发给安全团队")
        return 1
    cfg, left = result_outlet.load(Path(name)), result_outlet.status()
    print(f"事件送往：{'、'.join(s for s in result_outlet.SINKS if cfg.get(s))}（配置 {name}）。本机也留一份：{log}")
    for r in left:
        print(f"{r['sink']}\t{result_outlet.STATES[r['state']]}\t{r['n']}\t{r['note']}")
    bad = [r for r in left if r["state"] in ("refused", "dropped")]
    print("被拒绝的由人重新发送：python -m human_approval.result_retry --by <人员>" if bad else "等待的事件在会话开始和每轮结束时补送")
    return 1 if bad else 0


def arguments(p) -> None:
    p.add_argument("--client", choices=["claude", "codex"], help="由哪个客户端调用；事件从标准输入读取")
    p.add_argument("--dispute", metavar="编号", help="登记：这次拦截或询问是误报。由本人在自己的终端中运行")
    p.add_argument("--note", default="", help="为什么是误报")
    p.add_argument("--status", action="store_true", help="查看这台电脑上的事件送到哪里，还有多少没有送到")
    llm_option(p)

    def go(a) -> int:
        if sum(map(bool, (a.client, a.dispute, a.status))) != 1:
            p.error("--client、--dispute 和 --status 要写其中一个")
        return status() if a.status else dispute(a.dispute, a.note) if a.dispute else main(a.client, a.llm)
    p.set_defaults(fn=go)
