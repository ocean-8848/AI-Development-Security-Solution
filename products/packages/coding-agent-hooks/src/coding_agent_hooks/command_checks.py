"""What a shell command of the agent does to components, client settings and instruction files, before it runs."""
from __future__ import annotations

import os
import re
from pathlib import Path

from inspection_runtime.shell_syntax import SHELLS, inline_code
from security_policies import generated_code_inspection
from . import outgoing_secrets, shell_reading
from .agent_files import PROTECTED, Deadline, fold, head, is_config, is_rule, is_shell, is_state, lands, matches, path_is, path_views, protected, resolve, skill_of, state_dirs, watched

_MENTIONS_STATE = re.compile(r"(?<![\w-])\.adss(?![\w-])", re.I)  # any mention, also inside interpreter code
# `tool-gateway` and `tool_gateway` are the command and the module.
_SELF_APPROVE = re.compile(r"(?:\btool[-_]gateway\b(?!\s+shared-mcp)[\s\S]{0,120}?)"
                                r"[\s\S]{0,80}?(?:\b(?:approve|pin|resume|store-empty|(?<!-)task)\b|\bverify\b[\s\S]{0,80}?--a(?:cc?e?p?t?)?(?![\w-]))|"
                                r"\bcomponent[-_]trust\b[\s\S]{0,120}?--accept-risk|\bcoding[-_]agent[-_]hooks\b[\s\S]{0,120}?--dispute", re.I)
# Code that imports these packages and calls a step that needs a person. The step asks who it is as well; this only says no earlier. Names that are put together
# from pieces, code in a file that is started later and compiled code are not seen here: see handbook P03.
_PACKAGES = r"(?:tool_gateway|execution_control|human_approval|nonhuman_identity|incident_response|credential_management|content_protection|ai_asset_registry|component_trust|action_verification|" \
            r"model_gateway|inspection_runtime|security_policies|decision_review|phishing_response|conversation_records)"
_SENSITIVE = r"(?:resolve|write_pins|resume|start_task|end_task|empty_store|restore|end_revocation|approve(?:_jit)?|release(?:_batch)?|change_role|deactivate|add|_enter|transfer|" \
             r"accept_absent_owner|withdraw_exception|undo|enable(?:_model)?|set_state|sign_risk|accept_risk|set_level|record_check|publish|register_address|record_approval|close|settle|rollback|bind_workload|grant_user|link_external|start_audit_again|accept_log)"
_CALLS_INTERFACE = re.compile(rf"(?:\bimport\s+{_PACKAGES}\b|\bfrom\s+{_PACKAGES}\b|(?:import_module|__import__|run_module)\s*\(\s*['\"]{_PACKAGES})[\s\S]*?\b{_SENSITIVE}\s*\(|"
                              rf"\b{_PACKAGES}(?:\.\w+)*\b[\s\S]*?\bgetattr\s*\(|\bstate_store\b[\s\S]*?\bdb\s*\(")
DISABLE_GUARDS = re.compile(r"disableAllHooks|bypassPermissions|dangerously-skip-permissions|approval_policy\W{0,5}never", re.I)
_MENTIONS_CONFIG = re.compile(r"\.claude/settings(?:\.local)?\.json|\.claude\.json|\.mcp\.json|\.codex/(?:config\.toml|hooks\.json)|"
                              r"\.(?:claude|agents|codex)/(?:skills|rules|commands|agents|hooks|plugins)\b|(?<![\w-])(?:claude|agents)\.md\b", re.I)
# Programs that run code given as an argument. A command that hands them protected paths is not checked token by
# token: the code can build any path. Same-user hooks cannot stop that in general (see handbook P03, K03 limits).
_INTERPRETERS = re.compile(r"^(?:python[\d.]*|pypy[\d.]*|node|nodejs|deno|bun|perl[\d.]*|ruby|php[\d.]*|lua|osascript|sqlite3|awk|gawk|"
                           r"pwsh|powershell|uv|uvx|pipx)$", re.I)
_MAX_COMMAND = 100_000
_MAX_DEPTH = 4
REMOTE_HELP = "请改用安全安装命令，它会先隔离扫描，再安装扫描过的副本：component-trust install "
# These tools read protected files, and a write of theirs asks who it is
OWN_COMMANDS = {"action-verification", "agent-assessment", "ai-asset-registry", "coding-agent-hooks", "component-trust", "configuration-checks", "content-labeling", "content-protection",
                "credential-management", "credential-proxy", "decision-review", "development-review", "endpoint-inventory", "execution-isolation", "incident-response", "intrusion-decoys", "model-gateway",
                "nonhuman-identity", "phishing-response", "reviewer-directory", "security-dashboard", "tool-gateway"}
# Programs that only read the paths they are given. What they write goes through a redirection, which is checked by itself.
_LISTS = {"ls", "stat", "file", "wc", "tree", "du", "test", "[", "[[", "realpath", "readlink", "dirname", "basename", "echo", "printf", "true", "false", "mkdir", "export",
          "set", "unset", "alias", "for", "case", "sha256sum", "shasum", "md5sum", "md5", "which", "type", "pwd", "sleep", "exit", "return", "local", "read", "wait"}
_SHOWS = {"cat", "head", "tail", "less", "more", "bat", "nl", "tac", "rg", "grep", "egrep", "fgrep", "zgrep", "ag", "cut", "strings", "od", "xxd", "hexdump", "jq", "yq", "pr", "fold",
          "sort", "uniq", "diff", "cmp", "comm", "column", "base64", "awk", "sed", "view", "tee"}
_GIT_READS = {"status", "diff", "log", "show", "add", "commit", "blame", "grep", "ls-files", "ls-tree", "branch", "push", "fetch", "remote", "rev-parse", "check-ignore",
              "describe", "tag", "shortlog", "cat-file", "diff-tree", "rev-list", "init"}
_COPIES = {"cp", "rsync", "ditto", "install", "scp"}
_WRITERS = _COPIES | {"mv", "ln", "tee", "rm", "unlink", "truncate", "dd", "chmod", "chown", "patch", "tar", "unzip", "curl", "wget", "git", "degit", "ed", "ex", "vi",
                      "vim", "nvim", "nano", "emacs", "sponge", "split", "shred", "touch", "bsdtar", "7z", "gunzip", "perl", "sed"}
_CLIENT = re.compile(r"(?:.*/)?(claude|codex)(?:\.exe|\.cmd)?|@(?:anthropic-ai/(claude)-code|openai/(codex))(?:@\S+)?")
_SKILL_CLI = re.compile(r"(^|\s)(skills|add-skill|openskills)(@\S+)?\s+(add|install|i)\b")
_DIRS = re.compile(r"(?:^|/)\.(?:claude|agents|codex)/?$")
_CODE_INSTALLS = re.compile(r"\b(?:claude|codex)\b[\s\S]{0,80}?\b(?:mcp\W{1,8}add|plugins?\W{1,8}(?:install|marketplace\W{1,8}add))\b")
_FIND_WRITES = {"-exec", "-execdir", "-delete", "-ok", "-fprint", "-fprintf", "-fls"}
_RUNS_TEXT = {"script", "su", "runuser", "watch", "parallel", "tmux", "screen", "ssh", "expect", "at", "batch", "env"}  # run a command given as one string


def _client_installs(seg: list[str]) -> list[tuple]:
    """Install commands of Claude Code and Codex, wherever the program stands in the command: behind npx, find -exec, ssh and so on."""
    for i, tok in enumerate(seg):
        if not (m := _CLIENT.fullmatch(tok)):
            continue
        name = m[1] or m[2] or m[3]
        rest = seg[i + 1:]
        rest = rest[:rest.index("--")] if "--" in rest else rest
        words = [a for a in rest if not a.startswith("-")]
        for a, b, *more in zip(words, words[1:] + [""], words[2:] + ["", ""]):
            if a == "mcp" and b.startswith("add"):
                return [("deny", REMOTE_HELP + f"mcp <名称> --client {name} -- <启动命令>")]
            if a in ("plugin", "plugins") and (b in ("install", "i", "add", "update", "enable") or b == "marketplace" and more[0] != "list"):
                return [("ask", "插件可以携带 Skill、Hook 和 MCP。先用 component-trust scan <插件目录> --kind plugin 扫描")]
        flags = {a.split("=", 1)[0] for a in rest}
        if flags & {"--mcp-config", "--plugin-dir", "--settings", "--setting-sources"} or name == "codex" and any(
                re.match(r"(?:-c|--config=)?\s*(?:mcp_servers|hooks|notify|features|plugins)\b", a) for a in rest):
            return [("ask", "命令启动另一个 Agent，并指定没有扫描过的插件、MCP 或设置")]
    return []


_RUNS_DOWNLOAD = {"pipe": ("deny", "下载的内容直接交给 Shell 或解释器执行，没有人看过它（DEV-08）。先下载到文件，由用户看过内容后在自己的终端中执行；安装组件用 component-trust install"),
                  "file": ("ask", "命令下载一个文件并马上执行它（DEV-08）。先看过文件的内容再同意")}


def generated(text: str, tool: str) -> list[tuple]:
    """What the model wrote, before it runs or is written: malicious code is recorded, and refused when ADSS_GENERATED_CODE is enforce."""
    out = []
    if tool == "Bash" and (how := generated_code_inspection.downloads_and_runs(text)):
        out.append(_RUNS_DOWNLOAD[how])
    if warning := generated_code_inspection.address_warning(text):
        out.append(("ask", warning))
    mode = os.environ.get("ADSS_GENERATED_CODE", "observe")
    if mode not in generated_code_inspection.MODES:
        raise ValueError("ADSS_GENERATED_CODE 必须是 observe 或 enforce")
    hits = [h for h in generated_code_inspection.inspect_text(text, "call") if h["type"] != "payment_address"]
    if generated_code_inspection.report(hits, "hook", mode, tool=tool):
        out.append(("deny", "；".join(h["title"] for h in generated_code_inspection.held(hits))))
    return out


def _run_script(path: str, cwd: Path, depth: int, seen: frozenset, leaving: outgoing_secrets.Leaving) -> list[tuple]:
    """A shell script is a command too. The text can come from anywhere, so nothing in it is refused outright: a person looks."""
    p = Path(os.path.normpath(resolve(path, cwd)))
    if skill := skill_of(path, cwd):
        return [("scan", skill, "skill")]
    try:
        if p in seen or not p.is_file():
            return []
        if p.stat().st_size > _MAX_COMMAND or depth > _MAX_DEPTH:
            return [("ask", "脚本过长或嵌套过深，无法检查")]
        text = p.read_text("utf-8", "replace")
    except (OSError, ValueError):
        return []
    found = check_bash(text, cwd, depth + 1, seen | {p}, leaving)
    return [("ask", f"要运行的脚本 {p.name} 中有：{a[1]}") if a[0] in ("deny", "ask") else a for a in found]


def check_bash(command: str, cwd: Path, depth: int = 0, seen: frozenset = frozenset(), leaving: outgoing_secrets.Leaving | None = None) -> list[tuple]:
    """Return actions: ('deny', reason) | ('ask', reason) | ('scan', path, component) | ('text', text for a rules file, name).

    Default deny for what cannot be read: too long, too deeply nested, or not parseable while it names a protected place.
    `leaving`: what the command around this one has staged.
    """
    if len(command) > _MAX_COMMAND or depth > _MAX_DEPTH and not seen:
        return [("deny", "命令过长或嵌套过深，无法检查")]
    code, docs, subs = shell_reading.lex(command)
    try:
        segs = shell_reading.split(code)
    except ValueError:
        segs = None
    # Checks on the whole text first, so quoting, interpreters and nesting cannot hide them. Once as written, once without quotes.
    plain = " ".join(w for _, s in segs or [] for w in s)
    folded = fold(command + "\n" + plain)
    actions = _whole_text(folded)
    if depth == 0:
        actions += generated(command, "Bash")
    if segs is None:
        if PROTECTED.search(folded) or re.search(r"\.claude|\.codex|\.agents|\.mcp\.json|\b(claude|codex)\b[\s\S]{0,80}\b(mcp|plugin)\b", folded):
            actions.append(("ask", "无法解析命令，且命令涉及 Agent 配置或 Skill 目录"))
        return actions
    for text in subs:
        actions += check_bash(text, cwd, depth + 1, seen)
    return actions + _Line(segs, plain, docs, bool(subs), cwd, depth, seen, leaving).check()


def _whole_text(folded: str) -> list[tuple]:
    out = []
    if _MENTIONS_STATE.search(folded) or any(d in folded for d in state_dirs()):
        out.append(("deny", "Agent 不能读写 adss 的状态目录"))
    if _SELF_APPROVE.search(folded):
        out.append(("deny", "这个操作只能由用户本人在自己的终端中执行"))
    if _CALLS_INTERFACE.search(folded):
        out.append(("deny", "代码绕过命令直接调用安全工具的接口。这个操作只能由用户本人在自己的终端中用命令执行"))
    if DISABLE_GUARDS.search(folded):
        out.append(("ask", "命令包含关闭 Hook 或权限确认的配置"))
    return out


class _Command:
    """One simple command of a line: the program, its words and its redirections."""

    def __init__(self, op: str, raw: list[str]) -> None:
        words, self.writes, self.reads, self.strings = shell_reading.redirections(shell_reading.strip(raw))
        words = shell_reading.strip(words) or [":"]
        if " " in words[0] and any(Path(w).name == "env" for w in raw):  # env -S "program argument"
            words = [*words[0].split(), *words[1:]]
        self.op, self.raw, self.all, self.args = op, raw, words, words[1:]
        self.exe = Path(words[0]).name
        self.words = [a for a in self.args if not a.startswith("-")]
        self.own = self.exe in OWN_COMMANDS or self.exe in ("uv", "uvx", "pipx") and bool(OWN_COMMANDS & set(self.words[:3]))
        self.sub = next(iter(shell_reading.git_parts(self.args)[1]), "") if self.exe == "git" else ""
        edits = self.exe in ("sed", "perl") and any(re.match(r"-[A-Za-z]*i|--in-place", a) for a in self.args)
        self.changes = self.exe in _WRITERS and not (self.exe in ("sed", "perl") and not edits) and not (self.exe == "git" and self.sub in _GIT_READS)
        self.into = self._destinations() if self.exe in _COPIES else []
        self.sources = [] if self.exe not in _COPIES else self.words if self.into else self.words[:-1]

    def _destinations(self) -> list[str]:
        """The value of -t or --target-directory of a copy."""
        out = []
        for a, b in zip(self.args, self.args[1:] + [""]):
            if a in ("-t", "--target-directory"):
                out.append(b)
            elif a.startswith("--target-directory="):
                out.append(a.split("=", 1)[1])
            elif re.match(r"-t.", a):
                out.append(a[2:])
        return out


class _Line:
    """The commands of one line, in their order. An earlier one may change the directory or the files that a later one uses."""

    def __init__(self, segs, plain: str, docs: list[str], substitutes: bool, cwd: Path, depth: int, seen: frozenset,
                 leaving: outgoing_secrets.Leaving | None) -> None:
        self.segs, self.plain, self.docs, self.substitutes, self.cwd, self.depth, self.seen = segs, plain, docs, substitutes, cwd, depth, seen
        self.actions: list[tuple] = []
        self.changed = False  # an earlier command may have changed files, so a scan now does not hold later
        self.printed = self.before = ""  # what this command and the one before it write with echo
        self.made: list[str] = []  # files this line writes; their text is in it
        self.last, self.outside, self.pushed = cwd, [], []  # for `cd -`, for the end of ( ... ), for popd
        self.texts = [*docs, *(" ".join(w for w in s[1:] if not w.startswith("-")) for _, s in segs if s[:1] in (["echo"], ["printf"]))]
        self.leaving = leaving or outgoing_secrets.Leaving()
        self.leaving.texts += self.texts
        self.leaving.line += "\n".join([plain, *docs, ""])

    def check(self) -> list[tuple]:
        for n, (op, raw) in enumerate(self.segs):
            Deadline.check()
            if op in ("(", "<(", ">("):  # a shell of its own: its cd ends with the bracket
                self.outside.append((self.cwd, self.last))
            elif op == ")" and self.outside:
                self.cwd, self.last = self.outside.pop()
            if not raw:
                continue
            if raw[-1] == "$" and raw[0] in ("cd", "pushd") and [w for _, s in self.segs[n + 1:n + 2] for w in s][:3] == ["git", "rev-parse", "--show-toplevel"]:
                raw = [*raw[:-1], "$(git rev-parse --show-toplevel)"]  # without quotes it came apart
            if any(re.match(r"(CLAUDE_CONFIG_DIR|CODEX_HOME|ADSS_HOME)=", w) for w in raw):
                self.ask("命令改变 Agent 或 adss 的配置目录，Hook 会因此失效")
            here = self.cwd, self.last
            self._command(_Command(op, raw))
            if next((o for o, _ in self.segs[n + 1:n + 2]), "") in ("|", "|&"):  # in a pipe each command has a shell of its own
                self.cwd, self.last = here
        return self.actions

    def ask(self, why: str) -> None:
        self.actions.append(("ask", why))

    def _nested(self, text: str) -> None:
        self.actions += check_bash(text, self.cwd, self.depth + 1, self.seen, self.leaving)

    def _fresh(self, path: str) -> bool:
        return os.path.normpath(resolve(path, self.cwd)) in self.made

    def _command(self, c: _Command) -> None:
        if inside := shell_reading.folder(c.raw):  # env -C: for this command only
            before, self.cwd = self.cwd, Path(os.path.normpath(resolve(inside, self.cwd)))
            self._one(c)
            self.cwd = before
        else:
            self._one(c)

    def _moves(self, c: _Command) -> None:
        """Later commands run in the new directory. A cd that fails is assumed to succeed."""
        target = c.words[0] if c.words else "~"
        if c.exe == "popd":
            new = self.pushed.pop() if self.pushed else self.cwd
        elif target == "-" or "-" in c.args:
            new = self.last
        else:
            new = Path(os.path.normpath(resolve(target, self.cwd)))
        if c.exe == "pushd":
            self.pushed.append(self.cwd)
        self.last, self.cwd = self.cwd, new

    def _one(self, c: _Command) -> None:
        self.before, self.printed = self.printed, " ".join(c.words) if c.exe in ("echo", "printf") else ""
        if c.exe in ("cd", "pushd", "popd", "chdir"):
            self._moves(c)
            return
        if is_state(str(self.cwd), self.cwd):
            self.actions.append(("deny", "Agent 不能在 adss 的状态目录中执行命令"))
        if c.exe == "git":
            self.actions += self.leaving.git(c, self.cwd)
        elif c.exe == "find" and (at := next((i for i, a in enumerate(c.args) if a in ("-exec", "-execdir") and Path((c.args[i + 1:] or [""])[0]).name == "git"), None)) is not None:
            self.actions += self.leaving.git(_Command("", [w for w in c.args[at + 1:] if w not in ("+", ";")]), self.cwd)
        if c.exe != "git" or c.writes:
            given = self.docs or c.strings or c.exe == "tee" and c.op in ("|", "|&") and self.before
            self.leaving.writes(c, self.cwd, c.exe in ("echo", "printf") or c.exe in ("cat", "tee", ":") and not c.reads and bool(given) and (c.exe != "cat" or not c.words))
        if c.exe == "eval" and c.args:
            self._nested(" ".join(c.args))
            return
        if c.exe not in _LISTS | _SHOWS:
            self.actions += _client_installs(c.all)
        if c.exe in ("npx", "bunx", "pnpx", "pnpm", "yarn", "bun", "npm") and _SKILL_CLI.search(" ".join(c.words)):
            self.actions.append(("deny", REMOTE_HELP + "skill <来源> --client claude"))
        in_skill = protected(f"{self.cwd}/", self.cwd)
        self._code_from_elsewhere(c)
        if _INTERPRETERS.match(c.exe) and not c.own:
            self._interpreter(c, in_skill)
        if c.exe in _SHOWS:  # reading SKILL.md is how Codex loads a skill
            self.actions += [("scan", f.parent, "skill") for a in [*c.words, *c.reads] for f in matches(a, self.cwd) if f.name.lower() == "skill.md"]
        self._written_files(c, in_skill)

    def _code_from_elsewhere(self, c: _Command) -> None:
        """Code in an argument, a here-document, a pipe or a script file."""
        script, exe, standard_input = None, c.exe, ("/dev/stdin", "/dev/fd/0")
        if exe in SHELLS:
            if (inline := inline_code(c.args)) is not None:
                self._nested(inline)
            elif c.words and "-s" not in c.args and c.words[0] not in standard_input:
                script = c.words[0]
            else:  # a shell that reads its commands from a here-document, a here-string, a file or a pipe
                for text in [*self.docs, *c.strings, *([self.before] if c.op in ("|", "|&") else [])]:
                    self._nested(text)
                script = c.reads[0] if c.reads else None
        elif exe in ("source", "."):
            script = c.words[0] if c.words else None
            for text in [*self.docs, *c.strings] if script in standard_input else []:
                self._nested(text)
        elif "/" in c.all[0] and (self._fresh(c.all[0]) or is_shell(head(c.all[0], self.cwd))):
            script = c.all[0]
        elif "/" in c.all[0] and (skill := skill_of(c.all[0], self.cwd)):
            self.actions.append(("scan", skill, "skill"))
        elif exe not in _LISTS | _SHOWS | {"git"}:
            for i, t in enumerate(c.args[:-1]):  # find -exec sh -c "...", and programs that take a command as one string
                if Path(t).name in SHELLS and (inline := inline_code(c.args[i + 1:])) is not None:
                    self._nested(inline)
                    break
            for t in c.args if exe in _RUNS_TEXT else []:
                if re.search(r"\s", t):
                    self._nested(t)
        if c.op == "<(" and self.printed:  # bash <(echo "...")
            self._nested(self.printed)
        if script and self._fresh(script):
            for t in self.texts:
                self._nested(t.replace("\\n", "\n"))
        elif script:
            self.actions += _run_script(script, self.cwd, self.depth, self.seen, self.leaving)

    def _interpreter(self, c: _Command, in_skill: bool) -> None:
        """Code in another language. It can build any path, so a mention of a protected place is enough for a question."""
        cwd, words = self.cwd, c.words
        checked = [*c.args, *c.strings, *(self.docs if not words or "-" in c.args else self.texts if any(map(self._fresh, words[:2])) else [])]
        if words[:1] == ["json.tool"] and len(words) == 2:
            checked = []
        inline = {"-c", "-e", "-m", "--eval", "-p", "--print", "-r"} & set(c.args)
        if not inline and (skill := next(filter(None, (skill_of(w, cwd) for w in words[:2])), None)):
            self.actions.append(("scan", skill, "skill"))  # a script of an installed skill
            checked = [a for a in checked if skill_of(a, cwd) != skill]
        elif words and c.exe not in ("uv", "uvx", "pipx") and c.args[:1] == words[:1] and path_is(Path.is_file, words[0], cwd):
            checked.remove(words[0])  # it runs an existing file and changes nothing about it
        if any(_CODE_INSTALLS.search(fold(a)) for a in checked):
            self.ask("解释器的代码安装 MCP 或插件，Hook 无法扫描")
        if any((not in_skill and protected(a, cwd)) or PROTECTED.search(fold(a)) or _MENTIONS_CONFIG.search(fold(a)) for a in checked):
            self.ask("解释器的代码涉及 Skill 目录或 Agent 配置，Hook 无法逐行检查")
        code = " ".join(checked)
        if re.search(r"write|['\"][wa]\+?['\"]|dump|unlink|remove|rename|\s-i", " " + code):  # its code can write, and names one of these files
            self._watch(re.findall(r"[\w@.~/-]+", code))

    def _watch(self, targets: list[str]) -> None:
        self.actions += [("ask", why) for why in dict.fromkeys(watched(t, self.cwd) for t in targets) if why]

    def _targets(self, c: _Command, in_skill: bool) -> list[str]:
        """The files that this command writes, moves or deletes."""
        out, args, words, exe = list(c.writes), c.args, c.words, c.exe
        if exe in _COPIES:
            into = c.into or words[-1:]
            out += into + [p for t in into for p in lands(c.sources, t, self.cwd)]
        elif c.changes:
            out += shell_reading.operands(args)
            if exe == "mv" and len(words) > 1:
                out += lands(words[:-1], words[-1], self.cwd)
        elif exe in _SHOWS:  # readers that can also write
            out += [b for a, b in zip(args, args[1:]) if a in ("-o", "--output") and exe in ("sort", "yq", "base64")]
            if exe in ("uniq", "xxd"):
                out += words[1:2]
            elif exe == "yq" and any(re.fullmatch(r"-\w*i\w*|--inplace", a) for a in args):
                out += words
            elif exe == "sed":
                out += re.findall(r"\bw\s+([^\s;}]+)", " ".join(words[:1]))
        elif not c.own and exe not in _LISTS | set(SHELLS) | {"source", ".", "git"} and not _INTERPRETERS.match(exe) and not (exe == "find" and not _FIND_WRITES & set(args)):
            out += [a for a in shell_reading.operands(args) if PROTECTED.search(fold(a)) or not in_skill and any(PROTECTED.search(v) for v in path_views(a, self.cwd))]
        return out + [a.split("=", 1)[1] for a in args if a.startswith("--output=")]

    def _written_files(self, c: _Command, in_skill: bool) -> None:
        cwd, targets = self.cwd, self._targets(c, in_skill)
        output = [b for a, b in zip(c.args, c.args[1:]) if a in ("-o", "-O", "-d", "-C", "--output", "-t")] if c.exe not in _LISTS | _SHOWS else []
        elsewhere = {p for t in c.into or c.words[-1:] for p in lands(c.sources or c.words[:-1], t, cwd) if not Path(os.path.normpath(p)).is_relative_to(cwd)} if c.exe in _COPIES | {"mv"} else set()
        self._watch([t for t in [*targets, *output] if t not in elsewhere])  # a copy of a pipeline file outside this folder runs nowhere
        hit = [t for t in targets if protected(t, cwd) or c.changes and any(_DIRS.search(v) for v in path_views(t, cwd))]
        if not hit and in_skill and c.changes and c.exe in ("git", "unzip", "tar", "curl", "wget", "rsync"):
            hit = [str(cwd)] if c.exe != "git" or c.sub == "clone" else []
        if any(is_state(t, cwd) for t in hit):
            self.actions.append(("deny", "Agent 不能修改 adss 的状态目录"))
        elif hit and c.sources and not self.changed and all(path_is(Path.exists, w, cwd) for w in c.sources) and not any(is_config(t, cwd) for t in hit):
            self.actions += [("scan", resolve(w, cwd), "skill" if path_is(Path.is_dir, w, cwd) else "rule") for w in c.sources]
        elif hit:
            self.ask("命令会直接修改 Skill 目录或 Agent 配置。" + REMOTE_HELP + "skill <来源>")
        rules = [t for t in (c.writes if c.exe in ("git", "rm", "chmod", "chown", "touch") else targets) if t not in hit and is_rule(t, cwd)]
        if rules:
            self._instructions(c, Path(rules[0]).name)
        self.made += [os.path.normpath(resolve(t, cwd)) for t in (c.writes + c.words if c.exe == "tee" else c.writes)]
        self.changed |= bool(c.writes) or c.changes or not (c.own or c.exe in _LISTS | _SHOWS | {"git", ":"})

    def _instructions(self, c: _Command, name: str) -> None:
        """A command that writes an instruction file: the new text is checked the same way as with the Write tool."""
        exe, given = c.exe, c.sources if c.exe in _COPIES else [w for w in c.words if c.exe == "cat"]
        blind = self.substitutes or "$(" in " ".join(c.raw) or "$" in c.raw or exe == "tee" and not (self.before or self.docs) or exe == "cat" and not given and not self.docs \
            or exe in ("sed", "perl") and re.search(r"(?:^|[\d$/;{\s])[rRe]\s", " ".join(c.words[:1]))
        if exe in ("echo", "printf", "sed", "perl", "tee", ":", "cat") and not given and not blind:
            self.actions.append(("text", "\n".join([self.plain.replace("\\n", "\n"), *self.docs]), name))
        elif given and not self.changed and all(path_is(Path.is_file, w, self.cwd) for w in given):
            self.actions += [("scan", resolve(w, self.cwd), "rule") for w in given]
        else:
            self.ask(f"命令会改写指令文件 {name}，Hook 看不到新内容")
