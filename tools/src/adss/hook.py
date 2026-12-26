"""Claude Code and Codex hook. Scans a component before an agent installs, writes or loads it."""
from __future__ import annotations

import fnmatch
import glob
import itertools
import json
import os
import re
import shlex
import sys
import time
import unicodedata
from pathlib import Path

from .llm import option

_SKILL = r"\.(?:claude|agents|codex)/skills(?:/|$)"
_CONFIG = r"(?:^|/)\.mcp\.json$|(?:^|/)\.claude\.json$|\.codex/(?:config\.toml|hooks\.json)$|\.claude/settings(?:\.local)?\.json$|" \
          r"\.claude/(?:hooks|plugins)/"  # the code of the guards themselves
_RULES = r"(?:^|/)(?:CLAUDE(?:\.local)?|AGENTS(?:\.override)?|MEMORY|SOUL)\.md$|\.claude/(?:rules|commands|agents|projects/[^/]+/memory)/"
_STATE = r"(?:^|/)\.adss(?:/|$)"
# Case-insensitive: macOS and Windows file systems are, so .ADSS/lock.json is the same file as .adss/lock.json.
PROTECTED = re.compile("|".join([_SKILL, _CONFIG, _STATE]), re.I)
_MENTIONS_STATE = re.compile(r"(?<![\w-])\.adss(?![\w-])", re.I)  # any mention, also inside interpreter code
_GATE_SELF_APPROVE = re.compile(r"\badss\b[\s\S]{0,120}?(?:\bgate\b[\s\S]{0,80}?\b(?:approve|pin|resume)\b|--accept-risk)", re.I)
_DISABLE_GUARDS = re.compile(r"disableAllHooks|bypassPermissions|dangerously-skip-permissions|approval_policy\W{0,5}never", re.I)
_MENTIONS_CONFIG = re.compile(r"\.claude/settings(?:\.local)?\.json|\.claude\.json|\.mcp\.json|\.codex/(?:config\.toml|hooks\.json)|"
                              r"\.(?:claude|agents|codex)/(?:skills|rules|commands|agents|hooks|plugins)\b|(?<![\w-])(?:claude|agents)\.md\b", re.I)
_SHELLS = ("bash", "sh", "zsh", "dash", "ksh", "fish")
# Programs that run code given as an argument. A command that hands them protected paths is not checked token by
# token: the code can build any path. Same-user hooks cannot stop that in general (see handbook P03, K03 limits).
_INTERPRETERS = re.compile(r"^(?:python[\d.]*|pypy[\d.]*|node|nodejs|deno|bun|perl[\d.]*|ruby|php[\d.]*|lua|osascript|sqlite3|awk|gawk|"
                           r"pwsh|powershell|uv|uvx|pipx)$", re.I)
_MAX_COMMAND = 100_000
_MAX_DEPTH = 4
_MAX_SECONDS = 20  # a client may let the call run when its hook does not answer in time, so a slow command is refused here
_deadline = float("inf")


class _TooSlow(Exception):
    pass


def _tick() -> None:
    if time.monotonic() > _deadline:
        raise _TooSlow
_SEPARATORS = {";", ";;", "&&", "||", "|", "&", "\n", "(", ")", "|&", "<(", ">("}
_OPERATOR = re.compile(r"[<>]\(|&>>|&>|>>|>&|>\||<<<|<<|<>|<&|[<>]|&&|\|\||\|&|;;|[;&|()]")
_REMOTE_HELP = "请改用安全安装命令，它会先隔离扫描，再安装扫描过的副本：adss install "
_ANSI = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v"}


def _ansi_c(body: str) -> str:
    """The text of $'...'."""
    def one(m: re.Match) -> str:
        x = m[1]
        if x[0] in "xuU":
            return chr(min(int(x[1:], 16), 0x10FFFF))
        return chr(int(x, 8) & 0xFF) if x[0] in "01234567" else _ANSI.get(x, x)
    return re.sub(r"\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}|[0-7]{1,3}|.)", one, body, flags=re.S)


def _closing(text: str, i: int) -> int:
    """Index of the ) that ends the $( whose content starts at i, or -1."""
    depth, quote = 1, ""
    while i < len(text):
        c = text[i]
        if c == "\\" and quote != "'":
            i += 1
        elif quote:
            quote = "" if c == quote else quote
        elif c in "'\"":
            quote = c
        elif c in "()":
            depth += 1 if c == "(" else -1
            if not depth:
                return i
        i += 1
    return -1


def _lex(command: str) -> tuple[str, list[str], list[str]]:
    """What the shell itself does before it splits words: (one line of code, here-documents, substitutions inside double quotes).

    Comments end at the end of their line, a newline ends a command, a here-document is data, $'...' is decoded."""
    out: list[str] = []
    docs: list[str] = []
    subs: list[str] = []
    waiting: list[tuple[str, bool]] = []  # here-documents that start after this line
    broken = False  # an open ( or ` : the shell refuses the whole command, so there is nothing more to find
    i, n, inside, word, arith = 0, len(command), False, True, 0  # inside: in double quotes. word: a new word starts here
    while i < n:
        c = command[i]
        if c == "\\":
            if command[i + 1:i + 2] == "\n":
                i += 2
                continue
            out.append(command[i:i + 2])
            i, word = i + 2, False
            continue
        if c == "`" or c == "$" and command[i + 1:i + 2] == "(" and inside and command[i + 2:i + 3] != "(" and not broken:
            start = i + (1 if c == "`" else 2)
            end = command.find("`", start) if c == "`" else _closing(command, start)
            broken = end < 0
            if end >= 0 and inside:
                subs.append(command[start:end].replace("\\`", "`") if c == "`" else command[start:end])
                out.append(re.sub(r"[\"\\`]", "", command[i:end + 1]))
                i = end + 1
                continue
            if c == "`":
                out.append(" ; ")
                i, word = i + 1, True
                continue
        if c == '"':
            inside = not inside
        elif inside:
            pass
        elif c == "'" or c == "$" and command[i + 1:i + 2] == "'":
            m = re.compile(r"'[^']*'" if c == "'" else r"\$'((?:[^'\\]|\\.)*)'", re.S).match(command, i)
            if m:
                out.append(m[0] if c == "'" else shlex.quote(_ansi_c(m[1])))
                i, word = m.end(), False
                continue
        elif c == "#" and word:
            end = command.find("\n", i)
            i = n if end < 0 else end
            continue
        elif command.startswith("((", i) and (word or out[-1:] == ["$"]):
            arith += 1
        elif arith and command.startswith("))", i):
            arith -= 1
        elif not arith and command.startswith("<<", i) and command[i + 2:i + 3] != "<" and command[i - 1:i] != "<":
            if m := re.compile(r"<<(-?)[ \t]*((?:'[^'\n]*'|\"[^\"\n]*\"|\\.|[^\s'\"\\;&|<>()])+)").match(command, i):
                waiting.append((re.sub(r"['\"\\]", "", m[2]), bool(m[1])))
                i = m.end()
                continue
        elif c == "\n":
            i += 1
            for tag, tabs in waiting:
                lines, at, closed = [], i, False
                while at < n and not closed:
                    end = command.find("\n", at)
                    end = n if end < 0 else end
                    line = command[at:end].lstrip("\t") if tabs else command[at:end]
                    at, closed = end + 1, line == tag
                    if not closed:
                        lines.append(line)
                docs.append("\n".join(lines))
                i = min(at, n)
            waiting = []
            out.append(" ; ")
            word = True
            continue
        out.append(c)
        word = not inside and (c.isspace() or c in ";&|()")
        i += 1
    return "".join(out), docs, subs


def _split(code: str) -> list[tuple[str, list[str]]]:
    """[(operator before the command, words)]. shlex joins neighbouring operators, such as ");" or ";>"."""
    lex = shlex.shlex(code, posix=True, punctuation_chars=";&|()<>")
    lex.whitespace_split, lex.commenters = True, ""
    out: list[tuple[str, list[str]]] = [("", [])]
    for tok in lex:
        for t in _OPERATOR.findall(tok) if tok and not tok.strip(";&|()<>") else [tok]:
            if t in _SEPARATORS:
                out.append((t, []))
            else:
                out[-1][1].append(t)
    return [(op, seg) for op, seg in out if seg]


def _segments(command: str) -> list[list[str]]:
    return [seg for _, seg in _split(_lex(command)[0])]


# options of a wrapper that take a value; the other options stand alone
_WRAPPER_VALUES = {"sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T"}, "doas": {"-u", "-C"}, "timeout": {"-s", "-k"}, "gtimeout": {"-s", "-k"}, "nice": {"-n"},
                   "stdbuf": {"-i", "-o", "-e"}, "env": {"-u", "-C"}, "flock": {"-w", "-E"}, "ionice": {"-c", "-n"}, "chrt": set(), "setsid": set(), "xargs": {"-I", "-n", "-P", "-L", "-d", "-s", "-E"}}


_KEYWORDS = {"then", "do", "else", "elif", "if", "while", "until", "{", "}", "!", "coproc"}
_WRAPPERS = {"sudo", "doas", "command", "builtin", "env", "exec", "nohup", "time", "nice", "stdbuf", "xargs", "caffeinate", "timeout", "gtimeout",
             "setsid", "ionice", "chrt", "flock", "unbuffer"}


def _strip(seg: list[str]) -> list[str]:
    while seg and (re.match(r"\w+=", seg[0]) or seg[0] in _KEYWORDS or Path(seg[0]).name in _WRAPPERS):
        wrapper, seg = Path(seg[0]).name, seg[1:]
        while wrapper in _WRAPPER_VALUES and seg and seg[0].startswith("-"):  # sudo -u deploy vercel
            seg = seg[2:] if seg[0] in _WRAPPER_VALUES[wrapper] else seg[1:]
        if wrapper in ("timeout", "gtimeout", "flock", "chrt"):
            seg = seg[1:]  # the duration, the lock file or the priority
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


# Names worth finding behind a pattern such as .cl*/settings.json. As in a shell, * does not match a leading dot.
_NAMES = (".claude", ".codex", ".agents", ".adss", ".mcp.json", ".claude.json", "settings.json", "settings.local.json", "config.toml", "hooks.json",
          "skills", "hooks", "plugins", "commands", "rules", "agents", "claude.md", "claude.local.md", "agents.md")


def _spellings(path: str) -> list[str]:
    """The path, and what braces and wildcards in it can stand for."""
    todo, out = [path], []
    while todo and len(out) < 64:
        p = todo.pop(0)
        m = re.search(r"\{([^{}]*,[^{}]*)\}", p)
        if m and len(todo) < 64:
            todo += [p[:m.start()] + x + p[m.end():] for x in m[1].split(",")]
        else:
            out.append(p)
    more = []
    for p in out:
        if re.search(r"[*?\[]", p) and re.search(r"[A-Za-z]", p) and not re.search(r"[\\()^$|]", p):  # a path, not a regular expression
            parts = [[x] + [n for n in _NAMES if re.search(r"[*?\[]", x) and (x[0] == "." or n[0] != ".") and fnmatch.fnmatchcase(n, x.lower())]
                     for x in p.split("/")]
            more += ["/".join(c) for c in itertools.islice(itertools.product(*parts), 1, 200)]
    return out + more


def _views(path: str, cwd: Path) -> list[str]:
    """Spellings of one path to match: as written, resolved against cwd, and with symbolic links followed."""
    _tick()
    out = []
    for p in _spellings(path):
        full = os.path.normpath(_resolve(p, cwd))
        try:
            real = os.path.realpath(full)
        except (OSError, ValueError):
            real = full
        out += [_fold(v) for v in dict.fromkeys((p, full, real))]
    for var, name in (("CLAUDE_CONFIG_DIR", ".claude"), ("CODEX_HOME", ".codex")):  # the user's settings can lie elsewhere
        if d := os.environ.get(var):
            for base in {_fold(os.path.normpath(d)), _fold(os.path.realpath(d))}:
                out += [f"/{name}{v[len(base):]}" for v in out if v.startswith(base + "/")]
    return list(dict.fromkeys(out))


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


def _is(test: str, path: str | Path, cwd: Path) -> bool:
    """Path.is_file, is_dir or exists. A word that cannot be a path, such as a long awk program, is none of them."""
    try:
        return getattr(_resolve(str(path), cwd), test)()
    except (OSError, ValueError):
        return False


def _inline_code(args: list[str]) -> str | None:
    """The command string of `sh -c CMD`, also with merged short options such as -lc, -ec or -xc."""
    for i, a in enumerate(args):
        if a == "--":
            return None
        if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", a) and not a.startswith("--"):
            rest = [x for x in args[i + 1:] if not x.startswith("-") or x == "-"]
            return rest[0] if rest else ""
    return None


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
_RUNS_TEXT = {"script", "su", "runuser", "watch", "parallel", "tmux", "screen", "ssh", "expect", "at", "batch", "env"}  # run a command given as one string


def _git_command(args: list[str]) -> str:
    """The subcommand. A value of a global option (-C status) is not one."""
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env") else 1
    return args[i] if i < len(args) else ""


def _lands(sources: list[str], into: str, cwd: Path) -> list[str]:
    """Paths that a copy or move of these sources creates below an existing directory."""
    d = _resolve(into, cwd)
    if not _is("is_dir", into, cwd):
        return []
    out = []
    for s in sources:
        if s.rstrip("/").endswith("/.") or s == "." or s.endswith("/"):  # the content of the directory
            src = _resolve(s, cwd)
            out += [str(d / n) for n in (".claude", ".agents", ".codex", ".mcp.json", ".claude.json", "CLAUDE.md", "AGENTS.md") if _is("exists", src / n, cwd)]
        out.append(str(d / Path(s).name))
    return out


def _client(seg: list[str]) -> list[tuple]:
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
                return [("deny", _REMOTE_HELP + f"mcp <名称> --client {name} -- <启动命令>")]
            if a in ("plugin", "plugins") and (b in ("install", "i", "add", "update", "enable") or b == "marketplace" and more[0] != "list"):
                return [("ask", "插件可以携带 Skill、Hook 和 MCP。先用 adss scan <插件目录> --kind plugin 扫描")]
        flags = {a.split("=", 1)[0] for a in rest}
        if flags & {"--mcp-config", "--plugin-dir", "--settings", "--setting-sources"} or name == "codex" and any(
                re.match(r"(?:-c|--config=)?\s*(?:mcp_servers|hooks|notify|features|plugins)\b", a) for a in rest):
            return [("ask", "命令启动另一个 Agent，并指定没有扫描过的插件、MCP 或设置")]
    return []


def _operands(args: list[str]) -> list[str]:
    """Words that can be a path: arguments, the value of --option=value or key=value, and a value glued to a short option."""
    out = []
    for a in args:
        if not a.startswith("-"):
            out.append(a)
        if "=" in a:
            out.append(a.split("=", 1)[1])
        elif re.match(r"-[A-Za-z].", a):
            out.append(a[2:])
    return [a for a in out if a]


def _redirections(seg: list[str]) -> tuple[list[str], list[str], list[str], list[str]]:
    """(words without redirections, files written, files read, here-strings)."""
    words, writes, reads, strings = [], [], [], []
    i = 0
    while i < len(seg):
        t = seg[i]
        if t and not t.strip("<>&|"):
            to = seg[i + 1] if i + 1 < len(seg) else ""
            if t == "<<<":
                strings.append(to)
            elif ">" in t and not (t == ">&" and re.fullmatch(r"\d+|-", to)):
                writes.append(to)
            elif t == "<":
                reads.append(to)
            if words and words[-1].isdigit():
                words.pop()  # the 2 of 2>file
            i += 2
            continue
        words.append(t)
        i += 1
    return words, writes, reads, strings


def _skill_of(path: str, cwd: Path) -> Path | None:
    """The installed skill that a file belongs to."""
    full = Path(os.path.normpath(_resolve(path, cwd)))
    for d in [full, *full.parents]:
        if re.search(r"\.(claude|agents|codex)/skills$", str(d.parent), re.I) and _is("is_dir", d, cwd):
            return d
    return None


def _run_script(path: str, cwd: Path, depth: int, seen: frozenset) -> list[tuple]:
    """A shell script is a command too. The text can come from anywhere, so nothing in it is refused outright: a person looks."""
    p = Path(os.path.normpath(_resolve(path, cwd)))
    if skill := _skill_of(path, cwd):
        return [("scan", skill, "skill")]
    try:
        if p in seen or depth > _MAX_DEPTH or not p.is_file():
            return []
        if p.stat().st_size > _MAX_COMMAND:
            return [("ask", "脚本过长，无法检查")]
        text = p.read_text("utf-8", "replace")
    except (OSError, ValueError):
        return []
    found = check_bash(text, cwd, depth + 1, seen | {p})
    return [("ask", f"要运行的脚本 {p.name} 中有：{a[1]}") if a[0] in ("deny", "ask") else a for a in found]


def check_bash(command: str, cwd: Path, depth: int = 0, seen: frozenset = frozenset()) -> list[tuple]:
    """Return actions: ('deny', reason) | ('ask', reason) | ('scan', path, component) | ('text', text for a rules file, name).

    Default deny for what cannot be read: too long, too deeply nested, or not parseable while it names a protected place.
    """
    actions: list[tuple] = []
    if len(command) > _MAX_COMMAND or depth > _MAX_DEPTH and not seen:
        return [("deny", "命令过长或嵌套过深，无法检查")]
    code, docs, subs = _lex(command)
    try:
        segs = _split(code)
    except ValueError:
        segs = None
    # Checks on the whole text first, so quoting, interpreters and nesting cannot hide them. Once as written, once without quotes.
    plain = " ".join(w for _, s in segs or [] for w in s)
    folded = _fold(command + "\n" + plain)
    if _MENTIONS_STATE.search(folded) or any(d in folded for d in _state_dirs()):
        actions.append(("deny", "Agent 不能读写 adss 的状态目录"))
    if _GATE_SELF_APPROVE.search(folded):
        actions.append(("deny", "这个操作只能由用户本人在自己的终端中执行"))
    if _DISABLE_GUARDS.search(folded):
        actions.append(("ask", "命令包含关闭 Hook 或权限确认的配置"))
    if segs is None:
        if PROTECTED.search(folded) or re.search(r"\.claude|\.codex|\.agents|\.mcp\.json|\b(claude|codex)\b[\s\S]{0,80}\b(mcp|plugin)\b", folded):
            actions.append(("ask", "无法解析命令，且命令涉及 Agent 配置或 Skill 目录"))
        return actions
    for text in subs:
        actions += check_bash(text, cwd, depth + 1, seen)
    changed = False  # an earlier command of this line may have changed files, so a scan now does not hold later
    printed = ""
    made: list[str] = []  # files this command line writes; their text is in it
    texts = [*docs, *(" ".join(w for w in s[1:] if not w.startswith("-")) for _, s in segs if s[0] in ("echo", "printf"))]
    fresh = lambda path: any(os.path.normpath(_resolve(path, cwd)) == m for m in made)

    def own_text() -> list[tuple]:
        return [x for t in texts for x in check_bash(t.replace("\\n", "\n"), cwd, depth + 1, seen)]
    for op, raw in segs:
        _tick()
        if any(re.match(r"(CLAUDE_CONFIG_DIR|CODEX_HOME|ADSS_HOME)=", w) for w in raw):
            actions.append(("ask", "命令改变 Agent 或 adss 的配置目录，Hook 会因此失效"))
        s, writes, reads, strings = _redirections(_strip(raw))
        s = _strip(s)
        if not s:
            s = [":"]
        elif " " in s[0] and any(Path(w).name == "env" for w in raw):  # env -S "program argument"
            s = [*s[0].split(), *s[1:]]
        exe, args = Path(s[0]).name, s[1:]
        words = [a for a in args if not a.startswith("-")]
        before, printed = printed, " ".join(words) if exe in ("echo", "printf") else ""
        if exe in ("cd", "pushd", "chdir"):
            # Later segments run in the new directory. A failed cd is assumed to succeed: that errs on the safe side.
            target = words[0] if words else "~"
            if target != "-":
                cwd = Path(os.path.normpath(_resolve(target, cwd)))
            continue
        if _is_state(str(cwd), cwd):
            actions.append(("deny", "Agent 不能在 adss 的状态目录中执行命令"))
        if exe == "eval" and args:
            actions += check_bash(" ".join(args), cwd, depth + 1, seen)
            continue
        if exe not in _LISTS | _SHOWS:
            actions += _client(s)
        in_skill = _protected(str(cwd) + "/", cwd)
        # ---- code that runs from another place
        script = None
        if exe in _SHELLS:
            if (inline := _inline_code(args)) is not None:
                actions += check_bash(inline, cwd, depth + 1, seen)
            elif words and "-s" not in args and words[0] not in ("/dev/stdin", "/dev/fd/0"):
                script = words[0]
            else:  # a shell that reads its commands from a here-document, a here-string, a file or a pipe
                for text in [*docs, *strings, *([before] if op in ("|", "|&") else [])]:
                    actions += check_bash(text, cwd, depth + 1, seen)
                script = reads[0] if reads else None
        elif exe in ("source", "."):
            script = words[0] if words else None
            for text in [*docs, *strings] if script in ("/dev/stdin", "/dev/fd/0") else []:
                actions += check_bash(text, cwd, depth + 1, seen)
        elif "/" in s[0] and fresh(s[0]):
            script = s[0]
        elif "/" in s[0] and _is_shell(_head(s[0], cwd)):
            script = s[0]
        elif "/" in s[0] and (skill := _skill_of(s[0], cwd)):
            actions.append(("scan", skill, "skill"))
        elif exe not in _LISTS | _SHOWS | {"git"}:
            for i, t in enumerate(args[:-1]):  # find -exec sh -c "...", and programs that take a command as one string
                if Path(t).name in _SHELLS and (inline := _inline_code(args[i + 1:])) is not None:
                    actions += check_bash(inline, cwd, depth + 1, seen)
                    break
            for t in args if exe in _RUNS_TEXT else []:
                if re.search(r"\s", t):
                    actions += check_bash(t, cwd, depth + 1, seen)
        if op == "<(" and printed:  # bash <(echo "...")
            actions += check_bash(printed, cwd, depth + 1, seen)
        if script:
            actions += own_text() if fresh(script) else _run_script(script, cwd, depth, seen)
        adss = exe == "adss" or exe in ("uv", "uvx", "pipx") and "adss" in words[:3]
        if _INTERPRETERS.match(exe) and not adss:
            checked = [*args, *strings, *(docs if not words or "-" in args else texts if any(map(fresh, words[:2])) else [])]
            if words[:1] == ["json.tool"] and len(words) == 2:
                checked = []
            if not {"-c", "-e", "-m", "--eval", "-p", "--print", "-r"} & set(args) and (skill := next(filter(None, (_skill_of(w, cwd) for w in words[:2])), None)):
                actions.append(("scan", skill, "skill"))  # a script of an installed skill
                checked = [a for a in checked if _skill_of(a, cwd) != skill]
            elif words and exe not in ("uv", "uvx", "pipx") and args[:1] == words[:1] and _is("is_file", words[0], cwd):
                checked.remove(words[0])  # it runs an existing file and changes nothing about it
            if any(_CODE_INSTALLS.search(_fold(a)) for a in checked):
                actions.append(("ask", "解释器的代码安装 MCP 或插件，Hook 无法扫描"))
            if any((not in_skill and _protected(a, cwd)) or PROTECTED.search(_fold(a)) or _MENTIONS_CONFIG.search(_fold(a)) for a in checked):
                actions.append(("ask", "解释器的代码涉及 Skill 目录或 Agent 配置，Hook 无法逐行检查"))
        if exe in ("npx", "bunx", "pnpx", "pnpm", "yarn", "bun", "npm") and _SKILL_CLI.search(" ".join(words)):
            actions.append(("deny", _REMOTE_HELP + "skill <来源> --client claude"))
        # Reading SKILL.md is how Codex loads a skill.
        if exe in _SHOWS:
            for a in [*words, *reads]:
                for f in _matches(a, cwd):
                    if f.name.lower() == "skill.md":
                        actions.append(("scan", f.parent, "skill"))
        # ---- files this command changes
        sub = _git_command(args) if exe == "git" else ""
        edits = exe in ("sed", "perl") and any(re.match(r"-[A-Za-z]*i|--in-place", a) for a in args)
        targets = list(writes)
        known = exe in _WRITERS and not (exe in ("sed", "perl") and not edits) and not (exe == "git" and sub in _GIT_READS)
        if exe in _COPIES:
            into = [v for a, b in zip(args, args[1:] + [""]) for v in ([b] if a in ("-t", "--target-directory") else [a.split("=", 1)[1]] if a.startswith("--target-directory=") else
                                                                    [a[2:]] if re.match(r"-t.", a) else [])]
            targets += into or words[-1:]
            sources = words if into else words[:-1]
            targets += [p for t in into or words[-1:] for p in _lands(sources, t, cwd)]
        elif known:
            targets += _operands(args)
            if exe == "mv" and len(words) > 1:
                targets += _lands(words[:-1], words[-1], cwd)
        elif exe in _SHOWS:  # readers that can also write
            targets += [b for a, b in zip(args, args[1:]) if a in ("-o", "--output") and exe in ("sort", "yq", "base64")]
            targets += words[1:2] if exe in ("uniq", "xxd") else words if exe == "yq" and {"-i", "--inplace"} & set(args) else []
            targets += re.findall(r"\bw\s+([^\s;}]+)", " ".join(words[:1])) if exe == "sed" else []
        elif not adss and exe not in _LISTS | _SHOWS | set(_SHELLS) | {"source", ".", "git"} and not _INTERPRETERS.match(exe) and not (
                exe == "find" and not any(a in ("-exec", "-execdir", "-delete", "-ok", "-fprint", "-fprintf", "-fls") for a in args)):
            targets += [a for a in _operands(args) if PROTECTED.search(_fold(a)) or not in_skill and any(PROTECTED.search(v) for v in _views(a, cwd))]
        targets += [a.split("=", 1)[1] for a in args if a.startswith("--output=")]
        hit = [t for t in targets if _protected(t, cwd) or known and any(_DIRS.search(v) for v in _views(t, cwd))]
        if not hit and in_skill and exe in ("git", "unzip", "tar", "curl", "wget", "rsync") and known:
            hit = [str(cwd)] if exe != "git" or sub == "clone" else []
        sources = sources if exe in _COPIES else []
        ready = bool(sources) and all(_is("exists", w, cwd) for w in sources)
        if any(_is_state(t, cwd) for t in hit):
            actions.append(("deny", "Agent 不能修改 adss 的状态目录"))
        elif hit and ready and not changed and not any(re.search(_CONFIG, v, re.I) for t in hit for v in _views(t, cwd)):
            actions += [("scan", _resolve(w, cwd), "skill" if _is("is_dir", w, cwd) else "rule") for w in sources]
        elif hit:
            actions.append(("ask", "命令会直接修改 Skill 目录或 Agent 配置。" + _REMOTE_HELP + "skill <来源>"))
        # Instruction files: the new text is checked the same way as with the Write tool
        rules = [t for t in (writes if exe in ("git", "rm", "chmod", "chown", "touch") else targets) if t not in hit and any(re.search(_RULES, v, re.I) for v in _views(t, cwd))]
        if rules:
            given = sources if exe in _COPIES else [w for w in words if exe == "cat"]
            blind = bool(subs) or "$(" in " ".join(raw) or "$" in raw or exe == "tee" and not (before or docs) or exe == "cat" and not given and not docs \
                or exe in ("sed", "perl") and re.search(r"(?:^|[\d$/;{\s])[rRe]\s", " ".join(words[:1]))
            if exe in ("echo", "printf", "sed", "perl", "tee", ":", "cat") and not given and not blind:
                actions.append(("text", "\n".join([plain.replace("\\n", "\n"), *docs]), Path(rules[0]).name))
            elif given and not changed and all(_is("is_file", w, cwd) for w in given):
                actions += [("scan", _resolve(w, cwd), "rule") for w in given]
            else:
                actions.append(("ask", f"命令会改写指令文件 {Path(rules[0]).name}，Hook 看不到新内容"))
        made += [os.path.normpath(_resolve(t, cwd)) for t in (writes + words if exe == "tee" else writes)]
        changed |= bool(writes) or known or not (adss or exe in _LISTS | _SHOWS | {"git", ":"})
    return actions


def _is_shell(head: bytes) -> bool:
    """A shell script: it says so, or it is text without a #! line, which the shell then runs itself."""
    return bool(re.match(rb"#!.*\b(?:ba|z|da|k)?sh\b", head)) if head.startswith(b"#!") else bool(head) and b"\0" not in head


def _head(path: str, cwd: Path) -> bytes:
    p = _resolve(path, cwd)
    try:
        if not p.is_file():
            return b""
        with open(p, "rb") as f:
            return f.read(200)
    except (OSError, ValueError):
        return b""


def _matches(path: str, cwd: Path) -> list[Path]:
    """Files an argument stands for. A pattern is only expanded in a skill directory, so the search stays small."""
    p = _resolve(path, cwd)
    if not re.search(r"[*?\[]", path):
        return [p]
    fixed = re.split(r"[*?\[]", str(p), maxsplit=1)[0]
    if not re.search(_SKILL, _fold(fixed)):
        return []
    return [Path(x) for x in itertools.islice(glob.iglob(str(p)), 200)]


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
    from .scan import _front_matter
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
                        if str(_front_matter(f.read(20_000).decode("utf-8", "replace")).get("name", "")) == short:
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


def decide(event: dict, llm: str = "on") -> tuple[str, str] | None:
    """Return (allow|ask|deny, reason), or None when the event is out of scope."""
    tool, inp, cwd = event.get("tool_name", ""), event.get("tool_input") or {}, Path(event.get("cwd") or ".")
    reports, actions = [], []
    if tool == "Bash":
        global _deadline
        _deadline = time.monotonic() + _MAX_SECONDS
        try:
            actions = check_bash(str(inp.get("command", "")), cwd)
        except _TooSlow:
            return "deny", "命令过于复杂，没有在限定时间内检查完"
        finally:
            _deadline = float("inf")
    elif tool == "Skill":
        actions = [("scan", p, "rule" if p.is_file() else "skill" if (p / "SKILL.md").is_file() else "plugin")
                   for p in find_skills(str(inp.get("skill") or inp.get("command") or "").lstrip("/"), cwd)]
    if tool == "Bash" and "*** Begin Patch" in str(inp.get("command", "")):
        tool = "apply_patch"  # Codex also takes a patch through the shell
    if tool in ("Write", "Edit", "MultiEdit", "apply_patch"):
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
                if tool in ("Edit", "MultiEdit") and (pair := _edited(inp, full)):  # a sentence put together from several edits
                    old, new = (scan_snippet(t, kind, Path(full).name, "off") for t in pair)
                    new.findings = [f for f in new.findings if f.rule not in {x.rule for x in old.findings}]
                    new.gaps = []
                    reports.append(new)
    if not actions and not reports:
        return None
    from .install import lock_load
    from .models import Verdict
    from .scan import scan_path
    approved = {v["digest"] for v in lock_load().values()}
    result, reasons = "allow", []
    rank = {"allow": 0, "ask": 1, "deny": 2}
    for a in actions:
        if a[0] == "text":
            from .scan import scan_snippet
            reports.append(scan_snippet(a[1], "rule", a[2], llm))
        elif a[0] != "scan":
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
