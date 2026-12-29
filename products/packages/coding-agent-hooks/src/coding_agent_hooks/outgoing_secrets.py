"""Secrets in what `git commit` and `git push` are about to send: the added lines of the index, of the files that the same command stages, and of the commits that the remote does not have.

git is asked for the lines and starts no program of the repository. What it does not answer, or what is too large, goes to a person. Refused are the formats of real keys only;
a password, a token of another kind and a line that switches the check off are a question.

The line is read before it runs, and this is no shell. Not seen:
- what a program writes that the line starts (`python3 gen.py && git add -A && git commit`), and what a hook, a filter or a merge driver of the repository changes;
- an alias that starts a shell or that the line itself writes with `git config`, and `git send-pack`;
- a folder that a shell function, a pipe or `&` changes, and what a rebase or a merge in the line itself makes new;
- binary files, also a secret in an archive or a picture. UTF-16 is read when the whole file is new;
- a simple password for a service on the same computer, and in tests and samples a password that is not a random value (security_policies.secret_detection).

Nobody works out here what history, index and files are after `reset`, `--amend`, `merge`, `stash pop`, `restore` and the like. When one of them stands in the line before a commit or a push,
everything that is only on this computer is looked at: branches, tags, the stash, the index and changed files. A finding there is a question, also when the line repairs it: one step at a time it can be checked.
Not seen in such a line: what a remote has already, and what `pull` brings now; a commit on no branch that the line names with a variable; an ignored file that comes in because another branch has another .gitignore.
A repair without git (`rm key.py && git add -A && git commit`) is refused, and passes as a command of its own."""
from __future__ import annotations

import codecs
import os
import re
import shlex
import subprocess
import threading
import time
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from fnmatch import fnmatchcase
from pathlib import Path

from inspection_runtime.data_types import Finding, Severity, printable
from security_policies.redaction import redact_sensitive
from security_policies.secret_detection import IGNORE, scan_lines
from .agent_files import Deadline, lands, path_is, resolve
from .shell_reading import git_parts

SECONDS = 10  # for one commit or push. The whole command has MAX_SECONDS
MOST = 8_000_000  # bytes of text that are read for one commit or push
# Settings of a repository that start a program or change what a diff looks like. The filters have their own names, see _Git.without_filters
_SETTINGS = {"core.fsmonitor": "false", "core.hooksPath": os.devnull, "core.quotepath": "off", "diff.autoRefreshIndex": "false", "diff.noprefix": "false", "diff.mnemonicPrefix": "false", "log.showSignature": "false", "log.showRoot": "true"}
# --text: a file is binary here when its content is, not when a line in .gitattributes or a setting says so
_DIFF = ("--text", "--no-color", "--no-ext-diff", "--no-textconv", "--no-relative", "--ignore-submodules=all", "--submodule=short", "--src-prefix=a/", "--dst-prefix=b/", "-M", "-U0")
_COMMIT_VALUES = {"--message", "--file", "--reuse-message", "--reedit-message", "--author", "--date", "--template", "--fixup", "--squash", "--trailer", "--cleanup", "--pathspec-from-file"}
_PUSH_VALUES = {"-o", "--push-option", "--repo", "--receive-pack", "--exec"}
_FETCHES = {"tar", "bsdtar", "unzip", "7z", "gunzip", "dd", "split", "patch"}  # they write files with a content that is not in the command
# These leave history, index and files as they are, or are read below. Any other command of git may change them
_STAYS = {"add", "stage", "commit", "push", "init", "clone", "status", "diff", "log", "show", "remote", "config", "rev-parse", "ls-files", "ls-tree", "ls-remote", "blame", "grep", "describe", "rev-list", "cat-file", "clean",
          "mv", "submodule", "update-index", "check-ignore", "show-ref", "for-each-ref", "merge-base", "reflog", "shortlog", "diff-tree", "notes", "help", "version"}
# Another word can be an alias. git does not let an alias take the place of its own commands
_KNOWN = _STAYS | {"checkout", "switch", "merge", "cherry-pick", "revert", "rebase", "reset", "pull", "fetch", "branch", "tag", "stash", "restore", "rm", "apply", "am", "worktree", "update-ref", "symbolic-ref", "read-tree"}
_UNSURE = {"SEC-jwt", "SEC-url_password", "SEC-auth_header"}  # often a sample. Not the format of one vendor
_WHERE = {"off": "这一行用注释关闭了密钥检查", "which": "分支写成了变量，运行前不知道会推送哪一个，所以查看了所有没有推送的分支和标签", "perhaps": "不能确定这一行命令会不会带上这个文件", "elsewhere": "它已经在另一个远程仓库中，这次会送到新的地方",
          "part": "内容太多，只看了前面的部分，不能确定它是不是原来就有", "steps": "前面的 git 命令会改变历史、暂存区或文件，运行前不能确定会带上什么，所以查看了所有只在本机的内容"}


class NotRead(Exception):
    """Why something was not checked, in words for a person."""


def _base(options: list[str], cwd: Path) -> Path:
    """The folder that the paths of a git command start from."""
    for flag, value in zip(options, options[1:]):
        cwd = resolve(value, cwd) if flag == "-C" else cwd
    return cwd


def _open(path: str) -> bool:
    """Whether the shell decides at run time which file this is."""
    return bool(re.search(r"[$`{]|^~[^/]", path))


def _braces(path: str) -> list[str]:
    """{app,b}.py as two paths."""
    todo, out = [path], []
    while todo and len(out) < 64:
        p = todo.pop(0)
        if (m := re.search(r"(?<!\$)\{([^{}]*,[^{}]*)\}", p)) and len(todo) < 64:
            todo += [p[:m.start()] + x + p[m.end():] for x in m[1].split(",")]
        else:
            out.append(p)
    return out + todo


def _covers(wanted: Iterable[str], p: str, cwd: Path) -> bool:
    """Whether one of these paths or patterns of git takes in this file."""
    near = [(w, os.path.realpath(resolve(w, cwd))) for w in wanted]
    return any(w.startswith(":") or re.search(r"[*?\[]", w) and fnmatchcase(p, x) or Path(p).is_relative_to(x) or Path(x).is_relative_to(p) for w, x in near)


class _Git:
    """git in the place where the command runs it, for reading only."""

    def __init__(self, raw: list[str], options: list[str], cwd: Path) -> None:
        before = raw[:next((n for n, w in enumerate(raw) if Path(w).name == "git"), 0)]
        self.env = {k: v for k, v in os.environ.items() if k not in ("GIT_CONFIG_PARAMETERS", "GIT_EXTERNAL_DIFF")}
        for name, value in (w.split("=", 1) for w in before if re.match(r"GIT_(DIR|WORK_TREE|INDEX_FILE)=", w)):
            self.env[name] = str(resolve(value, cwd))
        # No lazy fetch: in a partial clone git would start the program of the remote. No replaced objects: a push sends the original
        self.env |= {"LC_ALL": "C", "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_PAGER": "cat"}
        self.place, self.until, self.left = ["-C", str(cwd)], time.monotonic() + SECONDS, MOST
        for flag, value in zip(options, options[1:] + [""]):  # not -c, --exec-path and --config-env: they can name a program
            name, _, glued = flag.partition("=")
            if name == "-C":
                cwd = resolve(value, cwd)
                self.place += ["-C", str(cwd)]
            elif name in ("--git-dir", "--work-tree"):
                self.place.append(f"{name}={resolve(glued or value, cwd)}")
        self.settings = dict(_SETTINGS)

    @contextmanager
    def _started(self, args: tuple[str, ...], said: list[bytes]):
        """git, stopped at the limit for time."""
        seconds = min(self.until, Deadline.at) - time.monotonic()
        if seconds <= 0:
            raise NotRead("git 没有在限定时间内读完")
        first = int(self.env.get("GIT_CONFIG_COUNT") or 0) if (self.env.get("GIT_CONFIG_COUNT") or "0").isdigit() else 0
        pairs = {f"GIT_CONFIG_{k}_{n}": v for n, pair in enumerate(self.settings.items(), first) for k, v in zip(("KEY", "VALUE"), pair)}
        try:
            p = subprocess.Popen(["git", "--no-pager", *self.place, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 env={**self.env, **pairs, "GIT_CONFIG_COUNT": str(first + len(self.settings))})
        except OSError as e:
            raise NotRead(f"git 不能运行（{type(e).__name__}）") from None
        aside = threading.Thread(target=lambda: said.append(p.stderr.read()), daemon=True)
        late, timer = threading.Event(), threading.Timer(seconds, lambda: (late.set(), p.kill()))
        aside.start(), timer.start()
        try:
            yield p
            if self.left < 0:
                p.kill()
            p.wait()
            aside.join(1)
        finally:
            timer.cancel()
            if p.poll() is None:
                p.kill(), p.wait()
            p.stdout.close(), p.stderr.close()
        if late.is_set():
            raise NotRead("git 没有在限定时间内读完")

    def run(self, *args: str) -> tuple[int, bytes, str]:
        """(exit code, output, message). Reading stops at the limit for size and the limit for time."""
        if self.left < 0:
            raise NotRead("内容太多")
        said: list[bytes] = []
        with self._started(args, said) as p:
            out = p.stdout.read(self.left + 1)
            self.left -= len(out)
        return p.returncode, out, b"".join(said).decode("utf-8", "replace")

    def text(self, *args: str) -> str:
        code, out, _ = self.run(*args)
        if self.left < 0:
            raise NotRead("内容太多")
        if code:
            raise NotRead(f"git {args[0]} 失败")
        return out.decode("utf-8", "replace")

    def names(self, *args: str) -> list[str]:
        return [x for x in self.text(*args).split("\0") if x]

    def changes(self, *args: str) -> list[tuple]:
        """The files of a diff or a log. A part of them when it is too long: then `left` is below zero, and the caller says so after it has looked at the part."""
        with self._started(args, []) as p:
            out = list(_changes(_lines(p.stdout), self))
        if p.returncode and self.left >= 0:
            raise NotRead(f"git {args[0]} 失败")
        return out

    def without_filters(self) -> None:
        """A comparison with the files on disk runs the clean filters of the repository. An empty command is none."""
        code, out, _ = self.run("config", "--null", "--name-only", "--get-regexp", r"^filter\.")
        for name in {x.rpartition(".")[0] for x in out.decode("utf-8", "replace").split("\0") if x} if not code else ():
            self.settings |= {f"{name}.clean": "", f"{name}.process": "", f"{name}.required": "false"}

    def commit(self, name: str) -> str:
        code, out, _ = self.run("rev-parse", "--verify", "--quiet", "--end-of-options", f"{name}^{{commit}}")
        return out.decode().split("\n")[-2] if not code and out else ""

    def config(self, pattern: str) -> dict[str, list[str]]:
        code, out, _ = self.run("config", "--null", "--get-regexp", pattern)
        found: dict[str, list[str]] = {}
        for name, _, value in (x.partition("\n") for x in out.decode("utf-8", "replace").split("\0") if x) if not code else ():
            found.setdefault(name, []).append(value)
        return found

    def ignored(self, path: str) -> bool:
        return not self.run("check-ignore", "-q", "--", path)[0]


def _lines(stream) -> Iterator[bytes]:
    """The lines, without the rest of one that is longer than everything that is read."""
    while line := stream.readline(MOST + 1):
        rest = line
        while not rest.endswith(b"\n") and (rest := stream.readline(MOST)):
            pass
        yield line


def _changes(lines: Iterable[bytes], git: _Git | None = None) -> Iterator[tuple[str, str, list[tuple[int, str]], list[str]]]:
    """(commit, path, added lines with their numbers, removed lines) of each file of a diff, also of a merge, where an added line is one that no parent has.
    The length of each hunk is counted, so a line of a file that looks like a header is none. A binary file, by the rule of git, a NUL in its first 8000 bytes, is left out and costs nothing of the limit.
    The old and the new file are judged each by itself: text can take the place of a picture."""
    commit, path, added, removed, new, old, parents = "", "", [], [], 0, [], 1
    n, wide = 0, False  # the line in the new file; UTF-16
    size, binary = [0, 0], [False, False]  # of the new file and of the old one
    for raw in lines:
        inside = new > 0 or any(x > 0 for x in old)
        if inside and not wide and not added and raw[parents:][:2] in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE):
            wide = True
        old_side = inside and b"-" in raw[:parents]
        if inside and not wide and not binary[old_side] and size[old_side] < 8000 and b"\0" in raw[:8000]:
            binary[old_side] = True
            (removed if old_side else added).clear()
            if git:
                git.left += size[old_side]
        if git and not (inside and binary[old_side]):
            git.left -= len(raw)
            if git.left < 0:
                break
        line = ("" if binary[old_side] else raw[parents:].replace(b"\0", b"").decode("utf-8", "replace").removesuffix("\n")) if inside else raw.decode("utf-8", "replace").removesuffix("\n")
        if inside:
            mark = raw[:parents].decode("latin-1")
            size[old_side] += len(raw)
            if mark.startswith("\\"):
                continue
            if old_side:
                old = [x - (m == "-") for x, m in zip(old, mark)]
                if not binary[old_side]:
                    removed.append(line)
                continue
            if mark == "+" * parents and not binary[old_side]:
                added.append((n, line))
            old = [x - (m == " ") for x, m in zip(old, mark)]
            new, n = new - 1, n + 1
        elif line.startswith(("\0", "diff --")):
            if added or removed:
                yield commit, path, added, removed
            path, added, removed, size, binary, wide = "", [], [], [0, 0], [False, False], False
            commit = line[1:] if line[0] == "\0" else commit
        elif line.startswith("+++ "):
            path = re.sub(r"^b/", "", line[4:].rstrip("\t").strip('"'))
        elif m := re.match(r"(@@+)((?: -\d+(?:,\d+)?)+) \+(\d+)(?:,(\d+))? @@", line):
            parents, n, new = len(m[1]) - 1, int(m[3]), int(m[4] or 1)
            old = [int(x or 1) for x in re.findall(r"-\d+(?:,(\d+))?", m[2])]
    if added or removed:
        yield commit, path, added, removed


def _new_file(name: str, body: bytes) -> list[tuple]:
    """A file that git does not know yet, as one that is new. The binary ones are the same as for git, without UTF-16."""
    if body[:2] in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE):
        body = body.replace(b"\0", b"")
    return [] if b"\0" in body[:8000] else [("", name, list(enumerate(body.decode("utf-8", "replace").split("\n"), 1)), [])]


def _found(changes: list[tuple]) -> list[tuple[Finding, str, str]]:
    """(finding, commit, a key of _WHERE or nothing). A key that the same change takes away in another place was there before: moved or indented, not added."""
    out, gone = [], {}
    for commit, path, added, removed in changes:
        body = "\n".join(t for _, t in added)
        hits = [(f, value, "") for f, value in scan_lines(body, path, development=True)]
        if IGNORE.search(body):  # the comment that switches the check off. A person says whether it may
            seen = {(f.rule, f.line) for f, _, _ in hits}
            hits += [(f, value, "off") for f, value in scan_lines(IGNORE.sub("", body), path, development=True) if (f.rule, f.line) not in seen]
        for f, value, why in hits:
            if commit not in gone:
                gone[commit] = {v for c, _, _, lines in changes if c == commit for _, v in scan_lines(IGNORE.sub("", "\n".join(lines)), "")}
            if value not in gone[commit]:
                f.line = added[min(f.line, len(added)) - 1][0]
                out.append((_weigh(f, why), commit, why))
    return out


def _weigh(f: Finding, why: str = "") -> Finding:
    """Only the format of a real key is refused. A refusal that is wrong makes people switch the hook off."""
    if why or f.rule in _UNSURE:
        f.severity = min(f.severity, Severity.MEDIUM)
    return f


class Leaving:
    """What the commands of one line stage, and what a commit or a push after them sends. A command inside another one, such as sh -c '...', goes on with the same object."""

    def __init__(self) -> None:
        self.staged: list[tuple[list[str], bool, bool, bool]] = []  # (paths, also new files, also ignored files, the paths are not known) of each `git add`
        self.rewritten = False  # a git command changes history, index or files in a way that is not followed here
        self.unseen: list[str] = []  # files that the line writes, with a content that nobody can see before it runs
        self.copied: list[tuple[str, str]] = []  # (from, to): files here that the line copies or moves
        self.patches: list[str] = []  # of `git apply` and `git am`
        self.texts: list[str] = []  # what the line writes with echo and here-documents
        self.line = ""  # all of it
        self.notes: list[str] = []  # messages of tags that the line makes
        self.names: list[str] = []  # commits that such a command names. They may be on no branch
        self.trees: list[str] = []  # working trees that the line makes from this repository
        self.unignored = False  # the line rewrites .gitignore
        self.hidden = False  # one of `unseen` is part of the commit
        self.starts = self.other = False  # the line makes this repository; it makes one somewhere

    def writes(self, c, cwd: Path, shown: bool) -> None:
        """A command that is not git. `shown`: the text that it writes is in the line."""
        to = [] if shown else list(c.writes)
        changed = [*(c.writes if ">>" not in c.raw else []), *(c.words if c.exe in ("rm", "mv", "sed", "perl") else [])]
        self.unignored |= any(re.search(r"(^|/)(\.gitignore|info/exclude)$", w) for w in changed)
        if c.exe in ("curl", "wget"):
            to += [b for a, b in zip(c.args, c.args[1:]) if re.fullmatch(r"-\w*[oO]|--output|--output-document", a) and not (c.exe == "curl" and a.endswith("O"))]
            to += ["."] if any(re.fullmatch(r"-\w*O|--remote-name", a) for a in c.args) and c.exe == "curl" or c.exe == "wget" and not to else []
        elif c.exe in _FETCHES and not (c.exe.endswith("tar") and re.match(r"-?\w*[ct]", c.args[0] if c.args else "")):
            into = [b for a, b in zip(c.args, c.args[1:]) if a == ("-C" if c.exe.endswith("tar") else "-d" if c.exe == "unzip" else None)]
            to += into or ["."]
        elif c.exe == "tee" and not shown:
            to += c.words
        elif c.exe in ("cp", "mv", "rsync", "install", "ditto", "scp") or c.exe == "ln" and not any(re.match(r"-\w*s|--symbolic", a) for a in c.args):
            given, into = c.words if c.into else c.words[:-1], (c.into or c.words[-1:] or ["."])[0]
            near = [w for w in given if ":" not in w and resolve(w, cwd).resolve().is_relative_to(cwd.resolve())]
            self.copied += [(str(resolve(w, cwd)), os.path.realpath((lands([w], into, cwd) or [resolve(into, cwd)])[-1])) for w in near]
            to += [into] if len(near) < len(given) else []
        self.unseen += [os.path.realpath(resolve(t, cwd)) for t in to if t != "-"]

    def git(self, c, cwd: Path) -> list[tuple]:
        """The actions for one git command."""
        options, rest = git_parts(c.args)
        if not rest:
            return []
        sub, args = rest[0], rest[1:]
        if sub not in _KNOWN and re.fullmatch(r"[\w-]+", sub):
            git = _Git(c.raw, options, cwd)
            sub, args = self._alias(git, sub, args)
            if any(re.match(r"(-c|--config-env=)?alias\.", o, re.I) for o in options) or sub not in _KNOWN and self._alias(git, sub, []) != (sub, []):
                return [("ask", "看不出这个 git 别名最后执行什么，没有检查它会不会提交或推送密钥。直接写出 git 命令，就能检查")]
        if sub in ("add", "stage", "update-index"):
            self._add(c, cwd, options, args, sub)
        elif sub in ("init", "clone", "worktree"):
            self.starts |= sub == "init" and not (_base(options, cwd) / ".git").exists()
            self.other |= sub != "init"
            if sub == "worktree" and args[:1] == ["add"] and (to := [a for a, b in zip(args[1:], args) if not a.startswith("-") and b not in ("-b", "-B", "--reason")]):
                self.trees.append(os.path.realpath(resolve(to[0], _base(options, cwd))))
        self._follow(sub, args, _base(options, cwd))
        if sub == "tag":
            self.notes += [" ".join(args)]
        if sub not in ("commit", "push") or {"--dry-run", "--help", "-h"} & set(args) or sub == "push" and "-n" in args:
            return []
        found, gap, git = [], "", _Git(c.raw, options, cwd)
        try:
            if sub == "commit":
                found += self._said([*self.texts, *args, *self._message(args, _base(options, cwd))], self.line)
            code, out, said = git.run("rev-parse", "--git-dir", "--show-toplevel")
            if not out:
                if "not a git repository" in said and not self.starts and not self.other:
                    return self._say(sub, found, "")  # git itself refuses
                at = os.path.realpath(_base(options, cwd))
                if sub == "commit" and not self.rewritten and any(Path(at).is_relative_to(t) for t in self.trees) and not any(Path(p).is_relative_to(t) for t in self.trees for p in [*self.unseen, *(b for _, b in self.copied)]):
                    return self._say(sub, found, "")  # a new working tree: a commit that is here already, and what the line writes
                raise NotRead("仓库还不存在，或者不能确定是哪个目录")
            if self.starts and sub == "commit":
                raise NotRead("这条命令先创建仓库再提交")
            root, rewritten = out.decode("utf-8", "replace").split("\n")[1], self.rewritten
            sent = (self._commit if sub == "commit" else self._push)(git, args, _base(options, cwd), root)
            if rewritten and git.left >= 0:
                sent += self._local(git, sub, _base(options, cwd), root)
            unsure = "steps" if rewritten else "part" if git.left < 0 else ""  # after the limit a key that was only moved looks like a new one
            found += [(_weigh(f, unsure), commit, why or unsure) for f, commit, why in sent]
            if git.left < 0:
                raise NotRead(f"内容超过 {MOST // 1_000_000 or 1} MB，只看了前面的部分")
            if self.hidden and (sub == "commit" or rewritten):
                raise NotRead("这条命令先写入文件再提交，运行前看不到写入的内容")
        except (NotRead, OSError, ValueError) as e:
            gap = str(e) if isinstance(e, NotRead) else f"读取失败（{type(e).__name__}）"
        return self._say(sub, found, gap)

    @staticmethod
    def _alias(git: _Git, sub: str, args: list[str]) -> tuple[str, list[str]]:
        try:
            words = shlex.split((git.config(rf"^alias\.{re.escape(sub.lower())}$").get(f"alias.{sub.lower()}") or [""])[-1])
        except (NotRead, ValueError):  # an alias that nobody can read. git says so itself
            words = []
        words = words[1:] if words[:1] == ["!git"] else words
        return (words[0], [*words[1:], *args]) if words else (sub, args)

    @staticmethod
    def _message(args: list[str], cwd: Path) -> list[str]:
        """The text of `commit -F file`."""
        out = []
        for a, b in zip(args, args[1:] + [""]):
            name = b if re.fullmatch(r"-[^-mCctSuF]*F|--file", a) else a.split("=", 1)[1] if a.startswith("--file=") else ""
            if name and name != "-" and path_is(Path.is_file, name, cwd):
                out.append(resolve(name, cwd).read_bytes()[:1_000_000].decode("utf-8", "replace"))
        return out

    @staticmethod
    def _said(texts: list[str], line: str) -> list[tuple[Finding, str, str]]:
        """Text that is in the command itself. In a part that writes no text, such as sed or python -c, a key may stay out of the commit, so there it is a question."""
        found = [(_weigh(f), "", "") for t in dict.fromkeys(texts) for f, _ in scan_lines(t, "命令中的文字", development=True)]
        seen = {(f.rule, f.evidence) for f, _, _ in found}
        for f, _ in scan_lines(line, "命令中的文字", development=True):
            if f.severity >= Severity.HIGH and f.rule not in _UNSURE and (f.rule, f.evidence) not in seen:
                found.append((_weigh(f, "perhaps"), "", "perhaps"))
        return found

    def _follow(self, sub: str, args: list[str], cwd: Path) -> None:
        """Notes whether the command may change history, index or files, and what it names."""
        cut = args.index("--") if "--" in args else len(args)
        flags = [a for a in args[:cut] if a.startswith("-")]
        words = [a for a, before in zip(args[:cut], ["", *args]) if not a.startswith("-") and not (sub == "tag" and re.fullmatch(r"-\w*[mFu]|--(message|file|local-user)", before))]
        if sub == "rm":
            self.unignored |= any(Path(w).name == ".gitignore" for w in [*words, *args[cut + 1:]])
        elif sub in ("apply", "am") and not {"--abort", "--skip", "--quit"} & set(flags):
            self.patches += [str(resolve(w, cwd)) for w in words] or [""]
        if sub in _STAYS:
            return
        self.names += [x.lstrip("^") for a in args[:cut] for x in re.split(r"\.{2,3}|:", a.partition("=")[2] if a.startswith("-") else a) if x]
        has = lambda pattern: any(re.fullmatch(pattern, f) for f in flags)
        # A new branch or tag at HEAD changes nothing. With a second word it stands somewhere else, and with -f, -B, -C or -M an old one moves
        self.rewritten |= not {"checkout": has(r"-\w*b") and len(words) == 1, "switch": has(r"-\w*c|--create") and len(words) == 1,
                               "branch": len(words) < 2 and not has(r"-\w*[fCM]\w*|--force") or has(r"-\w*[dD]\w*|--delete"),
                               "tag": len(words) < 2 and not has(r"-\w*f\w*|--force") or has("-d|--delete"),
                               "stash": words[:1] not in (["pop"], ["apply"], ["branch"]), "rm": not has(r"--cached|-\w*f\w*|--force"),
                               "fetch": not any(":" in w for w in words), "worktree": not has("-B")}.get(sub, False)

    def _add(self, c, cwd: Path, options: list[str], args: list[str], sub: str = "add") -> None:
        cut = args.index("--") if "--" in args else len(args)
        flags, paths = [a for a in args[:cut] if a.startswith("-")], [a for a in args[:cut] if not a.startswith("-")] + args[cut + 1:]
        has = lambda letter, *names: any(a in names or re.fullmatch(rf"-[A-Za-z]*{letter}[A-Za-z]*", a) for a in flags)
        paths, base = [x for p in paths for x in _braces(p)], _base(options, cwd)
        paths = [p if _open(p) else str(resolve(p, base)) if p[:1] == "$" else p for p in (re.sub(r"^\$(?:PWD\b|\{PWD\})", lambda _: str(base), p) for p in paths)]
        vague = "xargs" in c.raw or any(a.startswith("--pathspec-from-file") for a in flags) or any(_open(p) for p in paths)
        if vague or not paths and has("[Au]", "--all", "--update"):
            paths = [":/"]  # the whole repository, also where the shell decides which files it is
        paths = [p if p.startswith(":") else os.path.normpath(resolve(p, base)) for p in paths]  # the commit may run in another folder
        self.staged.append((paths, "--add" in flags if sub == "update-index" else not has("u", "--update"), has("f", "--force"), vague))

    def _commit(self, git: _Git, args: list[str], cwd: Path, root: str) -> list[tuple]:
        """The findings in the commit."""
        staged, paths, skip, amend = list(self.staged), [], False, False
        tracked = ([":/"], False, False, False)
        for n, a in enumerate(args):
            if skip:
                skip = False
            elif a == "--":
                paths += args[n + 1:]
                break
            elif a.startswith("--"):
                skip = a in _COMMIT_VALUES
                amend |= len(a) > 3 and "--amend".startswith(a)
                if a in ("--al", "--all") or len(a) > 4 and ("--patch".startswith(a) or "--interactive".startswith(a)) or a.startswith("--pathspec-from-file"):
                    staged.append(tracked)
            elif m := re.fullmatch(r"-([^mFCctSu]*)([mFCctSu]?)(.*)", a, re.S) if a.startswith("-") else None:  # -am TEXT: the last letter takes the next word
                skip = bool(m[2]) and m[2] not in "Su" and not m[3]
                if re.search(r"[ap]", m[1]):
                    staged.append(tracked)
            else:
                paths += _braces(a)
        if paths:
            staged.append(([":/"] if any(_open(p) for p in paths) else [p if p.startswith(":") else os.path.normpath(resolve(p, cwd)) for p in paths], False, False, False))
        self.rewritten |= amend  # for what comes after it
        return self._content(git, staged, cwd, root)

    def _content(self, git: _Git, staged: list[tuple], cwd: Path, root: str) -> list[tuple]:
        """The index against HEAD, without the files that are staged again, and the files on disk that become part of the commit."""
        self.hidden, perhaps = False, set()
        head = git.commit("HEAD")
        changes = git.changes("diff", "--cached", *_DIFF) + (patched := self._patched(git))
        perhaps |= {x[1] for x in patched}
        if not staged or git.left < 0:
            return self._judge(changes, perhaps)
        git.without_filters()
        new, again, top = [], set(), Path(root).resolve()
        for wanted, fresh, ignored, vague in staged:
            wanted = [w for w in wanted if not w.startswith("/") or (Path(w).parent.resolve() / Path(w).name).is_relative_to(top) or Path(w).resolve() == top]  # the others are of another repository
            if not wanted:
                continue
            again |= set(names := git.names("diff", "--name-only", "-z", "--no-renames", "--no-relative", "--ignore-submodules=all", "--", *wanted))
            if fresh:
                others = git.names("ls-files", "-z", "--full-name", "--others", *([] if ignored else ["--exclude-standard"]), "--", *wanted)
                if self.unignored:  # not the folders: they hold what is installed or built
                    more = [x for x in git.names("ls-files", "-z", "--full-name", "--others", "--ignored", "--exclude-standard", "--directory", "--", *wanted) if not x.endswith("/")]
                    others, perhaps = others + more, perhaps | set(more)
                perhaps |= set(others) if vague else set()
                new += others
            if not head:
                new += names
        force = any(ignored for _, _, ignored, _ in staged)
        joins = lambda p: any(_covers(w, p, cwd) and (fresh or os.path.exists(p)) for w, fresh, _, _ in staged) and Path(p).is_relative_to(top)
        inside = [a for a, b in self.copied if Path(a).resolve().is_relative_to(top) and joins(b) and (force or not git.ignored(b))]
        if inside:
            new += git.names("ls-files", "-z", "--full-name", "--others", "--", *inside)  # an ignored file that is copied to another name
        changes = [x for x in changes if x[1] not in again]
        if again and head:
            changes += git.changes("diff", *_DIFF, "HEAD", "--", *(f":(top,literal){n}" for n in sorted(again))) if len(again) < 500 else \
                [x for x in git.changes("diff", *_DIFF, "HEAD") if x[1] in again]
        for name in dict.fromkeys(new):
            changes += self._file(git, Path(root) / name, name)
        self.hidden = any(joins(p) and (force or not git.ignored(p)) for p in self.unseen)
        return self._judge(changes, perhaps)

    @staticmethod
    def _judge(changes: list[tuple], perhaps: set[str]) -> list[tuple[Finding, str, str]]:
        return [(_weigh(f, "perhaps"), commit, "perhaps") if f.file in perhaps and not why else (f, commit, why) for f, commit, why in _found(changes)]

    def _local(self, git: _Git, sub: str, cwd: Path, root: str) -> list[tuple]:
        """The findings in everything that is only on this computer, for a line that may take any of it along."""
        code, out, _ = git.run("log", "-g", "--format=%H", "refs/stash", "--")  # --all has only the newest entry
        refs, head = ["--all", *(out.decode().split() if not code else []), *{sha for x in dict.fromkeys(self.names) if (sha := git.commit(x))}], git.commit("HEAD")
        # Without a remote the whole history is only here. Then a commit is asked about what HEAD does not have, and only a push about all of it
        known = "--remotes" if sub == "push" or not head or git.text("for-each-ref", "--count=1", "refs/remotes") else "HEAD"
        found = _found(self._log(git, refs, [known]))
        if git.left < 0:  # what was found so far is worth more than the error of the next step
            return found
        git.without_filters()
        for against in ("--cached", "HEAD") if head else ("--cached",):
            found += _found(git.changes("diff", *_DIFF, against)) if git.left >= 0 else []
        return found + (self._content(git, self.staged, cwd, root) if sub == "push" and git.left >= 0 else [])  # `rebase --continue` commits too

    def _patched(self, git: _Git) -> list[tuple]:
        """What `git apply` and `git am` bring. It may not all go into the commit."""
        out = []
        for p in self.patches:
            if not Path(p).is_file():
                raise NotRead("看不到补丁的内容")
            out += [(c, n, [(i, t[1:] if t.startswith("+") else "") for i, t in lines], []) for c, n, lines, _ in self._file(git, Path(p), Path(p).name)]
        return out

    def _file(self, git: _Git, p: Path, name: str) -> list[tuple]:
        if git.left < 0 or p.is_symlink() or not p.is_file():
            return []
        if time.monotonic() > min(git.until, Deadline.at):
            raise NotRead("没有在限定时间内读完")
        with open(p, "rb") as f:
            body = f.read(8000)
            if not _new_file(name, body):
                return []  # a picture does not use up the limit
            body += f.read(git.left + 1)
        git.left -= len(body)
        return _new_file(name, body)

    def _push(self, git: _Git, args: list[str], cwd: Path, root: str) -> list[tuple]:
        """The commits that go out and that the remote does not have, each one by itself: what a later commit takes out again leaves with the history."""
        words, skip, repo = [], False, ""
        for n, a in enumerate(args):
            if skip:
                skip = False
            elif a.startswith("-"):
                skip = a in _PUSH_VALUES
                repo = a.partition("=")[2] or args[n + 1] if a == "--repo" and args[n + 1:] or a.startswith("--repo=") else repo
            else:
                words.append(a)
        flags = set(args)
        if {"-d", "--delete"} & flags:
            return []
        remote, specs = repo or (words[0] if words else ""), words if repo else words[1:]
        settings = git.config(r"^(push\.(default|followtags)|remote\..*|branch\..*\.(remote|pushremote))$")
        remote, known, others = self._remote(git, remote, settings)
        if not specs and not {"--all", "--branches", "--mirror", "--tags"} & flags:
            specs = settings.get(f"remote.{remote}.push", []) or ([":"] if settings.get("push.default", [""])[-1] == "matching" else [])
        sources = [s.lstrip("+").partition(":")[0] for s in specs]
        if specs and not any(sources) and any(":" in s and s.lstrip("+") != ":" for s in specs):  # only `:branch`, which deletes
            return []
        everything = "--mirror" in flags or settings.get(f"remote.{remote}.mirror", [""])[-1] == "true"
        wanted = ["--all"] if everything else ["--branches"] if {"--all", "--branches"} & flags or any("*" in s or s == "" for s in sources) else []  # --all has the stash and the notes too
        wanted += ["--tags"] if "--tags" in flags else []
        # A name that is no commit is one that the line makes: then it is what is checked out
        head = git.commit("HEAD")
        shas = [git.commit(s) or head for s in sources if s and "*" not in s] or [head]
        shas += [git.commit(x) for x in self.names]
        wanted += sorted({x for x in shas if x})
        if not wanted:
            return []
        fresh = self._log(git, wanted, ["--remotes"])
        some = not {"--tags", "--follow-tags"} & flags and settings.get("push.followtags", [""])[-1] != "true" and not everything and not self.rewritten
        found = _found(fresh) + self._tags(git, sources if some else [""])
        if others and git.left >= 0:  # on a remote already, and not on this one: from the private repository to the public one
            had = {x[0] for x in fresh}
            for f, commit, why in _found([x for x in self._log(git, wanted, [f"--remotes={remote}"] if known else []) if x[0] not in had]):
                if f.severity >= Severity.HIGH:
                    found.append((_weigh(f, "elsewhere"), commit, "elsewhere"))
        if any(_open(s) for s in sources if "*" not in s) and git.left >= 0:  # `for b in main t; do git push origin $b`. Mostly it is what is checked out, and that was judged above
            had = {x[0] for x in fresh}
            found += [(_weigh(f, "which"), commit, "which") for f, commit, _ in _found([x for x in self._log(git, ["--branches", "--tags"], ["--remotes"]) if x[0] not in had])]
        return found

    @staticmethod
    def _remote(git: _Git, name: str, settings: dict[str, list[str]]) -> tuple[str, bool, bool]:
        """(name of the target, whether this repository knows branches of it, whether there are branches of another remote)."""
        if not name:
            code, out, _ = git.run("symbolic-ref", "--quiet", "--short", "HEAD")
            branch = out.decode("utf-8", "replace").strip()
            name = next((v[-1] for k in (f"branch.{branch}.pushremote", "remote.pushdefault", f"branch.{branch}.remote") if (v := settings.get(k))), "origin")
        name = next((k[7:-4] for k, v in settings.items() if k.startswith("remote.") and k.endswith(".url") and name in v), name)  # its address in place of its name
        refs = git.text("for-each-ref", "--format=%(refname)", "refs/remotes").split()
        mine = [r for r in refs if r.startswith(f"refs/remotes/{name}/")]
        return name, bool(mine) and not re.search(r"[*?\[]", name), len(refs) > len(mine)

    @staticmethod
    def _log(git: _Git, wanted: list[str], without: list[str]) -> list[tuple]:
        """The changes of these commits, and their messages. The messages come by themselves: one could look like a diff."""
        limit = [*wanted, *(["--not", *without] if without else []), "--"]
        out = git.changes("log", "--format=%x00%h", "-p", "--cc", "--no-notes", *_DIFF, *limit)
        if git.left >= 0:
            for text in git.text("log", "--format=%x00%h%n%B", "-s", "--no-notes", *limit).split("\0")[1:]:
                sha, _, body = text.partition("\n")
                out.append((sha, "提交说明", list(enumerate(body.split("\n"), 1)), []))
        return out

    def _tags(self, git: _Git, sources: list[str]) -> list[tuple]:
        """The messages of the tags that are named, and of those that the line makes."""
        refs = [f"refs/tags/{s.removeprefix('refs/tags/')}" if s else "refs/tags" for s in sources if "*" not in s]
        said = git.text("for-each-ref", "--format=%(contents)", *refs) if refs and git.left >= 0 else ""
        return [(_weigh(f), "", "") for f, _ in scan_lines("\n".join([said, *self.notes]), "标签说明", development=True)]

    @staticmethod
    def _say(sub: str, found: list[tuple[Finding, str, str]], gap: str) -> list[tuple]:
        """Rule and place only. The line holds the secret, and this text goes to the model and into the log."""
        out, what = [], "提交" if sub == "commit" else "推送"
        for why in ("", *_WHERE):
            for decision in ("deny", "ask"):
                some = [x for x in found if x[2] == why and (x[0].severity >= Severity.HIGH) == (decision == "deny")]
                places = list(dict.fromkeys(f"{f.rule}（{printable(redact_sensitive(f.file)[0], 80)}:{f.line}{f'，提交 {commit}' if commit else ''}）" for f, commit, _ in some))
                if not places:
                    continue
                todo = ("把这些步骤分成几条命令逐条执行，就能检查真正的内容" if why == "steps" else "由人确认这些不是真的密码或令牌。是真的，就从文件中去掉，改为从密钥管理服务或环境变量读取" if decision == "ask" else
                        "把它从文件中去掉，改为从密钥管理服务或环境变量读取，再提交。要撤回暂存或文件中的改动，先单独执行那条命令，再提交" if sub == "commit" else
                        "推送会带上每一次提交，只在新的提交中删除不够。先用单独的命令从这些提交中去掉它，再推送")
                out.append((decision, f"将要{what}的内容中有疑似密钥（IAM-11）：{'；'.join(places[:5])}{f'，还有 {len(places) - 5} 处' if len(places) > 5 else ''}。" + (f"{_WHERE[why]}。" if why else "") + todo))
        if gap:
            out.append(("ask", f"没有检查完将要{what}的内容中有没有密钥：{gap}。" + ("把写文件、git init 和 git commit 分成几条命令执行，就能检查" if sub == "commit" else "先由人看过这些提交")))
        return out
