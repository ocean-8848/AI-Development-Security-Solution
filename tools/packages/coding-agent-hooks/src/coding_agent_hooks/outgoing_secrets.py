"""Secrets in what `git commit` and `git push` are about to send: the added lines of the index, of the files that the same command stages, and of the commits that are on no remote yet.

git is asked for the lines and starts no program of the repository. What it does not answer, or what is too large, goes to a person."""
from __future__ import annotations

import os
import re
import subprocess
import threading
import time
from collections.abc import Iterator
from pathlib import Path

from inspection_runtime.data_types import Finding, Severity, printable
from security_policies.redaction import redact_sensitive
from security_policies.secret_detection import scan_lines
from .agent_files import Deadline, resolve
from .shell_reading import git_parts

SECONDS = 10  # for one commit or push. The whole command has MAX_SECONDS
MOST = 8_000_000  # bytes that are read for one commit or push
# Settings of a repository that start a program or change what a diff looks like. The filters have their own names, see _Git.without_filters
_SETTINGS = {"core.fsmonitor": "false", "core.hooksPath": os.devnull, "core.quotepath": "off", "diff.autoRefreshIndex": "false", "diff.noprefix": "false", "diff.mnemonicPrefix": "false", "log.showSignature": "false", "log.showRoot": "true"}
_DIFF = ("--no-color", "--no-ext-diff", "--no-textconv", "--no-relative", "--ignore-submodules=all", "--submodule=short", "--src-prefix=a/", "--dst-prefix=b/", "-M", "-U0")
_COMMIT_VALUES = {"--message", "--file", "--reuse-message", "--reedit-message", "--author", "--date", "--template", "--fixup", "--squash", "--trailer", "--cleanup", "--pathspec-from-file"}
_PUSH_VALUES = {"-o", "--push-option", "--repo", "--receive-pack", "--exec"}
_MOVES = {"checkout", "switch", "merge", "cherry-pick", "rebase", "reset", "pull"}  # after these HEAD is another commit, so the names in them are looked at too
_FETCHES = {"tar", "bsdtar", "unzip", "7z", "gunzip", "dd", "split", "patch"}  # they write files with a content that is not in the command


class NotRead(Exception):
    """Why something was not checked, in words for a person."""


def _base(options: list[str], cwd: Path) -> Path:
    """The folder that the paths of a git command start from."""
    for flag, value in zip(options, options[1:]):
        cwd = resolve(value, cwd) if flag == "-C" else cwd
    return cwd


class _Git:
    """git in the place where the command runs it, for reading only."""

    def __init__(self, raw: list[str], options: list[str], cwd: Path) -> None:
        before = raw[:next((n for n, w in enumerate(raw) if Path(w).name == "git"), 0)]
        self.env = {k: v for k, v in os.environ.items() if k not in ("GIT_CONFIG_PARAMETERS", "GIT_EXTERNAL_DIFF")}
        for name, value in (w.split("=", 1) for w in before if re.match(r"GIT_(DIR|WORK_TREE|INDEX_FILE)=", w)):
            self.env[name] = str(resolve(value, cwd))
        # No lazy fetch: in a partial clone git would start the program of the remote
        self.env |= {"LC_ALL": "C", "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_PAGER": "cat"}
        self.place, self.until, self.left = ["-C", str(cwd)], time.monotonic() + SECONDS, MOST
        for flag, value in zip(options, options[1:] + [""]):  # not -c, --exec-path and --config-env: they can name a program
            name, _, glued = flag.partition("=")
            if name in ("-C", "--git-dir", "--work-tree"):
                self.place += [name, str(resolve(glued or value, Path()))] if name == "-C" else [f"{name}={resolve(glued or value, Path())}"]
        self.settings = dict(_SETTINGS)

    def run(self, *args: str) -> tuple[int, bytes, str]:
        """(exit code, output, message). Reading stops at the limit for size and the limit for time."""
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
        said: list[bytes] = []
        aside = threading.Thread(target=lambda: said.append(p.stderr.read()), daemon=True)
        late, timer = threading.Event(), threading.Timer(seconds, lambda: (late.set(), p.kill()))
        aside.start(), timer.start()
        try:
            out = p.stdout.read(self.left + 1)
            if len(out) > self.left:
                p.kill()
            p.wait()
            aside.join(1)
        finally:
            timer.cancel()
            p.stdout.close(), p.stderr.close()
        if late.is_set():
            raise NotRead("git 没有在限定时间内读完")
        self.left -= len(out)
        return p.returncode, out, b"".join(said).decode("utf-8", "replace")

    def text(self, *args: str) -> str:
        """The output. A part of it when it is too long: then `left` is below zero, and the caller says so after it has looked at the part."""
        code, out, _ = self.run(*args)
        if code and self.left >= 0:
            raise NotRead(f"git {args[0]} 失败")
        return out.decode("utf-8", "replace")

    def names(self, *args: str) -> list[str]:
        out = self.text(*args)
        if self.left < 0:
            raise NotRead("内容太多")
        return [x for x in out.split("\0") if x]

    def without_filters(self) -> None:
        """A comparison with the files on disk runs the clean filters of the repository. An empty command is none."""
        code, out, _ = self.run("config", "--null", "--name-only", "--get-regexp", r"^filter\.")
        for name in {x.rpartition(".")[0] for x in out.decode("utf-8", "replace").split("\0") if x} if not code else ():
            self.settings |= {f"{name}.clean": "", f"{name}.process": "", f"{name}.required": "false"}

    def commit(self, name: str) -> str:
        code, out, _ = self.run("rev-parse", "--verify", "--quiet", "--end-of-options", f"{name}^{{commit}}")
        return out.decode().split("\n")[-2] if not code and out else ""


def _changes(text: str) -> Iterator[tuple[str, str, list[tuple[int, str]], list[str]]]:
    """(commit, path, added lines with their numbers, removed lines) of each file of a diff, also of a merge, where an added line is one that no parent has.
    The length of each hunk is counted, so a line of a file that looks like a header is none."""
    commit, path, added, removed, new, old, parents = "", "", [], [], 0, [], 1
    n = 0  # the line in the new file
    for line in text.split("\n"):
        if new > 0 or any(x > 0 for x in old):
            mark = line[:parents]
            if mark.startswith("\\"):
                continue
            if "-" in mark:
                removed.append(line[parents:])
                old = [x - (m == "-") for x, m in zip(old, mark)]
                continue
            if mark == "+" * parents:
                added.append((n, line[parents:]))
            old = [x - (m == " ") for x, m in zip(old, mark)]
            new, n = new - 1, n + 1
        elif line.startswith(("\0", "diff --")):
            if added or removed:
                yield commit, path, added, removed
            path, added, removed = "", [], []
            commit = line[1:] if line[0] == "\0" else commit
        elif line.startswith("+++ "):
            path = re.sub(r"^b/", "", line[4:].rstrip("\t").strip('"'))
        elif m := re.match(r"(@@+)((?: -\d+(?:,\d+)?)+) \+(\d+)(?:,(\d+))? @@", line):
            parents, n, new = len(m[1]) - 1, int(m[3]), int(m[4] or 1)
            old = [int(x or 1) for x in re.findall(r"-\d+(?:,(\d+))?", m[2])]
    if added or removed:
        yield commit, path, added, removed


def _found(changes: list[tuple]) -> list[tuple[Finding, str]]:
    """(finding, commit). A key that the same change takes away in another place was there before: moved or indented, not added."""
    out, gone = [], {}
    for commit, path, added, removed in changes:
        for f, value in scan_lines("\n".join(t for _, t in added), path):
            if commit not in gone:
                gone[commit] = {v for c, _, _, lines in changes if c == commit for _, v in scan_lines("\n".join(lines), "")}
            if value not in gone[commit]:
                f.line = added[min(f.line, len(added)) - 1][0]
                out.append((f, commit))
    return out


class Leaving:
    """What the commands of one line stage, and what a commit or a push after them sends."""

    def __init__(self) -> None:
        self.staged: list[tuple[list[str], bool, bool]] = []  # (paths, also new files, also ignored files) of each `git add`
        self.unseen: list[str] = []  # files that the line writes, with a content that nobody can see before it runs
        self.copied: list[str] = []  # files here that the line copies or moves
        self.names: list[str] = []  # what the line checks out or merges
        self.hidden = False  # one of `unseen` is part of the commit
        self.starts = self.other = False  # the line makes this repository; it makes one somewhere

    def writes(self, c, cwd: Path, shown: bool) -> None:
        """A command that is not git. `shown`: the text that it writes is in the line."""
        to = [] if shown else list(c.writes)
        if c.exe in ("curl", "wget"):
            to += [b for a, b in zip(c.args, c.args[1:]) if re.fullmatch(r"-\w*[oO]|--output|--output-document", a) and not (c.exe == "curl" and a.endswith("O"))]
            to += ["."] if any(re.fullmatch(r"-\w*O|--remote-name", a) for a in c.args) and c.exe == "curl" or c.exe == "wget" and not to else []
        elif c.exe in _FETCHES and not (c.exe.endswith("tar") and re.match(r"-?\w*[ct]", c.args[0] if c.args else "")):
            to.append(".")
        elif c.exe in ("cp", "mv", "rsync", "install", "ditto", "scp"):
            near = [w for w in c.words[:-1] if ":" not in w and resolve(w, cwd).resolve().is_relative_to(cwd.resolve())]
            self.copied += [str(resolve(w, cwd)) for w in near]
            to += c.into or c.words[-1:] if len(near) < len(c.words[:-1]) else []
        self.unseen += [os.path.realpath(resolve(t, cwd)) for t in to if t != "-"]

    def git(self, c, cwd: Path, texts: list[str]) -> list[tuple]:
        """The actions for one git command."""
        options, rest = git_parts(c.args)
        if not rest:
            return []
        sub, args = rest[0], rest[1:]
        if sub in ("add", "stage"):
            self._add(c, cwd, options, args)
        elif sub in ("init", "clone", "worktree"):
            self.starts |= sub == "init" and not (_base(options, cwd) / ".git").exists()
            self.other |= sub != "init"
        elif sub in _MOVES:
            self.names += [a for a in args if not a.startswith("-")]
        if sub not in ("commit", "push") or {"--dry-run", "--help", "-h"} & set(args) or sub == "push" and "-n" in args:
            return []
        found, gap, git = [], "", _Git(c.raw, options, cwd)
        try:
            if sub == "commit":
                for t in [*texts, *args]:
                    found += [(f, "") for f, _ in scan_lines(t, "命令中的文字")]
            code, out, said = git.run("rev-parse", "--git-dir", "--show-toplevel")
            if not out:
                if "not a git repository" in said and not self.starts and not self.other:
                    return self._say(sub, found, "")  # git itself refuses
                raise NotRead("仓库还不存在，或者不能确定是哪个目录")
            if self.starts and sub == "commit":
                raise NotRead("这条命令先创建仓库再提交")
            changes = self._commit(git, args, _base(options, cwd), out.decode("utf-8", "replace").split("\n")[1]) if sub == "commit" else self._push(git, args)
            found += _found(changes)
            if git.left < 0:
                raise NotRead(f"内容超过 {MOST // 1_000_000 or 1} MB，只看了前面的部分")
            if sub == "commit" and self.hidden:
                raise NotRead("这条命令先写入文件再提交，运行前看不到写入的内容")
        except (NotRead, OSError, ValueError) as e:
            gap = str(e) if isinstance(e, NotRead) else f"读取失败（{type(e).__name__}）"
        return self._say(sub, found, gap)

    def _add(self, c, cwd: Path, options: list[str], args: list[str]) -> None:
        cut = args.index("--") if "--" in args else len(args)
        flags, paths = [a for a in args[:cut] if a.startswith("-")], [a for a in args[:cut] if not a.startswith("-")] + args[cut + 1:]
        has = lambda letter, *names: any(a in names or re.fullmatch(rf"-[A-Za-z]*{letter}[A-Za-z]*", a) for a in flags)
        if not paths and has("[Au]", "--all", "--update") or "xargs" in c.raw or any(a.startswith("--pathspec-from-file") for a in flags) or any(re.search(r"[$`{~]", p) for p in paths):
            paths = [":/"]  # the whole repository, also where the shell decides which files it is
        paths = [p if p.startswith(":") else os.path.normpath(resolve(p, _base(options, cwd))) for p in paths]  # the commit may run in another folder
        self.staged.append((paths, not has("u", "--update"), has("f", "--force")))

    def _commit(self, git: _Git, args: list[str], cwd: Path, root: str) -> list[tuple]:
        """The index, without the files that are staged again, and the files on disk that become part of the commit."""
        self.hidden, staged, paths, skip = False, list(self.staged), [], False
        for n, a in enumerate(args):
            if skip:
                skip = False
            elif a == "--":
                paths += args[n + 1:]
                break
            elif a.startswith("--"):
                skip = a in _COMMIT_VALUES
                if a == "--all" or a.startswith("--pathspec-from-file"):
                    staged.append(([":/"], False, False))
            elif m := re.fullmatch(r"-([^mFCctSu]*)([mFCctSu]?)(.*)", a, re.S) if a.startswith("-") else None:  # -am TEXT: the last letter takes the next word
                skip = bool(m[2]) and m[2] not in "Su" and not m[3]
                if "a" in m[1]:
                    staged.append(([":/"], False, False))
            else:
                paths.append(a)
        if paths:
            staged.append(([":/"] if any(re.search(r"[$`{~]", p) for p in paths) else paths, False, False))
        changes = list(_changes(git.text("diff", "--cached", *_DIFF)))
        if not staged or git.left < 0:
            return changes
        git.without_filters()
        head, new, again, top = git.commit("HEAD"), [], set(), Path(root).resolve()
        for wanted, fresh, ignored in staged:
            wanted = [w for w in wanted if not w.startswith("/") or (Path(w).parent.resolve() / Path(w).name).is_relative_to(top) or Path(w).resolve() == top]  # the others are of another repository
            if not wanted:
                continue
            again |= set(names := git.names("diff", "--name-only", "-z", "--no-renames", "--no-relative", "--ignore-submodules=all", "--", *wanted))
            if fresh:
                new += git.names("ls-files", "-z", "--full-name", "--others", *([] if ignored else ["--exclude-standard"]), "--", *wanted)
            if not head:
                new += names
        if any(fresh for _, fresh, _ in staged) and (inside := [p for p in self.copied if Path(p).resolve().is_relative_to(root)]):
            new += git.names("ls-files", "-z", "--full-name", "--others", "--", *inside)  # an ignored file that is copied to another name
        changes = [x for x in changes if x[1] not in again]
        if again and head:
            changes += _changes(git.text("diff", *_DIFF, "HEAD", "--", *(f":(top,literal){n}" for n in sorted(again)))) if len(again) < 500 else \
                [x for x in _changes(git.text("diff", *_DIFF, "HEAD")) if x[1] in again]
        for name in dict.fromkeys(new):
            changes += self._file(git, Path(root) / name, name)
        self.hidden = any(self._covers(wanted, fresh, p, cwd, root) for p in self.unseen for wanted, fresh, _ in staged)
        return changes

    def _file(self, git: _Git, p: Path, name: str) -> list[tuple]:
        """A file that git does not know yet, as one that is new."""
        if git.left < 0 or p.is_symlink() or not p.is_file():
            return []
        if time.monotonic() > min(git.until, Deadline.at):
            raise NotRead("没有在限定时间内读完")
        with open(p, "rb") as f:
            body = f.read(git.left + 1)
        git.left -= len(body)
        return [] if b"\0" in body[:8000] else [("", name, list(enumerate(body.decode("utf-8", "replace").split("\n"), 1)), [])]  # git takes the same files for binary

    @staticmethod
    def _covers(wanted: list[str], fresh: bool, p: str, cwd: Path, root: str) -> bool:
        """Whether a file that the line writes is among those that it stages. Without new files it has to be there already."""
        if not Path(p).is_relative_to(os.path.realpath(root)) or not fresh and not os.path.exists(p):
            return False
        near = [os.path.realpath(resolve(w, cwd)) for w in wanted]
        return any(w.startswith(":") or re.search(r"[*?\[]", w) or Path(p).is_relative_to(x) or Path(x).is_relative_to(p) for w, x in zip(wanted, near))

    def _push(self, git: _Git, args: list[str]) -> list[tuple]:
        """The commits that go out and that are on no remote, each one by itself: what a later commit takes out again leaves with the history."""
        words, skip = [], False
        for a in args:
            if skip:
                skip = False
            elif a.startswith("-"):
                skip = a in _PUSH_VALUES
            else:
                words.append(a)
        flags = set(args)
        if {"-d", "--delete"} & flags:
            return []
        specs = words[1:] if "--repo" not in flags else words
        sources = [s.lstrip("+").partition(":")[0] for s in specs]
        if specs and not any(sources) and any(":" in s and s.lstrip("+") != ":" for s in specs):  # only `:branch`, which deletes
            return []
        wanted = ["--branches"] if {"--all", "--branches", "--mirror"} & flags or any("*" in s or s == "" for s in sources) else []
        wanted += ["--tags"] if {"--tags", "--mirror"} & flags else []
        # A name that is no commit is one that the line makes, or a variable: then it is what is checked out
        shas = [git.commit(s) or git.commit("HEAD") for s in sources if s and "*" not in s] or [git.commit("HEAD")]
        shas += [git.commit(x) for x in self.names]
        wanted += sorted({x for x in shas if x})
        if not wanted:
            return []
        return list(_changes(git.text("log", "--format=%x00%h", "-p", "--cc", "--no-notes", *_DIFF, *wanted, "--not", "--remotes", "--")))

    @staticmethod
    def _say(sub: str, found: list[tuple[Finding, str]], gap: str) -> list[tuple]:
        """Rule and place only. The line holds the secret, and this text goes to the model and into the log."""
        out, what = [], "提交" if sub == "commit" else "推送"
        for decision, some in (("deny", [x for x in found if x[0].severity >= Severity.HIGH]), ("ask", [x for x in found if x[0].severity < Severity.HIGH])):
            places = list(dict.fromkeys(f"{f.rule}（{printable(redact_sensitive(f.file)[0], 80)}:{f.line}{f'，提交 {commit}' if commit else ''}）" for f, commit in some))
            if places:
                out.append((decision, f"将要{what}的内容中有疑似密钥（IAM-11）：{'；'.join(places[:5])}{f'，还有 {len(places) - 5} 处' if len(places) > 5 else ''}。"
                                      + ("把它从文件中去掉，改为从密钥管理服务或环境变量读取，再提交" if sub == "commit" else "推送会带上每一次提交，只在新的提交中删除不够。先从这些提交中去掉它，再推送")))
        if gap:
            out.append(("ask", f"没有检查完将要{what}的内容中有没有密钥：{gap}。" + ("把写文件、git init 和 git commit 分成几条命令执行，就能检查" if sub == "commit" else "先由人看过这些提交")))
        return out
