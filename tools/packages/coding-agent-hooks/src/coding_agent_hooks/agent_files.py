"""Which files decide what an agent reads and may do, under every spelling of their path: skills, client settings, instruction files, pipelines and the state of these tools."""
from __future__ import annotations

import fnmatch
import glob
import itertools
import os
import re
import time
import unicodedata
from pathlib import Path

from inspection_runtime.data_types import printable
from security_policies import instruction_files
from security_policies.text_security import normalise

_SKILL = r"\.(?:claude|agents|codex)/skills(?:/|$)"
_CONFIG = r"(?:^|/)\.mcp\.json$|(?:^|/)\.claude\.json$|\.codex/(?:config\.toml|hooks\.json)$|\.claude/settings(?:\.local)?\.json$|" \
          r"\.claude/(?:hooks|plugins)/"  # the code of the guards themselves
# Files that decide what runs without anybody at the keyboard, and files that decide what this hook and the client may do. A change of them is asked for, also when it is right.
_PIPELINE = re.compile(r"(?:^|/)(?:\.gitlab-ci\.ya?ml|\.gitlab/ci/.+|\.github/(?:workflows|actions)/.+|jenkinsfile[\w.-]*|\.circleci/.+|azure-pipelines[\w.-]*\.ya?ml|bitbucket-pipelines\.ya?ml|\.drone\.ya?ml|"
                       r"\.buildkite/.+|\.travis\.ya?ml|\.woodpecker(?:\.ya?ml|/.+)|cloudbuild\.ya?ml|\.tekton/.+|\.pre-commit-config\.ya?ml|lefthook\.ya?ml|\.husky/.+|\.git/hooks/.+|codeowners)$", re.I)
_CONTROLS = re.compile(r"(?:^|/)(?:managed-settings(?:\.d/.+|\.json)|managed-mcp\.json|managed_config\.toml|hooks/(?:hooks|codex)\.json|"
                       r"\.(?:cursor|gemini|codex)/(?:hooks|settings)\.json)$|/library/managed preferences/|/claudecode/|/etc/(?:claude-code|codex)/", re.I)
_STATE = r"(?:^|/)\.adss(?:/|$)"
# Case-insensitive: macOS and Windows file systems are, so .ADSS/lock.json is the same file as .adss/lock.json.
PROTECTED = re.compile("|".join([_SKILL, _CONFIG, _STATE]), re.I)


class TooSlow(Exception):
    pass


class Deadline:
    """A client may let the call run when its hook does not answer in time, so a slow command is refused here."""
    at = float("inf")

    @classmethod
    def check(cls) -> None:
        if time.monotonic() > cls.at:
            raise TooSlow


def fold(text: str) -> str:
    """One spelling for matching: NFKC, no invisible characters, lower case."""
    return unicodedata.normalize("NFKC", normalise(text)).casefold()


def state_dirs() -> list[str]:
    """The adss state directory as configured (ADSS_HOME) and its real path, folded."""
    raw = os.environ.get("ADSS_HOME") or str(Path.home() / ".adss")
    out = {os.path.normpath(raw), os.path.realpath(raw)}
    return [fold(d) for d in out]


# Names worth finding behind a pattern such as .cl*/settings.json. As in a shell, * does not match a leading dot.
_NAMES = (".claude", ".codex", ".agents", ".adss", ".mcp.json", ".claude.json", "settings.json", "settings.local.json", "config.toml", "hooks.json",
          "skills", "hooks", "plugins", "commands", "rules", "agents", "claude.md", "claude.local.md", "agents.md")


def spellings(path: str) -> list[str]:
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


def path_views(path: str, cwd: Path) -> list[str]:
    """Spellings of one path to match: as written, resolved against cwd, and with symbolic links followed."""
    Deadline.check()
    out = []
    for p in spellings(path):
        full = os.path.normpath(resolve(p, cwd))
        try:
            real = os.path.realpath(full)
        except (OSError, ValueError):
            real = full
        out += [fold(v) for v in dict.fromkeys((p, full, real))]
    for var, name in (("CLAUDE_CONFIG_DIR", ".claude"), ("CODEX_HOME", ".codex")):  # the user's settings can lie elsewhere
        if d := os.environ.get(var):
            for base in {fold(os.path.normpath(d)), fold(os.path.realpath(d))}:
                out += [f"/{name}{v[len(base):]}" for v in out if v.startswith(base + "/")]
    return list(dict.fromkeys(out))


def is_state(path: str, cwd: Path) -> bool:
    for v in path_views(path, cwd):
        if re.search(_STATE, v, re.I) or any(v == d or v.startswith(d.rstrip("/") + "/") for d in state_dirs()):
            return True
    return False


def protected(path: str, cwd: Path) -> bool:
    return any(PROTECTED.search(v) for v in path_views(path, cwd)) or is_state(path, cwd)


def is_rule(path: str, cwd: Path) -> bool:
    """An instruction file: every session reads it."""
    return any(instruction_files.kind_of(v) == "rule" for v in path_views(path, cwd))


def is_config(path: str, cwd: Path) -> bool:
    return any(re.search(_CONFIG, v, re.I) for v in path_views(path, cwd))


def is_skill_file(path: str, cwd: Path) -> bool:
    return any(re.search(_SKILL, v, re.I) for v in path_views(path, cwd))


def watched(path: str, cwd: Path) -> str:
    """Why a person has to look at a change of this file, or "". """
    views = path_views(path, cwd)
    if any(_CONTROLS.search(v) for v in views):
        return f"修改控制 Agent 的设置：{printable(Path(path).name, 80)}。它决定 Hook 和权限是否生效。确认没有关闭检查，托管设置应当由管理员通过设备管理下发"
    if any(_PIPELINE.search(v) for v in views):
        return f"修改流水线或提交时自动运行的文件：{printable(Path(path).name, 80)}。合并后它会在没有人看着的时候带着密钥运行。确认新增的步骤、镜像和密钥是你要的"
    return ""


def resolve(p: str, cwd: Path) -> Path:
    """The path that the shell gives to a program, for the variables that agents write in front of one."""
    p = re.sub(r"^\$\{?HOME\}?", lambda _: str(Path.home()), p)
    p = re.sub(r"^\$(?:PWD\b|\{PWD\}|\(pwd\))", lambda _: str(cwd), p)
    if m := re.match(r"\$\(git rev-parse --show-toplevel(?: 2>\s*/dev/null)?\)", p):
        top = next((d for d in (cwd, *cwd.parents) if (d / ".git").exists()), None)
        p = f"{top}{p[m.end():]}" if top else p
    return (cwd / Path(p).expanduser())


def path_is(test, path: str | Path, cwd: Path) -> bool:
    """`test`: Path.is_file, Path.is_dir or Path.exists. A word that cannot be a path, such as a long awk program, is none of them."""
    try:
        return test(resolve(str(path), cwd))
    except (OSError, ValueError):
        return False


def skill_of(path: str, cwd: Path) -> Path | None:
    """The installed skill that a file belongs to."""
    full = Path(os.path.normpath(resolve(path, cwd)))
    for d in [full, *full.parents]:
        if re.search(r"\.(claude|agents|codex)/skills$", str(d.parent), re.I) and path_is(Path.is_dir, d, cwd):
            return d
    return None


def lands(sources: list[str], into: str, cwd: Path) -> list[str]:
    """Paths that a copy or move of these sources creates below an existing directory."""
    d = resolve(into, cwd)
    if not path_is(Path.is_dir, into, cwd) and not into.endswith("/"):
        return []
    out = []
    for s in sources:
        if s.rstrip("/").endswith("/.") or s == "." or s.endswith("/"):  # the content of the directory
            src = resolve(s, cwd)
            out += [str(d / n) for n in (".claude", ".agents", ".codex", ".mcp.json", ".claude.json", "CLAUDE.md", "AGENTS.md") if path_is(Path.exists, src / n, cwd)]
        out.append(str(d / Path(s).name))
    return out


def is_shell(head: bytes) -> bool:
    """A shell script: it says so, or it is text without a #! line, which the shell then runs itself."""
    return bool(re.match(rb"#!.*\b(?:ba|z|da|k)?sh\b", head)) if head.startswith(b"#!") else bool(head) and b"\0" not in head


def head(path: str, cwd: Path) -> bytes:
    p = resolve(path, cwd)
    try:
        if not p.is_file():
            return b""
        with open(p, "rb") as f:
            return f.read(200)
    except (OSError, ValueError):
        return b""


def matches(path: str, cwd: Path) -> list[Path]:
    """Files an argument stands for. A pattern is only expanded in a skill directory, so the search stays small."""
    p = resolve(path, cwd)
    if not re.search(r"[*?\[]", path):
        return [p]
    fixed = re.split(r"[*?\[]", str(p), maxsplit=1)[0]
    if not re.search(_SKILL, fold(fixed)):
        return []
    return [Path(x) for x in itertools.islice(glob.iglob(str(p)), 200)]
