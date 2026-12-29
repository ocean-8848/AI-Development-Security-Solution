"""What a command means in this folder: the target of a Makefile, a script of package.json, an alias or an address in the settings of git, a remote of rclone.

A gateway sees only the text of a call, so `make release` says nothing there. The hook and the command line run where the files are. The files are read and never run.
What is read: the target or the script, what it calls in the same file, and a script file that one of them starts. What such a file starts in turn is not read.
"""
from __future__ import annotations

import configparser
import json
import os
import re
import subprocess
from pathlib import Path

from .tool_call_intent import ACTIONS, Intent, Norms, Scripts, clean, commands_in, finding, linked, of_call, of_file, repository_of, rclone_place, shown

MAX = 500_000
MAKEFILES = ("GNUmakefile", "makefile", "Makefile", "justfile")
_FOLDER = re.compile(r"(?:^|[\s;&|(])(?:cd|pushd)\s+(?P<a>[^\s;&|]+)|\s(?:-C|--directory|--prefix|--cwd|--dir)[\s=]+(?P<b>[^\s;&|]+)")
_SCRIPT = re.compile(r"[\w@.~/-]+\.(?:sh|bash|zsh|py|[cm]?[jt]s|rb|php|pl|go)\b")
_AT_INSTALL = ("preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare")
_OWN = {"install", "i", "ci", "add", "publish", "pack"}  # commands of npm that start scripts by themselves
_NPM = _OWN | {"audit", "config", "create", "dedupe", "explain", "exec", "fund", "help", "info", "init", "link", "list", "login", "ls", "outdated", "owner", "pkg", "prune", "rebuild", "remove", "rm", "root", "search",
               "uninstall", "unlink", "update", "up", "upgrade", "version", "view", "whoami", "why", "dlx", "store", "cache", "workspaces", "workspace", "import", "node", "x", "pm", "-v", "set", "get", "doctor"}


class Repository:
    def __init__(self, folder: Path, command: str = ""):
        top = folder.resolve()
        self.top = next((p for p in (top, *top.parents) if (p / ".git").exists()), top)
        self.folder = top
        if m := _FOLDER.search(command):
            inner = (top / Path((m["a"] or m["b"]).strip("\"'"))).resolve()
            self.folder = inner if inner.is_dir() and inner.is_relative_to(self.top) else top
        self.command = command
        self.texts = [command]  # where the path of a script can stand
        self._git: dict[str, list[str]] | None = None

    def read(self, path: Path) -> str | None:
        """A regular file of this repository, not too long. A link that leads out of it is not followed."""
        try:
            p = path.resolve()
            return p.read_text("utf-8", "replace") if p.is_relative_to(self.top) and p.is_file() and p.stat().st_size <= MAX else None
        except (OSError, ValueError):
            return None

    # ---------- each kind of name ----------

    def make(self, target: str) -> list[Intent] | None:
        text = next((t for n in MAKEFILES if (t := self.read(self.folder / n)) is not None), None)
        if text is None:
            return None
        text = text.replace("\\\n", " ")
        values = {"MAKE": "make", "CC": "cc", "CXX": "c++", "AR": "ar", "RM": "rm -f"} | {m[1]: m[2].split(" #")[0].strip() for m in re.finditer(r"(?m)^(?:export\s+)?([\w.-]+)[ \t]*(?::|\?|::)?=[ \t]*(.*)$", text)}
        for a, b in re.findall(r"(?:^|\s)(\w+)=(\S+)", self.command):  # make release WHERE=…
            values[a] = b
        for _ in range(4):
            filled = re.sub(r"\$[({]([\w.-]+)[)}]", lambda m: values.get(m[1], m[0]), text)
            if filled == text or len(filled) > MAX:
                break
            text = filled
        recipes: dict[str, tuple[list[str], list[str]]] = {}
        now: list[str] = []
        for line in text.splitlines():
            if (m := re.match(r"([\w./%-]+(?:[ \t]+[\w./%-]+)*)[ \t]*:(?![:=])([^;=]*)(?:;(.*))?$", line)) and not line[:1].isspace():
                now = m[1].split()
                for t in now:
                    deps, steps = recipes.setdefault(t, ([], []))
                    deps += m[2].split("#")[0].split()
                    steps += [m[3]] if m[3] else []
            elif line[:1].isspace() and line.strip():
                for t in now:
                    recipes[t][1].append(re.sub(r"^\s*[@+-]*", "", line).replace("$$", "$"))
            elif line.strip() and not line.startswith("#"):
                now = []
        target = target or next((t for t in recipes if not t.startswith(".")), "")
        if target not in recipes:
            return None
        deps, steps = recipes[target]
        self.texts += steps
        name = clean(f"make:{target}")
        out = linked(name, "\n".join(steps)) + [Intent("calls", clean(f"make:{d}"), "prepare", name) for d in deps if d in recipes and d != target]
        return out + [Intent("unread", "", "prepare", name)] * any(re.match(r"\$[({]", s) for s in steps)  # the command itself is put in later. The other lines still count

    def npm(self, script: str) -> list[Intent] | None:
        try:
            scripts = json.loads(self.read(self.folder / "package.json") or "").get("scripts") or {}
            scripts = {k: v for k, v in scripts.items() if isinstance(v, str)}
        except (ValueError, AttributeError):
            return [] if script in _NPM else None
        names = [*_AT_INSTALL, *(["prepack", "prepublishOnly", "postpack", "postpublish"] if script in ("publish", "pack") else [])] if script in _OWN else [f"pre{script}", f"post{script}"]
        asset, out = clean(f"package.json:{script}"), []
        if script in scripts and script not in _OWN:
            self.texts.append(scripts[script])
            out = linked(asset, scripts[script])
        elif script not in _NPM:
            return None
        return out + [Intent("calls", clean(f"package.json:{n}"), "prepare", asset) for n in names if n in scripts]

    def git(self) -> dict[str, list[str]]:
        """The settings for remotes and aliases, those of this person too. Reading them starts nothing."""
        if self._git is None:
            self._git = {}
            try:
                r = subprocess.run(["git", "-C", str(self.folder), "config", "--null", "--get-regexp", r"^(remote\..*\.(url|pushurl)|remote\.pushdefault|branch\..*\.(pushremote|remote)|alias\..*|url\..*)$"],
                                   capture_output=True, text=True, errors="replace", timeout=10)
                for one in r.stdout.split("\0"):
                    key, _, value = one.partition("\n")
                    self._git.setdefault(key, []).append(value)
            except (OSError, subprocess.SubprocessError):
                pass
        return self._git

    def remote(self, name: str) -> list[Intent] | None:
        """Every place that a push to this remote goes to: `pushurl` counts before `url`, then the rules that put one address in the place of another."""
        have, asset = self.git(), clean(f"remote:{name}")
        if name == "origin" and not re.search(r"\bpush\b[^;&|\n]*\sorigin\b", self.command):  # a push that names no remote
            name = next((v[-1] for k in (f"branch.{self._branch()}.pushRemote", "remote.pushDefault", f"branch.{self._branch()}.remote") for n, v in have.items() if n.lower() == k.lower()), name)
        value = lambda key: have.get(f"remote.{name}.{key}", [])
        out = []
        for url in value("pushurl") or value("url"):
            rules = [(old, k[4:].rsplit(".", 1)[0], k.lower().endswith(".pushinsteadof")) for k, v in have.items() if k.startswith("url.") for old in v if url.startswith(old)]
            rules = [r for r in rules if r[2] and not value("pushurl")] or [r for r in rules if not r[2]]
            if rules:
                old, new, _ = max(rules, key=lambda r: len(r[0]))
                url = new + url[len(old):]
            if re.match(r"[./~]|file:", url):
                continue  # a folder on this machine
            out.append(Intent("push", repository_of(url), "prepare", asset))
        return out if value("pushurl") or value("url") else None

    def _branch(self) -> str:
        r = subprocess.run(["git", "-C", str(self.folder), "symbolic-ref", "--short", "-q", "HEAD"], capture_output=True, text=True, timeout=10)
        return r.stdout.strip()

    def alias(self, name: str) -> list[Intent] | None:
        found = next((v[-1] for k, v in self.git().items() if k.lower() == f"alias.{name}"), None)
        if found is None:
            return []  # git says itself that there is no such command
        rest = next((" ".join(s[n + 1:]) for s in commands_in(self.command) if s[0] == "git" for n, w in enumerate(s) if w.lower() == name), "")
        return linked(f"git:{name}", (found[1:] if found.startswith("!") else f"git {found}") + f" {rest}")

    def rclone(self, name: str) -> list[Intent] | None:
        """Only the kind and the address of a remote are taken from the file, never a key."""
        said = re.search(r"--config[\s=]+([^\s;&|]+)", self.command)
        path = Path(said[1].strip("\"'") if said else os.environ.get("RCLONE_CONFIG") or Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "rclone/rclone.conf").expanduser()
        conf = configparser.RawConfigParser(strict=False)
        try:
            conf.read_string((self.folder / path).read_text("utf-8")[:MAX])
        except (OSError, ValueError, configparser.Error):
            pass
        bucket = next((m[1] for m in [re.search(rf"(?:^|[\s\"']){re.escape(name)}:/?([\w.-]+)", self.command)] if m), "")
        for _ in range(5):
            s = {k: conf.get(name, k) for k in ("type", "endpoint", "url", "host", "provider", "remote") if conf.has_option(name, k)} if conf.has_section(name) else {}
            env = f"RCLONE_CONFIG_{re.sub(r'[^A-Z0-9]', '_', name.upper())}_"
            s |= {k: os.environ[env + k.upper()] for k in ("type", "endpoint", "url", "host", "provider", "remote") if os.environ.get(env + k.upper())}
            if not s.get("type"):
                return None
            if s["type"] in ("crypt", "alias", "chunker", "compress", "hasher", "cache") and ":" in s.get("remote", ""):  # a cover over another remote
                name, _, bucket = s["remote"].partition(":")
                bucket = bucket.strip("/").split("/")[0]
                continue
            at = rclone_place(s, bucket)
            return [] if at is None else [Intent(at[0], at[1], "prepare", "")]
        return None

    def file(self, name: str) -> list[Intent] | None:
        """A script file of this repository, by the path that stands in the command, or in the recipe that starts it."""
        plain = not _SCRIPT.fullmatch(name)
        for text in self.texts:
            for m in (re.finditer(rf"[\w@.~/-]*/{re.escape(name)}(?![\w.-])", text) if plain else _SCRIPT.finditer(text)):
                if Path(m[0]).name == name and (body := self.read(self.folder / m[0])) is not None and (not plain or body.startswith("#!")):
                    return of_file(name, body, 1, True)
        return [] if plain else None  # `./gradlew` or `.venv/bin/pytest`: a program like any other that is installed

    def lookup(self, asset: str) -> list[Intent] | None:
        """The notes about a thing that was started. None: it could not be read."""
        kind, _, name = asset.partition(":")
        if name and kind in ("make", "package.json", "remote", "git", "rclone") or kind == "make":
            got = {"make": self.make, "package.json": self.npm, "remote": self.remote, "git": self.alias, "rclone": self.rclone}[kind](name)
            return got if kind != "rclone" or got is None else [Intent(i.action, i.target, i.stage, asset) for i in got] or []
        return self.file(asset)


def seen(tool: str, args, folder: Path, norms: Norms | None = None) -> list[dict]:
    """The actions of one tool call in this folder: action, target, asset, how, finding, verdict. A thing that was started and could not be read is one of them, with the action
    "script" and the finding "unclear". Without norms nobody has said what is allowed: then a known target is "seen" and only an unknown one asks for a look."""
    found = of_call(tool, args, True)
    command = args if isinstance(args, str) else str((args or {}).get("command") or (args or {}).get("cmd") or "") if isinstance(args, dict) else ""
    repo, scripts, unread, local = Repository(folder, command), Scripts(), {}, set()
    written = {i.asset for i in found if i.stage == "prepare"}  # this call says itself what they hold
    todo, done = [i.asset for i in found if i.stage == "execute" and i.asset and not i.target], set(written)
    while todo and len(done) < 200:
        asset = todo.pop()
        if asset in done:
            continue
        done.add(asset)
        notes = repo.lookup(asset)
        if notes is None:
            unread[asset] = True
        elif not notes:
            local.add(asset)
        for i in notes or []:
            if i.action == "unread":
                unread[asset] = True
                continue
            scripts.note(i.action, i.asset, i.target)
            if i.action == "calls" and i.asset == asset:
                todo.append(i.target)
    out = []
    for i in scripts.follow(found):
        if i.action not in ACTIONS or i.stage != "execute" or i.asset in local and not i.target and i.action in ("push", "upload", "share"):
            continue  # a remote that is a folder on this machine
        v = norms.judge(i)[0] if norms else "allow" if i.target else "warn"
        out.append({"action": i.action, "target": shown(i.target), "asset": clean(i.asset), "how": i.how, "finding": finding(i, v) if norms else "seen" if i.target else "unclear", "verdict": v})
    known = {e["asset"] for e in out if e["finding"] == "unclear"}
    out += [{"action": "script", "target": "", "asset": a, "how": "not read", "finding": "unclear", "verdict": "warn"} for a in sorted(unread) if a not in known and not a.startswith(("remote:", "rclone:"))]
    return out
