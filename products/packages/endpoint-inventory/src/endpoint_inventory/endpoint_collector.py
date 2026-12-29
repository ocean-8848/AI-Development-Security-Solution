"""K02 The collector on a computer: which plugins, Skills, MCP servers, extensions and packages are installed, and which model address the AI clients use.

It reads files, starts no program that it finds, and changes nothing. With --status it writes one small file of its own. It sends names, versions, fingerprints and times, and that a credential is stored in a file: no key, no header, no value of a
variable, no text of a Skill, no path of a project. MDM delivers it as one file, see collector_package.py. Standard library only, Python 3.11 or newer.

    python3 -I -S endpoint-collector.pyz --config <file with the device credential> --send
    python3 -I -S endpoint-collector.pyz --print
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
from fnmatch import fnmatch
from pathlib import Path
from urllib.parse import urlsplit

from inspection_runtime.tree_fingerprint import git_programs, tree_digest
from security_policies import client_settings
from security_policies.package_reference import package_name, packages_in_file, published
from security_policies.provider_catalog import BASE_VARS, CREDENTIAL_FILES, KEY_VARS, RC_FILES, assignments, provider_key, stored_credentials

REPORT_VERSION = 1
COLLECTOR_VERSION = "1.2.0"  # a new number for every change that goes to the computers: the central service counts computers by it
MAX_FILES, MAX_BYTES = 5_000, 200_000_000  # of one component
# Where things are, for each platform. A new platform is a new entry here; the rest of the file stays the same
PLACES = {
    "darwin": {"homes": "/Users", "standard": "/Library/Application Support/ClaudeCode", "npm": ["/opt/homebrew/lib/node_modules", "/usr/local/lib/node_modules"],
               "python": ["/opt/homebrew/lib", "/usr/local/lib"], "brew": ["/opt/homebrew", "/usr/local"]},
    "linux": {"homes": "/home", "standard": "/etc/claude-code", "npm": ["/usr/lib/node_modules", "/usr/local/lib/node_modules"],
              "python": ["/usr/lib", "/usr/local/lib"], "brew": ["/home/linuxbrew/.linuxbrew"]},
}
USER_NPM = [".npm-global/lib/node_modules", ".nvm/versions/node/*/lib/node_modules", ".local/share/fnm/node-versions/*/installation/lib/node_modules", ".bun/install/global/node_modules"]
USER_PYTHON = ["Library/Python", ".local/lib", ".local/share/uv/tools", ".local/pipx/venvs", ".local/share/pipx/venvs", "Library/Application Support/pipx/venvs"]  # pipx has moved: the old place, and the one on Linux and on macOS
SITES = ("site-packages", "dist-packages")  # pip and apt of Debian and Ubuntu write to the second one
EXTENSIONS = {"VS Code": ".vscode/extensions", "Cursor": ".cursor/extensions", "Windsurf": ".windsurf/extensions"}
OTHER_EDITORS = "other editors:extensions"  # VS Code Insiders, VSCodium, a remote server and others keep theirs in the same way, in a directory of their own
HIDDEN = "package-not-read"  # the problem of an item that starts a package that its name does not say
POSSIBLE = "package-not-certain"  # of an item that is one of the packages that a start command can mean
SHELL_FILES = [*RC_FILES, ".codex/auth.json"]
RULES_FILE = "secure_coding_standard.yaml"  # deploy/workstation/coding-standard/install-standard.sh puts it next to CLAUDE.md
BLOCK = re.compile(r"<!-- adss:code-standard begin -->.*?<!-- adss:code-standard end -->", re.S)


PROJECT_LIST = "projects"  # whether the settings of every project were read that Claude Code and Codex have written down
HOMES = "homes"  # the list of home directories itself: an account that is missing then is a removed one


def fixed_sources(platform: str, shared: bool) -> set[str]:
    """The places that the report of every computer names, whatever is installed. The central service compares: a place that is not named was not read."""
    if shared:
        return {f"{kind}:{p}" for kind in ("npm", "python", "brew") for p in PLACES.get(platform, {}).get(kind, [])}
    return {"clients", PROJECT_LIST, "Claude Code:plugins", "npx", OTHER_EDITORS, *(f"{x}:extensions" for x in EXTENSIONS), *(f"shell:{rc}" for rc in SHELL_FILES), *(f"credential:~/{p}" for p in CREDENTIAL_FILES), *(f"npm:~/{p}" for p in USER_NPM),
            *(f"python:~/{p}" for p in USER_PYTHON), *(f"{c.name}:~/{p}" for c in client_settings.CLIENTS for p in (*c.user, *c.project, *c.skills))}  # the home directory can be a project too


def sha(text: str | bytes) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass") if isinstance(text, str) else text).hexdigest()


def canonical(x) -> str:
    return json.dumps(x, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def moment(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="seconds")


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class Collection:
    """What was found below one home directory, or in the places of the whole computer."""

    def __init__(self, home: Path, account: str):
        self.home, self.account = home, account
        self.projects: list[Path] = []
        self.items: list[dict] = []
        self.sources: dict[str, dict] = {}  # a place -> read, absent or failed. Only when a place was read, a missing item is a removed one

    def project_of(self, path: Path) -> Path | None:
        """A project that holds the home directory, such as /, does not rename the places in it: the service would miss them, and the new name would have the account in it."""
        return next((d for d in self.projects if (path == d or d in path.parents) and (self.home not in path.parents or self.home in d.parents)), None)

    def place(self, path: Path) -> str:
        """The path without the name of the person. Of a project only a digest: its name can be confidential."""
        if d := self.project_of(path):
            return f"project-{sha(str(d))[:12]}/{path.relative_to(d).as_posix()}"
        return f"~/{path.relative_to(self.home).as_posix()}" if self.home in path.parents else path.as_posix()

    def source(self, key: str, path: Path, read: Callable[[], None]) -> None:
        """Run `read` for one place, and record whether it was read to the end."""
        state, reason, before = "read", "", len(self.items)
        try:
            try:
                path.lstat()  # os.path.lexists() answers False too for what may not be read, and then what was in it would look removed
            except (FileNotFoundError, NotADirectoryError):
                state = "absent"
            else:
                read()
        except (OSError, ValueError, TypeError, AttributeError, RecursionError) as e:
            state, reason = "failed", str(e) if re.fullmatch(r"[a-z-]{1,40}", str(e)) else type(e).__name__
        for x in self.items[before:]:
            x["from"] = key
        old = self.sources.get(key)
        if not old or old["state"] == "absent" or state == "failed":
            self.sources[key] = {"state": state, "reason": reason}

    def add(self, client: str, kind: str, name: str, path: Path, *, version: str = "unknown", digest: str = "", scope: str = "user", source: str = "", installed: str = "",
            config: str = "", problem: str = "", project: str = "") -> None:
        """`installed` is a time that the client itself wrote down. Without it the time of the file is given, and marked as such."""
        try:
            st = path.stat()
            modified, born = moment(st.st_mtime), moment(getattr(st, "st_birthtime", st.st_mtime))
        except OSError:
            modified = born = ""
        self.items.append({"account": self.account, "client": client, "kind": kind, "name": name[:200], "version": str(version or "unknown")[:100], "digest": digest, "config": config, "scope": scope,
                           "place": f"project-{sha(project)[:12]}/{path.name}" if project else self.place(path), "source": source[:300], "installed": installed or born, "installed_basis": "record" if installed else "file", "modified": modified, "problem": problem})


def fingerprint(path: Path) -> tuple[str, str]:
    """(digest, problem)."""
    try:
        digest = tree_digest(path, MAX_FILES, MAX_BYTES)
        return digest, "git-programs-not-in-digest" if path.is_dir() and git_programs(path) else ""
    except (OSError, ValueError) as e:
        return "", "too-large" if str(e) == "too-large" else type(e).__name__


def is_there(path: Path) -> bool:
    """False only when it does not exist. pathlib answers False too for what may not be read, and then a component would look removed."""
    try:
        path.stat()
        return True
    except (FileNotFoundError, NotADirectoryError):
        return False


def below(root: Path, pattern: str) -> list[Path]:
    """The directories that match, with an error for one that may not be read: glob() leaves it out without a word."""
    found = [root]
    for part in pattern.split("/"):
        found = [x for d in found for x in ((y for y in sorted(d.iterdir()) if fnmatch(y.name, part)) if "*" in part else (d / part,)) if is_there(x) and x.is_dir()]
    return found


def _json(path: Path) -> dict:
    d = client_settings.parse(path)
    if not isinstance(d, dict):
        raise ValueError("not-an-object")
    return d


# ---------- plugins, Skills and MCP servers ----------

def skills(c: Collection, client: str, root: Path, scope: str, source: str = "") -> None:
    for d in sorted(root.iterdir()):
        if is_there(d / "SKILL.md"):
            digest, problem = fingerprint(d.resolve())
            c.add(client, "skill", d.name, d, version=digest[:16] or "unknown", digest=digest, scope=scope, source=source or ("link" if d.is_symlink() else ""), problem=problem)
        elif d.is_symlink() and not d.exists():
            c.add(client, "skill", d.name, d, scope=scope, problem="broken-link")


def host_of(url: str) -> str:
    """Only the host: the rest of an address can hold a name and a token."""
    try:
        return re.sub(r"[^\w.:-]", "", urlsplit(url).hostname or "")[:100] or "unknown"
    except ValueError:
        return "unknown"


def servers(c: Collection, client: str, found: list[tuple[str, dict, str]], path: Path, scope: str, source: str = "") -> None:
    for (name, x, project), (packages, _, perhaps) in zip(found, packages_in_file(x for _, x, _ in found), strict=True):
        # The same identity as component_inventory.py: the package and its version, and apart from it how this computer is set up
        what = {k: x[k] for k in ("command", "args", "url", "httpUrl", "type") if k in x}
        setup = sha(canonical(what))
        package = packages[0] if packages else None
        problem = HIDDEN if any(not published(p[1]) for p in packages) else ""  # so the central service does not say "no" about a package on this computer
        for eco, more, version in packages[1:]:
            if published(more):  # it comes with the server and runs with it
                c.add(client, "package", package_name(eco, more), path, version=version or "unpinned", scope="project" if project else scope, source=source, project=project,
                      problem=POSSIBLE if (eco, more, version) in perhaps else "")
        if package and published(package[1]):
            c.add(client, "mcp", package_name(package[0], package[1]), path, version=package[2] or "unpinned", config=setup, scope="project" if project else scope, source=source, project=project, problem=POSSIBLE if package in perhaps else problem)
        else:
            url = str(x.get("url") or x.get("httpUrl") or next((a for a in map(str, x.get("args") or []) if package and "://" in a), ""))
            c.add(client, "mcp", name, path, version=setup[:16], digest=setup, config=setup, scope="project" if project else scope, source=source or (f"host:{host_of(url)}" if url else "local"), project=project, problem=problem)


def claude_plugins(c: Collection) -> None:
    base = c.home / ".claude/plugins"
    file = base / "installed_plugins.json"

    def read() -> None:
        try:
            markets = _json(base / "known_marketplaces.json")
        except (OSError, ValueError):
            markets = {}
        for full, entries in sorted((_json(file).get("plugins") or {}).items()):
            name, _, market = full.partition("@")
            where = (markets.get(market) or {}).get("source") or {}
            for e in entries if isinstance(entries, list) else [entries]:
                root = Path(str(e.get("installPath") or base / "missing"))
                digest, problem = fingerprint(root) if is_there(root) and root.is_dir() else ("", "directory-missing")
                where = where if isinstance(where, dict) else {}
                repo = str(where.get("repo") or "")
                source = repo if re.fullmatch(r"[\w.-]+/[\w./-]+", repo) else f"host:{host_of(str(where['url']))}" if where.get("url") else market
                c.add("Claude Code", "plugin", f"{market}/{name}" if market else name, root, version=e.get("version") or "unknown", digest=digest, scope=str(e.get("scope") or "user"), source=source,
                      installed=str(e.get("installedAt") or ""), problem=problem)
                if is_there(root / "skills") and (root / "skills").is_dir():
                    skills(c, "Claude Code", root / "skills", "plugin", f"plugin:{full}")
                for f in (root / ".mcp.json", root / ".claude-plugin/plugin.json"):
                    if is_there(f) and f.is_file():
                        d = _json(f)
                        found = d.get("mcpServers", d if f.name == ".mcp.json" else {})
                        servers(c, "Claude Code", [(k, v, "") for k, v in found.items() if isinstance(v, dict)] if isinstance(found, dict) else [], f, "plugin", f"plugin:{full}")
    c.source("Claude Code:plugins", file, read)


def opencode_plugins(c: Collection, s: client_settings.Setting) -> None:
    for x in s.data.get("plugins") or s.data.get("plugin") or []:
        spec = x.get("package") if isinstance(x, dict) else x[0] if isinstance(x, list) and x else x
        if isinstance(spec, str):
            spec = re.sub(r"^@?[^@\s]+@npm:", "", spec)  # another name for this package
            m = re.fullmatch(r"(@?[^@]+)(?:@(.+))?", spec)
            if m and published(m[1]) and not spec.startswith((".", "/", "file:")):
                c.add("OpenCode", "plugin", package_name("npm", m[1]), s.path, version=m[2] if m[2] and published(m[2]) else "unpinned", scope=s.scope)
            else:  # an address or a path: its last part without a query
                c.add("OpenCode", "plugin", re.sub(r"[^\w.-].*", "", spec.rsplit("/", 1)[-1]) or "unnamed", s.path, scope=s.scope, source=f"host:{host_of(spec)}" if "://" in spec else "local", problem=HIDDEN)


# ---------- addresses and keys ----------

def address(c: Collection, client: str, path: Path, value: str, scope: str) -> None:
    parts = urlsplit(value if "://" in value else "https://" + value)
    if parts.hostname and "$" not in value and "{" not in value:
        c.add(client, "endpoint", parts.hostname.lower().rstrip("."), path, version=f"{parts.scheme}-{parts.port or (443 if parts.scheme == 'https' else 80)}", scope=scope)


def keys(c: Collection, client: str, path: Path, pairs, scope: str) -> None:
    """The name of the variable, never its value: that a key of a provider is there is what matters."""
    for name, value in pairs:
        if isinstance(value, str) and value and provider_key(value):
            c.add(client, "key", str(name) if str(name) in KEY_VARS else "other-variable", path, scope=scope)


def client_files(c: Collection, project_dirs: list[Path], managed: dict[str, Path] | None = None) -> None:
    seen, project_dirs = set(), [*project_dirs, c.home]  # somebody who starts a client in the home directory has the settings of a project there
    for s in client_settings.settings(c.home, project_dirs, managed):
        key = f"{s.client}:{c.place(s.path)}"
        seen.add(key)

        def read(s=s) -> None:
            if s.error:
                raise ValueError("invalid-format" if s.error == "格式无效" else "unreadable")
            servers(c, s.client, client_settings.servers(s), s.path, s.scope)
            for _, value in client_settings.addresses(s):
                address(c, s.client, s.path, value, s.scope)
            env = s.data.get("env")
            keys(c, s.client, s.path, [*(env.items() if isinstance(env, dict) else ()), *s.data.get("", [])], s.scope)
            if s.client == "OpenCode":
                opencode_plugins(c, s)
        c.source(key, s.path, read)
    # A place that is not there is recorded too, so that what was in it counts as removed and not as unknown
    for client in client_settings.CLIENTS:
        for base, places in [(c.home, client.user), *((d, client.project) for d in project_dirs)]:
            for p in places:
                if (key := f"{client.name}:{c.place(base / p)}") not in seen:
                    c.source(key, base / p, lambda: None)


def shell_files(c: Collection) -> None:
    for rc in SHELL_FILES:
        def read(p=c.home / rc) -> None:
            if not p.is_file():
                raise ValueError("unreadable")
            if p.stat().st_size > client_settings.LIMIT:  # what nobody looked at is not a place without an address
                raise ValueError("too-large")
            text = p.read_text("utf-8", "replace")
            pairs = {k: v for k, v in json.loads(text).items()} if p.suffix == ".json" else assignments(text)
            for k, v in pairs.items():
                if k in BASE_VARS and v:
                    address(c, "shell", p, v, "user")
            keys(c, "Codex" if p.suffix == ".json" else "shell", p, pairs.items(), "user")
        c.source(f"shell:{rc}", c.home / rc, read)


def credentials(c: Collection) -> None:
    """That a credential is stored in readable text, in which file and for which host. Never the value, and a file that is not in the list is not looked at."""
    places = [(c.home / p, p) for p in CREDENTIAL_FILES] + [(d / ".npmrc", ".npmrc") for d in c.projects]
    for path, kind in places:
        def read(path=path, kind=kind) -> None:
            if not path.is_file() or path.stat().st_size > client_settings.LIMIT:
                raise ValueError("unreadable")
            for name, host in sorted(stored_credentials(kind, path.read_text("utf-8", "replace"))):
                helper = name == "git-credential-helper"
                c.add("files", "credential", name, path, version=(host or "other-command") if helper else "stored", source=f"host:{host}" if host and not helper else "", scope="user" if c.home in path.parents and not c.project_of(path) else "project")
        c.source(f"credential:{c.place(path)}", path, read)


# ---------- extensions and packages ----------

def extensions(c: Collection) -> None:
    def read(client: str, root: Path, editor: bool = True) -> None:
        for d in sorted(root.iterdir()):
            f = d / "package.json"
            if d.name.startswith(".") or not is_there(f):
                continue
            try:
                m = _json(f)
                if not editor and "publisher" not in m and "vscode" not in str(m.get("engines")):
                    continue  # another program that has extensions too
                if not all(isinstance(m.get(k), str) and re.fullmatch(r"[\w.-]+", m[k]) for k in ("publisher", "name")):
                    raise ValueError("no-name")
                c.add(client, "extension", f"{m['publisher']}.{m['name']}".lower(), d, version=m.get("version"))
            except (OSError, ValueError, RecursionError):
                c.add(client, "extension", d.name, d, problem="invalid-manifest")

    def others() -> None:
        for d in sorted(c.home.iterdir()):
            try:
                there = d.name.startswith(".") and f"{d.name}/extensions" not in EXTENSIONS.values() and is_there(d / "extensions") and (d / "extensions").is_dir()
            except PermissionError:
                continue  # what this person cannot open, an editor of this person cannot open either
            if there:
                read(d.name[1:61], d / "extensions", False)

    for client, place in EXTENSIONS.items():
        c.source(f"{client}:extensions", c.home / place, lambda x=client, r=c.home / place: read(x, r))
    c.source(OTHER_EDITORS, c.home, others)


def npm_packages(c: Collection, root: Path, client: str = "npm", only: set[str] | None = None) -> None:
    for d in sorted(x for p in root.iterdir() for x in (p.iterdir() if p.name.startswith("@") and p.is_dir() else [p])):
        name = d.relative_to(root).as_posix()
        if d.name.startswith(".") or not is_there(d / "package.json") or (only is not None and name not in only):
            continue
        try:
            m = _json(d / "package.json")
            real = str(m.get("name"))  # another one than the directory when it was installed under another name. Both can be the one that somebody looks for
            for x in sorted({name, real if published(real) and real != "None" else name}):
                c.add(client, "package", package_name("npm", x), d, version=m.get("version"), scope="global")
        except (OSError, ValueError):
            c.add(client, "package", package_name("npm", name), d, scope="global", problem="invalid-manifest")


def npx_packages(c: Collection) -> None:
    """What npx has really started. An MCP definition without a version says only a name; the version is here."""
    root = c.home / ".npm/_npx"

    def read() -> None:
        for d in sorted(root.iterdir()):
            if is_there(d / "package.json") and is_there(d / "node_modules"):
                npm_packages(c, d / "node_modules", "npx", set(_json(d / "package.json").get("dependencies") or {}))
    c.source("npx", root, read)


def python_packages(c: Collection, root: Path) -> None:
    for pattern in (f"{x}/{site}" for site in SITES for x in ("*", "*/lib/python", "*/lib/python*")):
        for site in below(root, pattern):
            for d in sorted(site.iterdir()):  # glob() says nothing about a directory that may not be read
                if m := re.fullmatch(r"(.+)-([^-]+)\.dist-info", d.name):
                    c.add("python", "package", package_name("pypi", m[1]), d, version=m[2], scope="global")


def brew_packages(c: Collection, root: Path) -> None:
    for area in ("Cellar", "Caskroom"):
        if is_there(root / area) and (root / area).is_dir():
            for d in sorted(x for p in (root / area).iterdir() if p.is_dir() for x in p.iterdir() if x.is_dir() and not x.name.startswith(".")):
                c.add("brew", "package", f"brew:{d.parent.name}", d, version=d.name, scope="global", source=area)


# ---------- the whole computer ----------

def standard_field(rules: str, name: str) -> str:
    """The version or the owner that a rules file gives itself. For the eye of a person only: it proves nothing."""
    return (re.search(rf"""^{name}:[ \t]*["']?([^"'#\n]{{1,100}}?)["']?[ \t]*(?:#.*)?$""", rules, re.M) or ["", ""])[1]


def standard_digest(client: str, text: str) -> str:
    """The fingerprint of what one client reads, "" when nothing of the company is there. The service makes the approved ones in the same way."""
    if client == "codex":  # the person's own text around our part does not count
        text = (BLOCK.search(text) or [""])[0]
    return sha(text if client == "hook" else text.strip()) if text.strip() else ""


def standard(c: Collection, managed: Path) -> dict:
    """What is there of the company's coding standard, with the fields of `development-review coding-standard check --host --format json`. A computer cannot say that its own copy is the approved
    one, so a place with a text is `installed` and carries a fingerprint. approved_standard.py in the central service makes `current`, `outdated` or `changed` of it."""
    about, found, unreadable = {"version": "", "sha256": "", "origin": "example", "owner": ""}, {}, set()

    def text(client: str, path: Path, pick: Callable[[Path], str]) -> str:
        try:
            found[client] = pick(path) if path.is_file() else ""
        except (OSError, ValueError):
            found[client] = ""
            unreadable.add(client)
        return found[client]

    plain = lambda p: p.read_text("utf-8", "replace")
    if rules := text("hook", managed / RULES_FILE, plain):
        about = {"version": standard_field(rules, "version"), "sha256": hashlib.sha256((managed / RULES_FILE).read_bytes()).hexdigest(), "origin": "managed", "owner": standard_field(rules, "owner")}
    if not text("claude", managed / "CLAUDE.md", plain).strip() and "claude" not in unreadable:
        text("claude", client_settings.claude_managed(managed), lambda p: str(client_settings.parse(p).get("claudeMd") or ""))  # the baseline puts the same text here
    agents = c.home / ".codex/AGENTS.md"  # there, but without our part: somebody took it out. Then it has no fingerprint, which counts as changed
    text("codex", agents, lambda p: (BLOCK.search(plain(p)) or [""])[0])
    places = []
    for client in ("claude", "hook", "codex"):
        said = re.search(r"规范（([^，）]{1,40})，([^）]{1,100})）", found[client]) if client != "hook" else None
        version = said[1] if said else about["version"] if client == "hook" else ""
        state = "unreadable" if client in unreadable else "missing" if not found[client].strip() and (client != "codex" or not agents.is_file()) else "installed"
        if client == "codex" and (c.home / ".codex/AGENTS.override.md").is_file():
            state = "overridden"
        places.append({"client": client, "state": state, "version": version, "digest": standard_digest(client, found[client])})
    return {**about, "places": places}


def collect_home(home: Path, managed: Path, client_managed: dict[str, Path] | None = None) -> dict:
    """Everything below one home directory. In a daemon it runs with the rights of the person whose directory it is."""
    c = Collection(home, sha(home.name)[:12])
    here, gone = client_settings.named_projects(home)
    most = client_settings.PROJECTS
    c.projects = here[:most] + gone[:most]  # each place in one that is gone is reported as absent, so what was in it counts as removed

    def all_of_them() -> None:
        if len(here) > most:  # then this computer was not read whole
            raise ValueError("too-many")
    c.source(PROJECT_LIST, home, all_of_them)
    c.source("clients", home, lambda: [c.add(x.name, "client", x.name.replace(" ", "-"), next(home / m for m in x.markers if (home / m).exists())) for x in client_settings.present(home)])
    claude_plugins(c)
    for client in client_settings.CLIENTS:
        for scope, base in [("user", home), *(("project", p) for p in c.projects)]:
            for s in client.skills:
                c.source(f"{client.name}:{c.place(base / s)}", base / s, lambda n=client.name, r=base / s, k=scope: skills(c, n, r, k))
    client_files(c, c.projects, client_managed)
    shell_files(c)
    credentials(c)
    extensions(c)
    npx_packages(c)
    for pattern in USER_NPM:
        # One source for all versions of node: when a version is gone, its packages are gone too
        c.source(f"npm:~/{pattern}", home / pattern.split("/*/")[0], lambda p=pattern: [npm_packages(c, r) for r in below(home, p)])
    for place in USER_PYTHON:
        c.source(f"python:~/{place}", home / place, lambda r=home / place: python_packages(c, r))
    return {"account": c.account, "items": c.items, "sources": c.sources, "standard": standard(c, managed)}


def collect_shared(places: dict, listed: bool = False) -> dict:
    """`listed`: the report has an entry for every home directory of this computer."""
    c = Collection(Path("/nonexistent"), "shared")
    for kind, read in (("npm", npm_packages), ("python", python_packages), ("brew", brew_packages)):
        for p in places[kind]:
            c.source(f"{kind}:{p}", Path(p), lambda r=Path(p), f=read: f(c, r))
    if listed:
        c.sources[HOMES] = {"state": "read", "reason": ""}
    return {"account": "shared", "items": c.items, "sources": c.sources, "standard": None}


def homes(root: Path) -> Iterator[Path]:
    for d in sorted(root.iterdir()):
        if d.is_dir() and not d.is_symlink() and d.name not in ("Shared", "Guest") and not d.name.startswith("."):
            yield d


def as_owner(home: Path) -> dict:
    """Read a home directory with the rights of its owner. The daemon runs as root, and the person decides what the links in there point at."""
    st = home.stat()
    if os.geteuid() != 0 or st.st_uid == 0:
        return collect_home(home, Path(PLACES[sys.platform]["standard"]))
    r = subprocess.run([sys.executable, "-I", "-S", os.path.abspath(sys.argv[0]), "--print", "--home", str(home)], capture_output=True, user=st.st_uid, group=st.st_gid, extra_groups=[],
                       timeout=900, env={"PATH": "/usr/bin:/bin"}, cwd="/")
    if r.returncode:
        raise OSError("the part for one home directory failed")
    return json.loads(r.stdout)["accounts"][0]


def report(device: str, home: Path | None = None) -> dict:
    if sys.platform not in PLACES:
        raise ValueError(f"没有 {sys.platform} 的目录表。现在支持 macOS 和 Linux")
    places, accounts = PLACES[sys.platform], []
    if home:
        accounts.append(collect_home(home, Path(places["standard"])))
    else:
        everybody = os.geteuid() == 0
        for h in homes(Path(places["homes"])) if everybody else [Path.home()]:
            try:
                accounts.append(as_owner(h))
            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as e:  # one person's directory does not stop the others
                accounts.append({"account": sha(h.name)[:12], "items": [], "sources": {"home": {"state": "failed", "reason": type(e).__name__}}, "standard": None})
        accounts.append(collect_shared(places, everybody))
    return {"report_version": REPORT_VERSION, "device": device, "collected": now(), "platform": sys.platform, "collector": myself(), "accounts": accounts}


def myself() -> dict:
    """Which collector this says it is. The central service compares the digest with the ones that an admin registered. A program that somebody put here can say anything, see docs/agent-security.md."""
    file = Path(sys.argv[0])
    try:
        digest = hashlib.sha256(file.read_bytes()).hexdigest() if file.suffix == ".pyz" else ""
    except OSError:
        digest = ""
    return {"version": COLLECTOR_VERSION, "digest": digest}


# ---------- sending ----------

def signature(credential: str, body: bytes) -> str:
    return hmac.new(bytes.fromhex(credential), body, hashlib.sha256).hexdigest()


def usable(server: str) -> str:
    """The address, when the report cannot be read or changed on its way."""
    p = urlsplit(server)
    if p.scheme != "https" and not (p.scheme == "http" and p.hostname in ("127.0.0.1", "localhost", "::1")):
        raise ValueError("server 要用 https。只有本机测试可以用 http")
    return server.rstrip("/")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None  # the report goes to the address in the configuration and nowhere else


def send(config: dict, data: dict, path: str = "/v1/reports") -> dict:
    if config.get("client_certificate"):
        raise ValueError("配置中写了 client_certificate。用 MDM 签发的证书代替设备凭证，现在只留了配置位置，还没有实现")
    body = canonical(data).encode()
    return post(config["server"], path, body, {"X-Device": config["device"], "X-Signature": signature(config["credential"], body)})


def post(server: str, path: str, body: bytes, headers: dict) -> dict:
    r = urllib.request.Request(usable(server) + path, body, {"Content-Type": "application/json", **headers})
    try:
        with urllib.request.build_opener(NoRedirect).open(r, timeout=60) as answer:
            return json.loads(answer.read(100_000))
    except urllib.error.HTTPError as e:
        raise ValueError(f"服务拒绝了请求：HTTP {e.code} {e.read(300).decode('utf-8', 'replace')}") from None
    except urllib.error.URLError as e:
        raise ValueError(f"连不上服务：{e.reason}") from None


def note(path: Path, data: dict) -> None:
    """For the MDM product on this computer: when the last report arrived, and the hosts in it. No name, no path, no item."""
    hosts = {x["name"] for a in data["accounts"] for x in a["items"] if x["kind"] == "endpoint"} - {"localhost", "127.0.0.1", "::1"}
    new = path.with_name(path.name + ".new")
    new.write_text(json.dumps({"sent": data["collected"][:19] + "Z", "hosts": sorted(hosts)}), "utf-8")
    new.chmod(0o644)
    new.replace(path)


def enroll(server: str, device: str, token: str, target: Path) -> None:
    """Change an enrollment token for the credential of this computer, and keep it where only the daemon can read it."""
    if target.exists():
        raise ValueError(f"{target} 已经存在：这台设备登记过。凭证失效时先删除它，再用管理员重新生成的令牌登记")
    if not re.fullmatch(r"[A-Za-z0-9][\w.-]{0,95}", device):
        raise ValueError("--device 写设备的序列号，和设备总表中的一样")
    answer = post(server, "/v1/enroll", canonical({"device": device, "token": token.strip()}).encode(), {})
    text = json.dumps({"device": answer["device"], "server": usable(server), "credential": answer["credential"]})
    with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
        f.write(text)


def complain(config: dict, error: Exception) -> None:
    """The report could not be made. Say so to the service, with the kind of the error only, so that this computer is not just silent."""
    try:
        send(config, {"device": config["device"], "at": now(), "error": type(error).__name__[:60], "collector": myself()}, "/v1/problems")
    except (OSError, ValueError, KeyError):
        pass  # then the service sees that nothing arrives


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="endpoint-collector", description="只读盘点这台电脑上的 AI 组件")
    p.add_argument("--config", type=Path, help="设备凭证文件，在中心服务登记这台设备时生成")
    p.add_argument("--home", type=Path, help="只看这一个用户目录，不看全机的软件包")
    what = p.add_mutually_exclusive_group(required=True)
    what.add_argument("--print", action="store_true", help="输出报告，不发送")
    what.add_argument("--send", action="store_true", help="签名后发送到配置文件中的服务")
    what.add_argument("--enroll", metavar="SERVER", help="向这个中心服务登记，凭证写到 --config。登记令牌从标准输入读取")
    p.add_argument("--device", help="和 --enroll 一起写：这台设备的序列号")
    p.add_argument("--status", type=Path, help="上报成功后，把时间和模型地址的主机名写进这个文件，供 MDM 读取")
    a = p.parse_args(argv)
    try:
        if a.status and not a.send:
            raise ValueError("--status 只和 --send 一起使用")
        if (a.send or a.enroll) and not a.config:
            raise ValueError("--send 和 --enroll 需要 --config")
        if a.enroll:
            enroll(a.enroll, a.device or "", sys.stdin.read(500), a.config)
            print(f"已登记 {a.device}，凭证写到 {a.config}")
            return 0
        config = json.loads(a.config.read_text("utf-8")) if a.config else {"device": "local"}
        if a.config and a.config.stat().st_mode & 0o077:
            raise ValueError(f"{a.config} 含有设备凭证，其他用户不能读取：chmod 600")
        try:
            data = report(config["device"], a.home)
        except Exception as e:
            if a.send:
                complain(config, e)
            raise
        print(json.dumps(send(config, data) if a.send else data, ensure_ascii=False, indent=None if a.send else 1))
        if a.status:
            note(a.status, data)
        return 0
    except (OSError, ValueError, KeyError) as e:
        print(f"错误：{type(e).__name__ if isinstance(e, KeyError) else e}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
