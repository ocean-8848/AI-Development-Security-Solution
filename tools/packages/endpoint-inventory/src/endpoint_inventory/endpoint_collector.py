"""K02 The collector on a computer: which plugins, Skills, MCP servers, extensions and packages are installed, and which model address the AI clients use.

It reads files, starts no program that it finds, and changes nothing. With --status it writes one small file of its own. It sends names, versions, fingerprints and times: no key, no header, no value of a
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
from pathlib import Path
from urllib.parse import urlsplit

from inspection_runtime.tree_fingerprint import tree_digest
from security_policies import client_settings
from security_policies.package_reference import package_name, package_of
from security_policies.provider_catalog import BASE_VARS, KEY_VARS, RC_FILES, assignments, provider_key

REPORT_VERSION = 1
MAX_FILES, MAX_BYTES = 5_000, 200_000_000  # of one component
# Where things are, for each platform. A new platform is a new entry here; the rest of the file stays the same
PLACES = {
    "darwin": {"homes": "/Users", "standard": "/Library/Application Support/ClaudeCode", "npm": ["/opt/homebrew/lib/node_modules", "/usr/local/lib/node_modules"],
               "python": ["/opt/homebrew/lib", "/usr/local/lib"], "brew": ["/opt/homebrew", "/usr/local"]},
    "linux": {"homes": "/home", "standard": "/etc/claude-code", "npm": ["/usr/lib/node_modules", "/usr/local/lib/node_modules"],
              "python": ["/usr/lib", "/usr/local/lib"], "brew": ["/home/linuxbrew/.linuxbrew"]},
}
USER_NPM = [".npm-global/lib/node_modules", ".nvm/versions/node/*/lib/node_modules", ".local/share/fnm/node-versions/*/installation/lib/node_modules", ".bun/install/global/node_modules"]
USER_PYTHON = ["Library/Python", ".local/lib", ".local/share/uv/tools", ".local/pipx/venvs"]
EXTENSIONS = {"VS Code": ".vscode/extensions", "Cursor": ".cursor/extensions", "Windsurf": ".windsurf/extensions"}
RULES_FILE = "secure_coding_standard.yaml"  # deploy/install-standard.sh puts it next to CLAUDE.md
BLOCK = re.compile(r"<!-- adss:code-standard begin -->.*?<!-- adss:code-standard end -->", re.S)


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

    def place(self, path: Path) -> str:
        """The path without the name of the person. Of a project only a digest: its name can be confidential."""
        for d in self.projects:
            if path == d or d in path.parents:
                return f"project-{sha(str(d))[:12]}/{path.relative_to(d).as_posix()}"
        return f"~/{path.relative_to(self.home).as_posix()}" if self.home in path.parents else path.as_posix()

    def source(self, key: str, path: Path, read: Callable[[], None]) -> None:
        """Run `read` for one place, and record whether it was read to the end."""
        state, reason, before = "read", "", len(self.items)
        try:
            if os.path.lexists(path):
                read()
            else:
                state = "absent"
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
        return tree_digest(path, MAX_FILES, MAX_BYTES), ""
    except (OSError, ValueError) as e:
        return "", "too-large" if str(e) == "too-large" else type(e).__name__


def _json(path: Path) -> dict:
    d = client_settings.parse(path)
    if not isinstance(d, dict):
        raise ValueError("not-an-object")
    return d


# ---------- plugins, Skills and MCP servers ----------

def skills(c: Collection, client: str, root: Path, scope: str, source: str = "") -> None:
    for d in sorted(root.iterdir()):
        if (d / "SKILL.md").exists():
            digest, problem = fingerprint(d.resolve())
            c.add(client, "skill", d.name, d, version=digest[:16] or "unknown", digest=digest, scope=scope, source=source or ("link" if d.is_symlink() else ""), problem=problem)
        elif d.is_symlink() and not d.exists():
            c.add(client, "skill", d.name, d, scope=scope, problem="broken-link")


def servers(c: Collection, client: str, found: list[tuple[str, dict, str]], path: Path, scope: str, source: str = "") -> None:
    for name, x, project in found:
        # The same identity as component_inventory.py: the package and its version, and apart from it how this computer is set up
        what = {k: x[k] for k in ("command", "args", "url", "httpUrl", "type") if k in x}
        setup = sha(canonical(what))
        if package := package_of(x):
            c.add(client, "mcp", package_name(package[0], package[1]), path, version=package[2] or "unpinned", config=setup, scope="project" if project else scope, source=source, project=project)
        else:
            url = str(x.get("url") or x.get("httpUrl") or "")
            c.add(client, "mcp", name, path, version=setup[:16], digest=setup, config=setup, scope="project" if project else scope, source=source or (f"host:{urlsplit(url).hostname}" if url else "local"), project=project)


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
                digest, problem = fingerprint(root) if root.is_dir() else ("", "directory-missing")
                source = str(where.get("repo") or where.get("url") or market) if isinstance(where, dict) else market
                c.add("Claude Code", "plugin", f"{market}/{name}" if market else name, root, version=e.get("version") or "unknown", digest=digest, scope=str(e.get("scope") or "user"), source=source,
                      installed=str(e.get("installedAt") or ""), problem=problem)
                if (root / "skills").is_dir():
                    skills(c, "Claude Code", root / "skills", "plugin", f"plugin:{full}")
                for f in (root / ".mcp.json", root / ".claude-plugin/plugin.json"):
                    if f.is_file():
                        d = _json(f)
                        found = d.get("mcpServers", d if f.name == ".mcp.json" else {})
                        servers(c, "Claude Code", [(k, v, "") for k, v in found.items() if isinstance(v, dict)] if isinstance(found, dict) else [], f, "plugin", f"plugin:{full}")
    c.source("Claude Code:plugins", file, read)


def opencode_plugins(c: Collection, s: client_settings.Setting) -> None:
    for x in s.data.get("plugins") or s.data.get("plugin") or []:
        spec = x.get("package") if isinstance(x, dict) else x[0] if isinstance(x, list) and x else x
        if isinstance(spec, str):
            m = re.fullmatch(r"(@?[^@]+)(?:@(.+))?", spec)
            c.add("OpenCode", "plugin", f"npm:{m[1]}" if m and not spec.startswith((".", "/", "file:")) else spec.rsplit("/", 1)[-1], s.path, version=m[2] or "unpinned" if m else "unknown", scope=s.scope)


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
    seen = set()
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
    for rc in [*RC_FILES, ".codex/auth.json"]:
        def read(p=c.home / rc) -> None:
            text = p.read_text("utf-8", "replace") if p.stat().st_size < 4_000_000 else ""
            pairs = {k: v for k, v in json.loads(text).items()} if p.suffix == ".json" else assignments(text)
            for k, v in pairs.items():
                if k in BASE_VARS and v:
                    address(c, "shell", p, v, "user")
            keys(c, "Codex" if p.suffix == ".json" else "shell", p, pairs.items(), "user")
        c.source(f"shell:{rc}", c.home / rc, read)


# ---------- extensions and packages ----------

def extensions(c: Collection) -> None:
    for client, place in EXTENSIONS.items():
        def read(root=c.home / place, client=client) -> None:
            for d in sorted(root.iterdir()):
                f = d / "package.json"
                if d.name.startswith(".") or not f.is_file():
                    continue
                try:
                    m = _json(f)
                    c.add(client, "extension", f"{m['publisher']}.{m['name']}".lower(), d, version=m.get("version"))
                except (OSError, ValueError, KeyError):
                    c.add(client, "extension", d.name, d, problem="invalid-manifest")
        c.source(f"{client}:extensions", c.home / place, read)


def npm_packages(c: Collection, root: Path, client: str = "npm", only: set[str] | None = None) -> None:
    for d in sorted(x for p in root.iterdir() for x in (p.iterdir() if p.name.startswith("@") and p.is_dir() else [p])):
        name = d.relative_to(root).as_posix()
        if d.name.startswith(".") or not (d / "package.json").is_file() or (only is not None and name not in only):
            continue
        try:
            c.add(client, "package", f"npm:{name}", d, version=_json(d / "package.json").get("version"), scope="global")
        except (OSError, ValueError):
            c.add(client, "package", f"npm:{name}", d, scope="global", problem="invalid-manifest")


def npx_packages(c: Collection) -> None:
    """What npx has really started. An MCP definition without a version says only a name; the version is here."""
    root = c.home / ".npm/_npx"

    def read() -> None:
        for d in sorted(root.iterdir()):
            if (d / "package.json").is_file() and (d / "node_modules").is_dir():
                npm_packages(c, d / "node_modules", "npx", set(_json(d / "package.json").get("dependencies") or {}))
    c.source("npx", root, read)


def python_packages(c: Collection, root: Path) -> None:
    for pattern in ("*/site-packages", "*/lib/python/site-packages", "*/lib/python*/site-packages"):
        for site in sorted(root.glob(pattern)):
            for d in sorted(site.glob("*.dist-info")):
                if m := re.fullmatch(r"(.+)-([^-]+)\.dist-info", d.name):
                    c.add("python", "package", package_name("pypi", m[1]), d, version=m[2], scope="global")


def brew_packages(c: Collection, root: Path) -> None:
    for area in ("Cellar", "Caskroom"):
        if (root / area).is_dir():
            for d in sorted(x for p in (root / area).iterdir() if p.is_dir() for x in p.iterdir() if x.is_dir() and not x.name.startswith(".")):
                c.add("brew", "package", f"brew:{d.parent.name}", d, version=d.name, scope="global", source=area)


# ---------- the whole computer ----------

def standard(c: Collection, managed: Path) -> dict:
    """The state of the company's coding standard, with the fields of `development-review coding-standard check --host --format json`: which rules file is installed, and for each place
    whether it is there. No YAML and no template here, so a text counts as `current` when it names the version and owner of the rules file; its digest lets the central service see other texts."""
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
        field = lambda k: (re.search(rf"""^{k}:[ 	]*["']?([^"'#
]{{1,100}}?)["']?[ 	]*(?:#.*)?$""", rules, re.M) or ["", ""])[1]
        about = {"version": field("version"), "sha256": hashlib.sha256((managed / RULES_FILE).read_bytes()).hexdigest(), "origin": "managed", "owner": field("owner")}
    if not text("claude", managed / "CLAUDE.md", plain).strip() and "claude" not in unreadable:
        text("claude", client_settings.claude_managed(managed), lambda p: str(client_settings.parse(p).get("claudeMd") or ""))  # the baseline puts the same text here
    agents = c.home / ".codex/AGENTS.md"  # there, but without our part: somebody took it out, which counts as changed
    text("codex", agents, lambda p: (BLOCK.search(plain(p)) or [""])[0])
    places = []
    for client in ("claude", "hook", "codex"):
        said = re.search(r"规范（([^，）]{1,40})，([^）]{1,100})）", found[client]) if client != "hook" else None
        version = said[1] if said else about["version"] if client == "hook" else ""
        state = "unreadable" if client in unreadable else "missing" if not found[client].strip() and (client != "codex" or not agents.is_file()) else \
            "current" if client == "hook" or said and about["version"] and (said[1], said[2]) == (about["version"], about["owner"]) else "changed"
        if client == "codex" and (c.home / ".codex/AGENTS.override.md").is_file():
            state = "overridden"
        places.append({"client": client, "state": state, "version": version, "digest": sha(found[client]) if found[client].strip() else ""})
    return {**about, "places": places}


def collect_home(home: Path, managed: Path, client_managed: dict[str, Path] | None = None) -> dict:
    """Everything below one home directory. In a daemon it runs with the rights of the person whose directory it is."""
    c = Collection(home, sha(home.name)[:12])
    c.projects = client_settings.projects(home)
    c.source("clients", home, lambda: [c.add(x.name, "client", x.name.replace(" ", "-"), next(home / m for m in x.markers if (home / m).exists())) for x in client_settings.present(home)])
    claude_plugins(c)
    for client in client_settings.CLIENTS:
        for scope, base in [("user", home), *(("project", p) for p in c.projects)]:
            for s in client.skills:
                c.source(f"{client.name}:{c.place(base / s)}", base / s, lambda n=client.name, r=base / s, k=scope: skills(c, n, r, k))
    client_files(c, c.projects, client_managed)
    shell_files(c)
    extensions(c)
    npx_packages(c)
    for pattern in USER_NPM:
        for root in sorted(home.glob(pattern)) or [home / pattern]:
            c.source(f"npm:{c.place(root)}", root, lambda r=root: npm_packages(c, r))
    for place in USER_PYTHON:
        c.source(f"python:~/{place}", home / place, lambda r=home / place: python_packages(c, r))
    return {"account": c.account, "items": c.items, "sources": c.sources, "standard": standard(c, managed)}


def collect_shared(places: dict) -> dict:
    c = Collection(Path("/nonexistent"), "shared")
    for kind, read in (("npm", npm_packages), ("python", python_packages), ("brew", brew_packages)):
        for p in places[kind]:
            c.source(f"{kind}:{p}", Path(p), lambda r=Path(p), f=read: f(c, r))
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
        for h in homes(Path(places["homes"])) if os.geteuid() == 0 else [Path.home()]:
            try:
                accounts.append(as_owner(h))
            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as e:  # one person's directory does not stop the others
                accounts.append({"account": sha(h.name)[:12], "items": [], "sources": {"home": {"state": "failed", "reason": type(e).__name__}}, "standard": None})
        accounts.append(collect_shared(places))
    return {"report_version": REPORT_VERSION, "device": device, "collected": now(), "platform": sys.platform, "accounts": accounts}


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


def send(config: dict, data: dict) -> dict:
    body = canonical(data).encode()
    r = urllib.request.Request(usable(config["server"]) + "/v1/reports", body, {"Content-Type": "application/json", "X-Device": config["device"], "X-Signature": signature(config["credential"], body)})
    try:
        with urllib.request.build_opener(NoRedirect).open(r, timeout=60) as answer:
            return json.loads(answer.read(100_000))
    except urllib.error.HTTPError as e:
        raise ValueError(f"服务拒绝了这份报告：HTTP {e.code} {e.read(300).decode('utf-8', 'replace')}") from None
    except urllib.error.URLError as e:
        raise ValueError(f"连不上服务：{e.reason}") from None


def note(path: Path, data: dict) -> None:
    """For the MDM product on this computer: when the last report arrived, and the hosts in it. No name, no path, no item."""
    hosts = {x["name"] for a in data["accounts"] for x in a["items"] if x["kind"] == "endpoint"} - {"localhost", "127.0.0.1", "::1"}
    new = path.with_name(path.name + ".new")
    new.write_text(json.dumps({"sent": data["collected"][:19] + "Z", "hosts": sorted(hosts)}), "utf-8")
    new.chmod(0o644)
    new.replace(path)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="endpoint-collector", description="只读盘点这台电脑上的 AI 组件")
    p.add_argument("--config", type=Path, help="设备凭证文件，在中心服务登记这台设备时生成")
    p.add_argument("--home", type=Path, help="只看这一个用户目录，不看全机的软件包")
    what = p.add_mutually_exclusive_group(required=True)
    what.add_argument("--print", action="store_true", help="输出报告，不发送")
    what.add_argument("--send", action="store_true", help="签名后发送到配置文件中的服务")
    p.add_argument("--status", type=Path, help="上报成功后，把时间和模型地址的主机名写进这个文件，供 MDM 读取")
    a = p.parse_args(argv)
    try:
        if a.status and not a.send:
            raise ValueError("--status 只和 --send 一起使用")
        if a.send and not a.config:
            raise ValueError("--send 需要 --config")
        config = json.loads(a.config.read_text("utf-8")) if a.config else {"device": "local"}
        if a.config and a.config.stat().st_mode & 0o077:
            raise ValueError(f"{a.config} 含有设备凭证，其他用户不能读取：chmod 600")
        data = report(config["device"], a.home)
        print(json.dumps(send(config, data) if a.send else data, ensure_ascii=False, indent=None if a.send else 1))
        if a.status:
            note(a.status, data)
        return 0
    except (OSError, ValueError, KeyError) as e:
        print(f"错误：{type(e).__name__ if isinstance(e, KeyError) else e}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
