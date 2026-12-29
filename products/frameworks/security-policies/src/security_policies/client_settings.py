"""K02 and K30 share one description of AI clients: which files hold their settings, and where the model address and the MCP servers are in them.

Standard library only: the collector on a computer carries this file with it. It reads files and changes nothing.
Paths and keys come from the documentation of each client. Where a client has no known place for the address, `address` is False:
then a check has to say that it did not look, and may not say that all is well.
"""
from __future__ import annotations

import json
import os
import plistlib
import re
import stat
import sys
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .provider_catalog import BASE_VARS

LIMIT = 4_000_000
PROJECTS = 200


@dataclass(frozen=True)
class Client:
    name: str
    markers: tuple[str, ...]  # one of them in the home directory shows that the client was used
    user: tuple[str, ...] = ()
    project: tuple[str, ...] = ()
    managed: dict = field(default_factory=dict)  # platform -> path. An administrator writes it
    skills: tuple[str, ...] = ()  # directories, in the home directory and in a project
    address: bool = False  # True: the model address can be read from these files


CLIENTS = (
    Client("Claude Code", (".claude", ".claude.json"), (".claude.json", ".claude/settings.json"), (".mcp.json", ".claude/settings.json", ".claude/settings.local.json"),
           {"darwin": "/Library/Application Support/ClaudeCode/managed-settings.json", "linux": "/etc/claude-code/managed-settings.json"}, (".claude/skills",), True),
    Client("Codex", (".codex",), (".codex/config.toml",), (".codex/config.toml",), {"darwin": "/etc/codex/managed_config.toml", "linux": "/etc/codex/managed_config.toml"},
           (".codex/skills", ".agents/skills"), True),
    Client("Gemini CLI", (".gemini",), (".gemini/settings.json", ".gemini/.env"), (".gemini/settings.json", ".gemini/.env"),
           {"darwin": "/Library/Application Support/GeminiCli/settings.json", "linux": "/etc/gemini-cli/settings.json"}, (".gemini/skills",), True),
    Client("OpenCode", (".config/opencode", ".opencode"), (".config/opencode/opencode.json", ".config/opencode/opencode.jsonc"),
           ("opencode.json", "opencode.jsonc", ".opencode/opencode.json", ".opencode/opencode.jsonc"),
           {"darwin": "/Library/Application Support/opencode/opencode.json", "linux": "/etc/opencode/opencode.json"}, (".config/opencode/skills", ".opencode/skills"), True),
    Client("Continue", (".continue",), (".continue/config.json", ".continue/config.yaml"), (), {}, (), True),
    Client("Aider", (".aider.conf.yml",), (".aider.conf.yml",), (".aider.conf.yml",), {}, (), True),
    # These have MCP servers in a known file. Their model address is in the application or is not documented
    Client("Cursor", (".cursor",), (".cursor/mcp.json",), (".cursor/mcp.json",), {}, (".cursor/skills",)),
    Client("Windsurf", (".codeium",), (".codeium/windsurf/mcp_config.json",)),
    Client("Qwen Code", (".qwen",), (".qwen/settings.json",), (".qwen/settings.json",), {}, (".qwen/skills",)),
    Client("Trae", (".trae", ".trae-cn")), Client("CodeBuddy", (".codebuddy",)), Client("ZCode", (".zcode",)),
    Client("OpenClaw", (".openclaw", ".clawdbot", ".moltbot")), Client("Ollama", (".ollama",)), Client("Goose", (".config/goose",)),
)
LOCAL_ONLY = {"Ollama"}  # runs the model on this computer


@dataclass(frozen=True)
class Setting:
    client: str
    scope: str  # user, project or managed
    path: Path
    data: dict
    error: str = ""  # why the file could not be read. Then `data` is empty and says nothing


def present(home: Path) -> list[Client]:
    return [c for c in CLIENTS if any((home / m).exists() for m in c.markers)]


def without_comments(text: str) -> str:
    """JSON with // and /* */ comments and a comma before a closing bracket, as some clients allow it. Text in quotes stays."""
    text = re.sub(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*.*?\*/', lambda m: m[1] or "", text, flags=re.S)
    return re.sub(r'("(?:\\.|[^"\\])*")|,(?=\s*[}\]])', lambda m: m[1] or "", text)


def scalars(text: str) -> list[tuple[str, str]]:
    """(key, value) of the lines `key: value` or `KEY=value`. Enough for the address in a YAML or .env file, without a parser for it."""
    return [(m[1], m[2].strip().strip("\"'")) for m in re.finditer(r"^[ \t-]*(?:export[ \t]+)?([A-Za-z_][\w-]*)[ \t]*[:=][ \t]*([^\n#]*)", text, re.M)]


PROFILE = "/Library/Managed Preferences/com.anthropic.claudecode.plist"  # a configuration profile from MDM. Claude Code puts it above its managed file

MANAGED_FOLDER = "/Library/Application Support/ClaudeCode"  # on macOS


def claude_managed(folder: Path) -> Path:
    """The one source of managed settings that Claude Code uses: with a configuration profile it does not read managed-settings.json (its default, `managedSourcesBehavior: first-wins`)."""
    profile = Path(PROFILE)
    return profile if folder == Path(MANAGED_FOLDER) and profile.is_file() else folder / "managed-settings.json"


def parse(path: Path) -> dict:
    """The content of one file. Raises OSError or ValueError."""
    if not path.is_file():
        raise ValueError("不是普通文件")
    with path.open("rb") as f:  # follows a link: many people keep their settings in another directory
        raw = f.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError("文件过大")
    if path.suffix == ".plist":
        try:
            d = plistlib.loads(raw)
        except Exception as e:  # the parser raises errors of several kinds
            raise ValueError("plist 不能解析") from e
        if not isinstance(d, dict):
            raise ValueError("最外层不是对象")
        return d
    text = raw.decode("utf-8-sig")
    if path.suffix == ".toml":
        return tomllib.loads(text)
    if path.suffix in (".yaml", ".yml") or path.name.startswith(".env"):
        return {"": scalars(text)}
    try:
        d = json.loads(text)
    except ValueError:
        d = json.loads(without_comments(text))
    if not isinstance(d, dict):
        raise ValueError("最外层不是对象")
    return d


def _read(client: str, scope: str, path: Path) -> Setting | None:
    try:
        return Setting(client, scope, path, parse(path)) if os.path.lexists(path) else None
    except (OSError, ValueError, RecursionError) as e:
        return Setting(client, scope, path, {}, type(e).__name__ if isinstance(e, OSError) else "格式无效")


def named_projects(home: Path) -> tuple[list[Path], list[Path]]:
    """(directories in which Claude Code or Codex was used, from their own lists; the ones in these lists that do not exist any more). All of them, without the home directory:
    who reads only the first PROJECTS has to say so."""
    names: set[str] = set()
    for file, get in ((".claude.json", lambda d: d.get("projects")), (".codex/config.toml", lambda d: d.get("projects"))):
        s = _read("", "user", home / file)
        found = get(s.data) if s else None
        names |= {str(k) for k in found} if isinstance(found, dict) else set()
    here, gone = [], []
    for p in map(Path, sorted(names)):
        if p.is_absolute() and p != home:
            (here if _there(p) else gone).append(p)
    return here, gone


def projects(home: Path) -> list[Path]:
    return named_projects(home)[0][:PROJECTS]


def _there(p: Path) -> bool:
    """False only when the directory is gone. One that we may not open is there: reading it fails, and that has to be seen."""
    try:
        return stat.S_ISDIR(p.stat().st_mode)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except (OSError, ValueError):
        return True


def settings(home: Path, project_dirs: list[Path] = (), managed: dict[str, Path] | None = None) -> Iterator[Setting]:
    """Every settings file that is there. `managed` replaces the place of the administrator's file, client name -> path."""
    plat = "darwin" if sys.platform == "darwin" else "linux"
    for c in CLIENTS:
        places = [("user", home / p) for p in c.user] + [("project", d / p) for d in project_dirs for p in c.project]
        if m := (managed or {}).get(c.name, c.managed.get(plat) if managed is None else None):
            places.append(("managed", Path(m)))
        if managed is None and plat == "darwin" and c.name == "Claude Code":
            places.append(("managed", Path(PROFILE)))
        once: dict[Path, str] = {}
        for scope, path in places:
            once.setdefault(path, scope)  # the home directory can be one of the projects
        for path, scope in once.items():
            if s := _read(c.name, scope, path):
                yield s


def _maps(x) -> list[tuple[str, dict]]:
    return [(str(k), v) for k, v in x.items() if isinstance(v, dict)] if isinstance(x, dict) else []


def addresses(s: Setting) -> list[tuple[str, str]]:
    """(name of the setting, address) of every model address in this file."""
    d, out = s.data, []
    env = d.get("env") if isinstance(d.get("env"), dict) else {}
    out += [(k, str(v)) for k, v in env.items() if k in BASE_VARS]
    out += [(k, v) for k, v in d.get("", []) if v and (k in BASE_VARS or k in ("apiBase", "openai-api-base", "anthropic-api-base"))]
    if s.client == "Codex":
        out += [(k, str(d[k])) for k in ("openai_base_url", "chatgpt_base_url") if d.get(k)]
        out += [(f"model_providers.{n}.base_url", str(p["base_url"])) for n, p in _maps(d.get("model_providers")) if p.get("base_url")]
    if s.client == "OpenCode":
        for section, options in (("providers", "settings"), ("provider", "options")):  # the present form and an older one
            for n, p in _maps(d.get(section)):
                o = p.get(options) if isinstance(p.get(options), dict) else {}
                out += [(f"{section}.{n}.baseURL", str(o["baseURL"]))] if o.get("baseURL") else []
    if s.client == "Continue":
        out += [("apiBase", str(m["apiBase"])) for m in d.get("models") or [] if isinstance(m, dict) and m.get("apiBase")]
    return out


def servers(s: Setting) -> list[tuple[str, dict, str]]:
    """(name, definition with command (text), args and url, project directory or "") of the MCP servers in this file.
    Claude Code also keeps servers for each project in the user's file."""
    d, found = s.data, []
    if s.client == "Codex":
        found = [(n, x, "") for n, x in _maps(d.get("mcp_servers"))]
    elif s.client == "OpenCode":
        mcp = d.get("mcp") if isinstance(d.get("mcp"), dict) else {}
        found = [(n, x, "") for n, x in _maps(mcp.get("servers") if isinstance(mcp.get("servers"), dict) else mcp)]
    else:
        found = [(n, x, "") for n, x in _maps(d.get("mcpServers"))]
        for where, cfg in _maps(d.get("projects")):
            found += [(n, x, where) for n, x in _maps(cfg.get("mcpServers"))]
    out = []
    for name, x, where in found:
        if isinstance(x.get("command"), list) and x["command"]:  # OpenCode: the program and its arguments in one list
            x = {**x, "command": str(x["command"][0]), "args": [str(a) for a in x["command"][1:]]}
        out.append((name, x, where))
    return out
