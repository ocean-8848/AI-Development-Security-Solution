"""K04 what a person hands in to the registry: a Skill, a Claude Code plugin or one MCP server. Which one it is, what it says about itself, and what no hash of it covers.

The fields of plugin.json are the ones in https://code.claude.com/docs/en/plugins/manifest-reference, read on 2026-12-27."""
from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

from inspection_runtime.data_types import existing, printable
from inspection_runtime.state_store import canonical
from security_policies.package_reference import arguments_of, host_of, packages_of
from .client_config import servers_in

SKILL, PLUGIN, MCP = "skill", "plugin", "mcp"
MANIFEST = ".claude-plugin/plugin.json"
SERVERS = ".mcp.json"  # an MCP server is kept as a folder with this one file, and that already is a complete plugin
_NAME = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")
# Parts that start a program without a call from anybody, besides hooks: the place where Claude Code looks, and the field of the manifest
_STARTS = {"monitors": "monitors/monitors.json", "lspServers": ".lsp.json"}


class RegistryError(ValueError):
    pass


def kind_of(src: Path) -> str:
    if existing(src).is_file():
        return MCP
    if (src / MANIFEST).is_file():  # first: with a manifest the client loads the whole folder, also when a SKILL.md is in it
        return PLUGIN
    if (src / "SKILL.md").is_file():
        return SKILL
    raise RegistryError(f"没有认出组件。Skill 的目录有 SKILL.md，插件的目录有 {MANIFEST}，MCP Server 是一个只写了它自己的 JSON 文件")


def checked_name(name, what: str) -> str:
    if not isinstance(name, str) or not _NAME.fullmatch(name) or len(name) > 64:
        raise RegistryError(f"{what} 需要有效的 name，也就是名称：小写字母、数字和连字符，最多 64 个字符")
    return name


def _json(path: Path) -> dict:
    """Strict, as the client reads it: a file with comments would be judged here and not load there."""
    try:
        doc = json.loads(path.read_text("utf-8"))
    except (ValueError, RecursionError) as e:
        raise RegistryError(f"无法读取 {path.name}：不是有效的 JSON") from e
    if not isinstance(doc, dict):
        raise RegistryError(f"无法读取 {path.name}：内容不是对象")
    return doc


def server_file(src: Path) -> str:
    """The text that is kept for an MCP server. Nothing else of the file counts, so nothing else is approved."""
    found = servers_in(_json(src), True)
    if len(found) != 1:
        raise RegistryError(f"文件中要正好有一个 MCP Server，现在有 {len(found)} 个。每个 Server 单独评审")
    (name, server), = found.items()
    checked_name(name, "MCP Server")
    if "url" in server:
        if not isinstance(server["url"], str) or not re.fullmatch(r"https://[^\s]+", server["url"]):
            raise RegistryError("远程 MCP Server 的地址必须以 https:// 开头，且不含空白")
        if server.get("type") not in ("http", "sse", "streamable-http"):  # Claude Code takes an entry without it for a local program and skips it
            raise RegistryError("远程 MCP Server 要写 type：http 或 sse")
    elif not isinstance(server.get("command"), str) or not server["command"].strip():
        raise RegistryError("MCP Server 需要 command 或 url")
    return canonical({"mcpServers": {name: server}})


def front_matter(text: str) -> dict:
    m = re.match(r"\A---\n([\s\S]*?)\n---", text)
    d = yaml.safe_load(m[1]) if m else None
    return d if isinstance(d, dict) else {}


def tool_names(said) -> set[str]:
    return {str(x).strip() for x in (said if isinstance(said, list) else str(said or "").split(",")) if str(x).strip()}


def _listed(v) -> list:
    return v if isinstance(v, list) else [] if v is None else [v]


def servers(root: Path, kind: str) -> dict[str, dict]:
    """The MCP servers that the client starts with this component. A Skill starts none."""
    if kind == SKILL:
        return {}
    out = servers_in(_json(root / SERVERS), True) if (root / SERVERS).is_file() else {}
    for v in _listed(_json(root / MANIFEST).get("mcpServers")) if kind == PLUGIN else ():
        if isinstance(v, dict):
            more = servers_in({"mcpServers": v})
        elif isinstance(v, str) and v.startswith("./") and v.endswith("mcp.json") and ".." not in v and (root / v).is_file():
            more = servers_in(_json(root / v), True)
        else:  # a bundle or an address is loaded on the computer of the user: nobody here has seen it. The scan reads a list of servers only in a file of this name
            raise RegistryError(f"插件的 MCP Server 写在 plugin.json 里，或写在插件中名称以 mcp.json 结尾的文件里：{printable(str(v))}")
        for n, s in more.items():  # the client takes the last one of a name. Judge all of them, so that nothing depends on the order
            out[n if out.get(n, s) == s else f"{n}（{len(out) + 1}）"] = s
    return out


def _not_in_the_hash(name: str, server: dict) -> str:
    if url := server.get("url"):
        return f"MCP Server {name} 运行在 {host_of(str(url)) or '无法读取的地址'}。哈希不包含它的内容，批准后它可以改变，评审时确认由谁负责"
    if packages := packages_of(server)[0]:
        return f"MCP Server {name} 启动时下载 {'、'.join(f'{p}@{v}' for _, p, v in packages)}。哈希只固定版本号"
    line = " ".join([str(server.get("command")), *arguments_of(server)])
    return "" if "${CLAUDE_PLUGIN_ROOT}" in line else f"MCP Server {name} 启动本机的程序：{line}。它不在组件中，哈希不包含它"


def describe(root: Path, kind: str, version: str, description: str = "") -> dict:
    """What a component says about itself, and what the reviewer has to look at. `root` has the exact files that will be signed."""
    gaps, hooks, tools = [], [], ""
    if kind == SKILL:
        head = front_matter((root / "SKILL.md").read_text("utf-8", "replace"))
        name, description, tools = head.get("name"), head.get("description"), head.get("allowed-tools") or head.get("allowed_tools") or ""
    elif kind == PLUGIN:
        head = _json(root / MANIFEST)
        name, description = head.get("name"), head.get("description")
        if head.get("version") not in (None, version):  # Claude Code compares the version of the manifest, so users would stay on the old copy
            raise RegistryError(f"plugin.json 的版本是 {printable(str(head['version']))}，提交的版本是 {version}。两者要相同")
        if head.get("hooks"):
            hooks = [MANIFEST, *(v.removeprefix("./") for v in _listed(head["hooks"]) if isinstance(v, str))]
        more = head.get("experimental") if isinstance(head.get("experimental"), dict) else {}
        if starts := [x for field, file in _STARTS.items() for x in ([field] if head.get(field) or more.get(field) else []) + ([file] if (root / file).exists() else [])]:
            gaps.append(f"插件会自动启动程序：{'、'.join(starts)}，评审时逐个确认")
        if head.get("dependencies"):
            gaps.append(f"插件还会安装：{printable(canonical(head['dependencies']))}，确认它们也已批准")
        said: set[str] = set()
        for p in sorted(root.rglob("*.md")):
            try:
                head = front_matter(p.read_text("utf-8", "replace"))
            except yaml.YAMLError:
                gaps.append(f"无法读取 {printable(p.relative_to(root).as_posix())} 开头的声明")
                continue
            said |= tool_names(head.get("allowed-tools") or head.get("allowed_tools") or head.get("tools"))
        tools = sorted(said)
    else:
        (name,) = servers(root, kind)
        gaps.append("没有启动这个 MCP Server，它的工具清单没有检查")
    checked_name(name, {SKILL: "SKILL.md", PLUGIN: "plugin.json", MCP: "MCP Server"}[kind])
    if not description:
        raise RegistryError("MCP Server 用 --description 写明用途" if kind == MCP else f"{'SKILL.md' if kind == SKILL else 'plugin.json'} 需要 description")
    for n, s in servers(root, kind).items():
        if loose := [p for _, p, v in packages_of(s)[0] if v is None]:  # the next start would run other code than the one that was approved
            raise RegistryError(f"MCP Server {printable(n)} 的包没有锁定到精确版本：{printable('、'.join(loose))}。批准后内容会变，写成 名称@x.y.z 再提交（SCM-06）")
        if note := _not_in_the_hash(n, s):
            gaps.append(printable(note, 400))
    return {"name": name, "description": str(description), "tools": tools, "hooks": hooks, "gaps": gaps}
