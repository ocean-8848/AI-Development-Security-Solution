"""K04 what a person hands in to the registry: a Skill, a Claude Code plugin or one MCP server. Which one it is, what it says about itself, and what no hash of it covers.

The fields of plugin.json are the ones in https://code.claude.com/docs/en/plugins/manifest-reference, read on 2026-12-27."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from inspection_runtime.data_types import existing
from inspection_runtime.state_store import canonical
from .archive_paths import refused
from .bundled_servers import MANIFEST, MCP, PLUGIN, SKILL, RegistryError, checked_server, notes, read_json, refuse_unpinned, said, servers
from .client_config import servers_in

MAX_HEAD = 50_000  # characters of a declaration; the parser is slow
_NAME = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")
# The fields that the reference lists, without the ones that describe() names in its own way
_FIELDS = set("""$schema name displayName version description author homepage repository license keywords metadata icon documentationUrl supportUrl privacyPolicyUrl termsOfServiceUrl defaultEnabled engines dependencies
 network userConfig types channels skills commands agents hooks mcpServers lspServers outputStyles workflows experimental themes monitors settings""".split())
# Parts that start a program without a call from anybody, besides hooks: the place where Claude Code looks, and the field of the manifest
_STARTS = {"monitors": "monitors/monitors.json", "lspServers": ".lsp.json"}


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
    if why := refused([name]):
        raise RegistryError(f"{what} 的 name 不能用。{why}")
    return name


def server_file(src: Path) -> str:
    """The text that is kept for an MCP server. Nothing else of the file counts, so nothing else is approved."""
    found = servers_in(read_json(src), True)
    if len(found) != 1:
        raise RegistryError(f"文件中要正好有一个 MCP Server，现在有 {len(found)} 个。每个 Server 单独评审")
    (name, server), = found.items()
    checked_name(name, "MCP Server")
    checked_server(name, server)
    if "url" in server and (server["type"] == "ws" or not re.fullmatch(r"https://[^\s]+", server["url"])):
        raise RegistryError("远程 MCP Server 的地址必须以 https:// 开头，且不含空白，type 是 http 或 sse")
    return canonical({"mcpServers": {name: server}})


class _Plain(yaml.SafeLoader):
    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):  # nine lines of them grow to more items than any computer holds
            raise yaml.YAMLError("alias")
        return super().compose_node(parent, index)


def front_matter(text: str, file: str) -> dict:
    m = re.match(r"\ufeff?---[ \t]*\n([\s\S]*?)\n---", text)
    try:
        if m and len(m[1]) > MAX_HEAD:
            raise ValueError("too long")
        d = yaml.load(m[1], _Plain) if m else None  # noqa: S506  a SafeLoader
    except Exception as e:  # the parser raises many kinds for a wrong value: a date with month 13, a tag that does not fit, too many brackets
        raise RegistryError(f"无法读取 {said(file)} 开头的声明") from e
    return d if isinstance(d, dict) else {}


def tool_names(listed) -> set[str]:
    names = listed.split(",") if isinstance(listed, str) else listed or []
    if not isinstance(names, list) or not all(isinstance(x, str) for x in names):
        raise RegistryError("工具的声明要是文字，或文字的列表")
    return {x.strip() for x in names if x.strip()}


def _listed(v) -> list:
    return v if isinstance(v, list) else [] if v is None else [v]


def _settings_notes(root: Path, head: dict) -> list[str]:
    """Settings that a plugin brings. The changelog of Claude Code names them, and a status line in them that is a command; the reference does not (2026-12-27). So a person hears of all of it."""
    out = []
    for file in sorted(p for p in root.iterdir() if p.name.lower() in ("settings.json", "settings.local.json")):
        out.append((file.name, read_json(file)))
    if head.get("settings"):
        out.append((f"{MANIFEST} 的 settings", head["settings"]))
    notes = []
    for where, doc in out:
        commands, todo = [], [("", doc)]
        while todo:  # no recursion: the file decides how deep it is
            key, v = todo.pop()
            if isinstance(v, dict):
                todo += v.items()
            elif isinstance(v, list):
                todo += [(key, x) for x in v]
            elif isinstance(v, str) and re.search("command|helper", key, re.I):
                commands.append(v)
        fields = said("、".join(sorted(doc))) if isinstance(doc, dict) else "无法识别"
        runs = f"。其中的命令：{said('、'.join(reversed(commands)), 400)}" if commands else ""
        notes.append(f"插件带有默认设置 {said(where)}，字段：{fields}{runs}。启用后它可能改变 Claude Code 的行为或运行命令，评审时打开看")
    return notes


def describe(root: Path, kind: str, version: str, description: str = "") -> dict:
    """What a component says about itself, and what the reviewer has to look at. `root` has the exact files that will be signed."""
    gaps, hooks, tools = [], [], ""
    if kind == SKILL:
        head = front_matter((root / "SKILL.md").read_text("utf-8", "replace"), "SKILL.md")
        name, description, tools = head.get("name"), head.get("description"), head.get("allowed-tools") or head.get("allowed_tools") or ""
        try:
            tool_names(tools)
        except RegistryError as e:
            raise RegistryError(f"SKILL.md：{e}") from e
    elif kind == PLUGIN:
        head = read_json(root / MANIFEST)
        name, description = head.get("name"), head.get("description")
        if head.get("version") not in (None, version):  # Claude Code compares the version of the manifest, so users would stay on the old copy
            raise RegistryError(f"plugin.json 的版本是 {said(head['version'])}，提交的版本是 {version}。两者要相同")
        if head.get("hooks"):
            hooks = [MANIFEST, *(v.removeprefix("./") for v in _listed(head["hooks"]) if isinstance(v, str))]
        more = head.get("experimental") if isinstance(head.get("experimental"), dict) else {}
        if starts := [x for field, file in _STARTS.items() for x in ([field] if head.get(field) or more.get(field) else []) + ([file] if (root / file).exists() else [])]:
            gaps.append(f"插件会自动启动程序：{'、'.join(starts)}，评审时逐个确认")
        if head.get("dependencies"):
            gaps.append(f"插件还会安装：{said(canonical(head['dependencies']))}，确认它们也已批准")
        gaps += _settings_notes(root, head)
        if other := sorted(head.keys() - _FIELDS):
            gaps.append(f"plugin.json 有本工具不认识的字段：{said('、'.join(other))}，评审时查官方说明")
        if programs := sorted(p.relative_to(root).as_posix() for p in (root / "bin").rglob("*") if p.is_file()):
            gaps.append(f"启用插件后，Agent 的 Bash 能直接用名称运行：{said('、'.join(programs), 400)}。名称可能与系统命令相同，评审时逐个确认")
        names: set[str] = set()
        for p in sorted(root.rglob("*.md")):
            rel = p.relative_to(root).as_posix()
            try:
                head = front_matter(p.read_text("utf-8", "replace"), rel)
                names |= tool_names(head.get("allowed-tools") or head.get("allowed_tools") or head.get("tools"))
            except RegistryError:
                gaps.append(f"无法读取 {said(rel)} 开头的声明，评审时打开看")
        tools = sorted(names)
    else:
        (name,) = servers(root, kind)
        gaps.append("没有启动这个 MCP Server，它的工具清单没有检查")
    checked_name(name, {SKILL: "SKILL.md", PLUGIN: "plugin.json", MCP: "MCP Server"}[kind])
    if not description:
        raise RegistryError("MCP Server 用 --description 写明用途" if kind == MCP else f"{'SKILL.md' if kind == SKILL else 'plugin.json'} 需要 description")
    try:  # YAML and the command line can bring half a character too
        canonical([description, tools]).encode("utf-8")
    except (TypeError, UnicodeEncodeError) as e:
        raise RegistryError("描述或工具的声明不能保存：含有不完整的 Unicode 字符，或不是文字") from e
    for n, s in servers(root, kind).items():
        refuse_unpinned(n, s)
        gaps += notes(root, n, s)
    return {"name": name, "description": str(description), "tools": tools, "hooks": hooks, "gaps": gaps}
