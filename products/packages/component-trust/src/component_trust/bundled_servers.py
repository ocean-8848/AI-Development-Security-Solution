"""K04 the MCP servers that a component brings, read exactly as Claude Code reads them, and what each of them runs on the computer of the user.

A layout that only another client knows is refused: the client ignores it, and a reviewer who sees it believes that nothing else is there.
The fields are the ones in https://code.claude.com/docs/en/mcp, read on 2026-12-27."""
from __future__ import annotations

import json
import re
from pathlib import Path

from inspection_runtime.data_types import printable
from security_policies.package_reference import arguments_of, host_of, packages_of, published
from security_policies.redaction import redact_sensitive

SKILL, PLUGIN, MCP = "skill", "plugin", "mcp"
MANIFEST = ".claude-plugin/plugin.json"
SERVERS = ".mcp.json"  # an MCP server is kept as a folder with this one file, and that already is a complete plugin
_ROOT = "${CLAUDE_PLUGIN_ROOT}/"
_PLACES = {"CLAUDE_PLUGIN_ROOT", "CLAUDE_PLUGIN_DATA", "CLAUDE_PROJECT_DIR"}  # variables that only say where a folder is
_INTERPRETERS = {"node", "python", "python3", "bash", "sh", "ruby", "deno", "bun"}
_KNOWN = {"type", "command", "args", "env", "url", "headers", "headersHelper", "timeout", "alwaysLoad", "oauth"}


class RegistryError(ValueError):
    pass


def said(text: object, limit: int = 160) -> str:
    """Submitted text in a message: without secrets. First the secrets, then the length, because half a token is not recognised."""
    return printable(redact_sensitive(str(text), "L4")[0], limit)


def strict_json(data: bytes):
    """One text, one meaning for every program, or a ValueError. Python alone also takes NaN, which makes Claude Code refuse the whole file, and hides the first one of two equal names."""
    def once(pairs: list[tuple]) -> dict:
        if len(d := dict(pairs)) != len(pairs):
            raise ValueError("a name twice")
        return d
    doc = json.loads(data.decode("utf-8"), object_pairs_hook=once)
    json.dumps(doc, ensure_ascii=False, allow_nan=False).encode("utf-8")  # refuses NaN, a number that became infinite, and half a Unicode character
    return doc


def read_json(path: Path) -> dict:
    """Strict: a file with comments would be judged here and not load at the client."""
    try:
        doc = strict_json(path.read_bytes())
    except (ValueError, RecursionError) as e:
        raise RegistryError(f"无法读取 {path.name}：不是有效的 JSON，或有重复的名称、NaN、不完整的 Unicode 字符") from e
    if not isinstance(doc, dict):
        raise RegistryError(f"无法读取 {path.name}：内容不是对象")
    return doc


def checked_server(name: str, s: object) -> dict:
    """One entry, or a refusal. The client decides by `type`, and an entry without it is a local program, also when a `url` stands there."""
    no = lambda why: RegistryError(f"MCP Server {said(name)}：{why}")
    if not isinstance(s, dict):
        raise no("内容不是对象。插件的 .mcp.json 只写 mcpServers，或在最上层直接写各个 Server")
    if "url" in s and "command" in s:
        raise no("command 和 url 只能写一个")
    if "url" in s:
        if s.get("type") not in ("http", "sse", "streamable-http", "ws"):  # Claude Code takes an entry without it for a local program and skips it
            raise no("远程的 Server 要写 type：http、sse 或 ws")
        if not isinstance(s["url"], str) or not s["url"].strip():
            raise no("url 要是文字")
    elif s.get("type", "stdio") != "stdio" or not isinstance(s.get("command"), str) or not s["command"].strip():
        raise no("需要 command 或 url，并与 type 一致")
    if not isinstance(s.get("args", []), list) or not all(isinstance(a, str) for a in s.get("args", [])) or not isinstance(s.get("env", {}), dict) or not isinstance(s.get("headers", {}), dict):
        raise no("args 要是文字的列表，env 和 headers 要是对象")
    # ${NAME} and ${NAME:-default} get their value on the computer of the user: nobody here can say which program or address that is, also when a package runner is only the default
    for field, texts in (("command", [s.get("command", "")]), ("args", s.get("args", [])), ("url", [s.get("url", "")]), ("headersHelper", [s.get("headersHelper", "")])):
        if odd := [v for t in texts for v in re.findall(r"\$\{([^}]*)", str(t)) if field == "url" or v not in _PLACES]:
            raise no(f"{field} 中不能有变量 {said(odd[0])}。启动的程序、参数和地址要写成固定的值，令牌放进 env 或 headers")
    if "headersHelper" in s:
        if "url" not in s or not isinstance(s["headersHelper"], str):
            raise no("headersHelper 要是文字，而且只用于远程的 Server")
        line = re.sub(r"[()`]", " ; ", s["headersHelper"]) + " "  # what stands in $( ) is a command of its own
        if packages_of({"command": "sh", "args": ["-c", line]})[0]:  # the code of the package would be read by nobody
            raise no("headersHelper 不能下载软件包。写成本机的程序，或插件中的脚本")
    return s


def _entries(doc: dict) -> dict[str, dict]:
    """`mcpServers` when it is there, and else every key at the top: this is what the client does. Beside `mcpServers` it ignores everything, so nothing may stand there."""
    if "mcpServers" in doc:
        if not isinstance(doc["mcpServers"], dict):
            raise RegistryError("MCP Server 的文件中，mcpServers 要是对象")
        if more := doc.keys() - {"mcpServers", "$schema"}:
            raise RegistryError(f"MCP Server 的文件中，mcpServers 旁边不能有其他内容：{said('、'.join(sorted(more)))}")
        doc = doc["mcpServers"]
    return {n: checked_server(n, s) for n, s in doc.items() if n != "$schema"}


def servers(root: Path, kind: str) -> dict[str, dict]:
    """The MCP servers that the client starts with this component. A Skill starts none."""
    if kind == SKILL:
        return {}
    if odd := next((p.name for p in root.iterdir() if p.name.lower() == SERVERS != p.name), None):
        raise RegistryError(f"{said(odd)} 的大小写不对。有些电脑会把它当作 {SERVERS}，改成这个名称")
    out = _entries(read_json(root / SERVERS)) if (root / SERVERS).is_file() else {}
    listed = read_json(root / MANIFEST).get("mcpServers") if kind == PLUGIN else None
    for v in listed if isinstance(listed, list) else [] if listed is None else [listed]:
        if isinstance(v, dict):
            more = _entries({"mcpServers": v})
        elif isinstance(v, str) and v.startswith("./") and v.endswith("mcp.json") and ".." not in v and (root / v).is_file():
            more = _entries(read_json(root / v))
        else:  # a bundle or an address is loaded on the computer of the user: nobody here has seen it. The scan reads a list of servers only in a file of this name
            raise RegistryError(f"插件的 MCP Server 写在 plugin.json 里，或写在插件中名称以 mcp.json 结尾的文件里：{said(v)}")
        for n, s in more.items():  # the client takes the last one of a name. Judge all of them, so that nothing depends on the order
            out[n if out.get(n, s) == s else f"{n}（{len(out) + 1}）"] = s
    return out


def _package(name: str) -> str:
    return name if published(name) else "一个地址或路径"  # an address can have a token in it that no pattern knows


def refuse_unpinned(name: str, server: dict) -> None:
    if loose := [p for _, p, v in packages_of(server)[0] if v is None or not published(p)]:  # the next start would run other code than the one that was approved
        raise RegistryError(f"MCP Server {said(name)} 的包没有锁定到精确版本：{said('、'.join(map(_package, loose)))}。批准后内容会变，写成 名称@x.y.z 再提交（SCM-06）")


def _in_component(root: Path, word: str) -> bool:
    return word.startswith(_ROOT) and ".." not in word and (root / word.removeprefix(_ROOT)).is_file()


def notes(root: Path, name: str, s: dict) -> list[str]:
    """What no hash of the component covers. The variable of the plugin somewhere in the line proves nothing: the program, or the script of an interpreter, has to be a file of the component."""
    who, args, out = f"MCP Server {said(name)}", arguments_of(s), []
    line = said(" ".join([str(s.get("command")), *args]), 400)
    if "url" in s:
        out.append(f"{who} 运行在 {host_of(s['url']) or '无法读取的地址'}。哈希不包含它的内容，批准后它可以改变，评审时确认由谁负责")
        if "headersHelper" in s:
            out.append(f"{who} 每次连接时，还在本机的 shell 中运行 headersHelper：{said(s['headersHelper'], 400)}。评审时确认这条命令")
    elif packages := packages_of(s)[0]:
        out.append(f"{who} 的启动命令是 {line}。它下载 {said('、'.join(f'{_package(p)}@{v}' for _, p, v in packages))}，哈希只固定版本号")
    elif not _in_component(root, s["command"]) and not (s["command"] in _INTERPRETERS and args and _in_component(root, args[0])):
        out.append(f"{who} 启动本机的程序：{line}。它不在组件中，哈希不包含它")
    if s.get("env"):  # NODE_OPTIONS or PATH can load another program than the one that the command names
        out.append(f"{who} 设置环境变量 {said('、'.join(sorted(s['env'])), 400)}。有些变量会改变启动的程序，评审时逐个确认")
    if other := sorted(s.keys() - _KNOWN):
        out.append(f"{who} 有本工具不认识的字段：{said('、'.join(other))}，评审时查官方说明")
    return out
