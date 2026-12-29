"""K02 What a person asks for: the text of `affected` and `removal start`, and which places an answer is about.

A package, a plugin, an address or a key can be in more places than anybody reads. So "nothing found" is never "on no computer": it is "not found in the places that were read", and READS names them and what is not read.
READS comes from the lists that the collector works with, so that it cannot name a place that is not read."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote

from security_policies.client_settings import CLIENTS, PROJECTS
from security_policies.provider_catalog import CREDENTIAL_FILES
from . import browser_extensions, version_ranges
from .client_catalog import LOCAL_MARKERS, MCP_FILES
from .endpoint_collector import EXTENSIONS, HIDDEN, PLACES, POSSIBLE, SHELL_FILES, SITES, USER_NPM, USER_PYTHON

REGISTRIES = ("npm", "pypi", "brew")
KINDS = {"mcp", "skill", "client", "endpoint", "package", "editor", "credential", "key", "plugin", "extension", "browser"}  # `extension` does not say of what: Node.js can be publisher.name in an editor, and the name that a browser shows
PREFIX = re.compile(r"([A-Za-z][\w+-]*)\s*:(?!//)\s*")
PREFIXES = re.compile(r"(?:[A-Za-z][\w .+-]*:(?!//)\s*)*")  # also what is no word of ours: `edge:`, or `edge  extension browser:` as the answer prints it
_PART = r"[A-Za-z0-9._][A-Za-z0-9._+-]*"
# The names that the collectors and the import write. A first part with a dot is the host of an address
FORM = re.compile(rf"npm:(?:@{_PART}/)?{_PART}|(?:pypi|brew):{_PART}|@{_PART}/{_PART}|(?:(?!(?:{'|'.join(REGISTRIES)})/)[A-Za-z0-9_][A-Za-z0-9_-]*/)?{_PART}", re.I)
# What stands after the @ and is read as a version: 1.0.16, v2, 1.x, 1.0.0-beta.2. The author of an extension chooses its identifier, so whatever else could be a domain (7-zip.org, deadbeef, 1.0.0-a.example) is read as one
VERSION = re.compile(r"v?\d+(?:\.\d+)*(?:\.[x*])?(?:-(?:alpha|beta|rc|next|canary|preview|dev)(?:[.-]?\d+)*)?", re.I)
EDITOR = re.compile(r"[a-z0-9][a-z0-9-]*\.[a-z0-9][a-z0-9._-]*", re.I)  # publisher.name, the only form of an extension of an editor


def _join(places) -> str:
    return "、".join(dict.fromkeys(places))


def _everywhere(kind: str, own: list[str]) -> str:
    return _join([p for x in PLACES.values() for p in x[kind]] + [f"~/{p}" for p in own])


def _projects(places) -> str:
    """Of projects only the ones that Claude Code and Codex have written down. The home directory can be one of them."""
    return f"还有主目录、Claude Code 和 Codex 记录过的项目里的：{_join(places)}（一台设备超过 {PROJECTS} 个项目时，算没有读全）"


_MCP = _join(f"~/{p}" for files in MCP_FILES.values() for p in files) + "，" + _projects(p for c in CLIENTS if c.name in MCP_FILES for p in c.project if not p.endswith(".env"))
_MCP_NOT = "其他客户端的 MCP 配置（包括 Continue、Claude Desktop 和 VS Code 自己的），Claude Code 的 managed-mcp.json，没有记录过的项目，插件写在单独文件里的 MCP 服务，写法不是对象的 MCP 配置"
_SETTINGS = lambda clients: _join(f"~/{p}" for c in clients for p in c.user) + f"，{_projects(p for c in clients for p in c.project)}，{_join(f'~/{p}' for p in SHELL_FILES)}"
_SHELL_NOT = "启动文件中不在行首的赋值，被同一文件后面一行替换的赋值，启动文件引用的其他文件"
# For each kind: (the places that are read, what is not read). No kind has one place that is the only one: also the table chrome_extensions of osquery reads a fixed list of profile directories
# (osquery/tables/applications/chrome/utils.cpp, read on 2026-12-27) and not one that was given with --user-data-dir. So "nothing found" is never "on no computer"
READS = {
    "package": (f"npm 的全局目录（{_everywhere('npm', USER_NPM)}），npx 的缓存（~/.npm/_npx）中直接启动的包，下列目录里各个 Python 版本或工具的 {' 和 '.join(SITES)}（{_everywhere('python', USER_PYTHON)}），Homebrew 的 Cellar 和 Caskroom（{_everywhere('brew', [])}），"
                f"MCP 配置中用 npx、uvx 等启动的包（{_MCP}），Claude Code 插件自带的 MCP 配置，OpenCode 配置中的插件。macOS 和 Linux 各读自己有的目录",
                f"{_MCP_NOT}，看不懂的启动命令和套在另一个程序里的启动命令（例如 uv run、python -m、deno、脚本），项目中的依赖，随别的包装上的依赖，用旧格式（egg-info）安装的 Python 包，uvx、bunx 和 pnpm dlx 的缓存，pnpm、yarn、Volta、pyenv、conda 和 python.org 安装的全局包，上面没有列出的其他目录，包括用环境变量或配置改到别处的目录"),
    "editor": (f"{_join(f'~/{p}' for p in EXTENSIONS.values())}，以及主目录中其他编辑器的 ~/.<编辑器>/extensions", "便携版编辑器，用 --extensions-dir 指定的目录，JetBrains 等其他编辑器"),
    "plugin": ("Claude Code 的 ~/.claude/plugins/installed_plugins.json，OpenCode 的配置", "其他客户端的插件，用 --plugin-dir 等参数临时加载的插件。插件要写成 plugin:市场/名称"),
    "skill": (f"{_join(f'~/{p}' for c in CLIENTS for p in c.skills)}，{_projects(p for c in CLIENTS for p in c.skills)}，Claude Code 插件中的 skills 目录", "其他目录。Skill 的名称是使用者自己写的，同一个 Skill 可以用别的名称，查内容指纹更准"),
    "mcp": (_MCP, f"{_MCP_NOT}。MCP 服务的名称是使用者自己写的，用 npx 或 uvx 启动的服务按包名记录，改查 npm: 或 pypi: 加包名"),
    "client": (f"主目录中这些客户端留下的配置：{_join(x.replace(' ', '-') for x in LOCAL_MARKERS)}", "其他客户端，没有在主目录留下配置的客户端"),
    "endpoint": (_SETTINGS([c for c in CLIENTS if c.address]), f"Cursor 等不把模型地址写在文件里的客户端，MCP 服务的地址，含有变量的地址，{_SHELL_NOT}，这些文件中采集器不认识的字段，没有记录过的项目，其他方式设置的环境变量"),
    "key": (f"最外层的变量和 env：{_SETTINGS(CLIENTS)}", f"钥匙串，其他文件，没有记录过的项目，MCP 服务和模型条目自己的密钥，{_SHELL_NOT}，其他方式设置的环境变量。采集器不认识的变量名记为 other-variable，不能按原名查"),
    "credential": (_join(f"~/{p}" for p in CREDENTIAL_FILES) + "，以及记录过的项目中的 .npmrc", "钥匙串和其他文件"),
    "digest": ("Skill、插件和本机 MCP 服务的内容指纹", "软件包、编辑器插件和浏览器插件没有内容指纹，要写名称和版本查。文件过大的 Skill 和插件也没有"),
    "browser": ("Fleet 的 chrome_extensions 表和 ai_tools 表", "采集器不读浏览器插件。Fleet 只看浏览器默认的配置目录，chrome_extensions 不含 Firefox 和 Safari，ai_tools 只有它认作 AI 的插件。不能按显示名称查，写 browser:插件的编号"),
    "": ("采集器和 Fleet 记录的软件包、MCP 服务、插件、Skill、编辑器插件、客户端、模型地址和凭证的名称", "没有写清楚查的是什么，每一类各有没有读的位置，写清楚类别时会列出。写 npm:包名、pypi:包名、plugin:市场/名称、editor:发布者.名称、browser:浏览器插件的编号、client:Claude-Code，或内容指纹。不能按显示名称或网址查"),
}


@dataclass(frozen=True)
class Question:
    how: str  # "digest" or "name"
    names: tuple[str, ...]  # what to look for among the components
    version: str | None  # or a range
    extensions: dict[str, str | None]  # each way to read it as an extension of a browser, with the version or range
    kind: str  # what it is about, a key of READS

    def can_be(self, item: dict) -> bool:
        """Whether something that could not be read, see report_store.unreadable(), can be what the person asks for."""
        if self.how == "digest":
            return not item["digest"] and item["kind"] in ("skill", "plugin")
        return item["problem"] in (HIDDEN, POSSIBLE) and self.kind in ("package", "plugin", "") or item["problem"] == "invalid-manifest" and item["kind"] == "extension" and self.kind in ("editor", "")


def scope(kind: str) -> str:
    """What an answer covers. It stands with every answer: also when one computer has it, it says nothing about the others."""
    read_, not_read = READS[kind]
    return f"没有找到，只说明读过的位置里没有，不能说设备上没有。读过的位置：{read_}。没有读的：{not_read}。没有采集器的设备只看 Fleet 的结果"


def _component(text: str) -> tuple[str, str]:
    """(name, version or range or "")."""
    if m := re.fullmatch(r"(pypi:[\w.-]+)(?:\[[\w.,-]*\])?\s*((?:[=!~]=|[<>]).+)", text):  # as pip writes it
        text = f"{m[1]}@{m[2]}"
    name, at, version = text.rpartition("@")
    if not name or name.endswith(("/", ":")):  # the only @ belongs to the scope
        name, at, version = text, "", ""
    if not re.fullmatch(r"[\w@:./ +-]{1,200}", name) or (at and not version):
        raise ValueError(f"看不懂 {text[:80]!r}。写 名称、名称@版本，或内容指纹（至少 12 位十六进制）")
    if name.startswith("pypi:"):
        name = _pypi(name)
    if version and name.partition(":")[0] in ("npm", "pypi"):
        version_ranges.matcher(name.partition(":")[0], version)
    return name, version


def _pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def read(ref: str) -> Question:
    """`npm:postmark-mcp@^1.0.16`, `pypi:pkg>=1.0,<2`, `@scope/pkg`, `plugin:market/name@1.2`, `browser:<identifier>`, or a fingerprint of at least 12 hex digits."""
    text = ref.strip()
    if re.fullmatch(r"[0-9a-f]{12,64}", text):
        return Question("digest", (text,), None, browser_extensions.readings(text), "browser" if browser_extensions.CERTAIN.fullmatch(text) else "digest")
    rest, kinds, registry = text, set(), ""
    while (m := PREFIX.match(rest)) and m[1].lower() in KINDS:
        kinds.add(m[1].lower())
        rest = rest[m.end():]
    if m and m[1].lower() in REGISTRIES:
        registry = m[1].lower()
        rest = f"{registry}:{rest[m.end():]}"
    if "client" in kinds:
        rest = rest.replace(" ", "-")  # as the collector writes it
    try:
        name, version = _component(rest)
    except ValueError as e:
        if registry:
            raise
        name, version, wrong = "", "", e
    # No version has a slash, so that is an address. A formula of brew can have an @ in its name: python@3.12
    strange = not FORM.fullmatch(name) or "/" in version or registry == "brew" and bool(version)
    body = "" if registry else rest[PREFIXES.match(rest).end():]
    pieces = [body, *(re.split(r"[\s/?#&=]+", unquote(text)) if strange and not registry else ())]  # an identifier inside an address
    extensions = {k: v for piece in reversed(pieces) for k, v in browser_extensions.readings(piece).items()}
    if not name and not extensions:
        raise wrong
    certain = any(browser_extensions.CERTAIN.fullmatch(x) for piece in pieces for x in (piece, piece.rpartition("@")[0]))
    word = body.rpartition("@")[2]
    scoped = rest.startswith("@") and "/" in rest
    if "browser" in kinds or not name:  # it can be nothing else
        return Question("name", (next(iter(extensions), f"browser:{rest}"),), None, extensions, "browser")
    if certain or extensions and (None not in extensions.values() or not kinds & KINDS - {"extension"} and not VERSION.fullmatch(word)):
        kind = "browser"
    elif registry or scoped:
        kind = "package"
    elif "extension" in kinds:
        kind = "editor" if EDITOR.fullmatch(name) else ""
    else:
        kind = next((k for k in READS if k in kinds), "")
    names = [name]
    if not registry and re.fullmatch(_PART, name) and not kinds - {"mcp", "package"} and _pypi(name) != name.lower():
        names.append(f"pypi:{_pypi(name)}")  # PyPI has one spelling for Some_Pkg and some.pkg
    return Question("name", tuple(names), version or None, extensions, kind)
