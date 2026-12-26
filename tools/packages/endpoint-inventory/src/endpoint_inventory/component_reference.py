"""K02 What a person asks for: the text of `affected` and `removal start`, and whether "nothing found" may be read as "on no computer".

One rule: only when the text says what it is, by a name that somebody else than the user of the computer gave: a registry, a marketplace, a publisher, the inventory's own list of clients.
The name of an MCP server and the directory of a Skill are what the user wrote, and a server that npx or uvx starts is stored under its package. They find something, and their silence says nothing. A fingerprint that nobody reported can belong to a package, which is reported without one. An address, an unknown prefix, a name with spaces, a bare name or `extension:` can mean something that was found under another name
or in a place that nobody read, such as a browser. Then the answer is "not known" and not "no"."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote

from . import browser_extensions, version_ranges
from .client_catalog import LOCAL_MARKERS, MCP_READ
from .endpoint_collector import HIDDEN

REGISTRIES = ("npm", "pypi", "brew")
EXACT = {"mcp", "skill", "client", "endpoint", "package", "editor", "credential", "key"}  # says what it is, so `name@word` is no extension
KINDS = EXACT | {"plugin", "extension", "browser"}  # `extension` does not say of what: Node.js can be publisher.name in an editor, and the name that a browser shows
PREFIX = re.compile(r"([A-Za-z][\w+-]*)\s*:(?!//)\s*")
PREFIXES = re.compile(r"(?:[A-Za-z][\w .+-]*:(?!//)\s*)*")  # also what is no word of ours: `edge:`, or `edge  extension browser:` as the answer prints it
_PART = r"[A-Za-z0-9._][A-Za-z0-9._+-]*"
# The names that the collectors and the import write. A first part with a dot is the host of an address
FORM = re.compile(rf"npm:(?:@{_PART}/)?{_PART}|(?:pypi|brew):{_PART}|@{_PART}/{_PART}|(?:(?!(?:{'|'.join(REGISTRIES)})/)[A-Za-z0-9_][A-Za-z0-9_-]*/)?{_PART}", re.I)
# What stands after the @ and is read as a version: 1.0.16, v2, 1.x, 1.0.0-beta.2. The author of an extension chooses its identifier, so whatever else could be a domain (7-zip.org, deadbeef, 1.0.0-a.example) is read as one
VERSION = re.compile(r"v?\d+(?:\.\d+)*(?:\.[x*])?(?:-(?:alpha|beta|rc|next|canary|preview|dev)(?:[.-]?\d+)*)?", re.I)
COMMIT = re.compile(r"[0-9a-f]{12,40}")
EDITOR = re.compile(r"[a-z0-9][a-z0-9-]*\.[a-z0-9][a-z0-9._-]*", re.I)  # publisher.name, the only form of an extension of an editor

BROWSER, DISPLAY = "采集器不读浏览器插件", "不能按显示名称查浏览器和编辑器的插件"
NOT_SAID, NO_DIGEST, CLIENT, PLUGIN = "没有写清楚查的是什么", "设备上可能有它，但没有它的内容指纹", "采集器不找这个客户端", "插件要写成 plugin:市场/名称"
OWN_NAME = "MCP 服务和 Skill 的名称是使用者自己写的，设备上可能有它，但用了别的名称"
_PACKAGES = f"“没有”只包括：全局安装的包、npx 启动过的包、OpenCode 的插件，以及这些客户端的 MCP 配置中的包：{'、'.join(sorted(MCP_READ))}。其他客户端的配置、项目目录中的依赖、脚本启动的包没有读"
COVERS = {"package": _PACKAGES, "editor": "“没有”只包括主目录中 VS Code、Cursor、Windsurf 和其他编辑器的 .<编辑器>/extensions。便携版和用 --extensions-dir 指定的目录没有读",
          "plugin": "“没有”只包括 Claude Code 和 OpenCode 的插件", "client": "“没有”只包括采集器认识的客户端，看的是主目录中的配置", "endpoint": "“没有”只包括采集器认识的客户端的配置和 shell 的启动文件",
          "key": "“没有”只包括采集器认识的配置文件", "credential": "“没有”只包括采集器认识的凭证文件"}


@dataclass(frozen=True)
class Question:
    how: str  # "digest" or "name"
    names: tuple[str, ...]  # what to look for among the components
    version: str | None  # or a range
    extensions: dict[str, str | None]  # each way to read it as an extension of a browser, with the version or range
    silent: str = ""  # why the silence of a collector is no answer. "": it is one
    unsaid: bool = False  # it does not say what it is. One that was found on a computer says nothing about the others
    extension: bool = False  # the person wrote that it is an extension
    covers: str = ""  # where the collector looks, so what "no" is about

    def can_be(self, item: dict) -> bool:
        """Whether something that could not be read, see report_store.unreadable(), can be what the person asks for."""
        if self.how == "digest":
            return not item["digest"] and item["kind"] in ("skill", "plugin")
        return item["problem"] == HIDDEN and self.covers in (_PACKAGES, COVERS["plugin"]) or item["problem"] == "invalid-manifest" and item["kind"] == "extension" and self.covers == COVERS["editor"]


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
        return Question("digest", (text,), None, browser_extensions.readings(text), BROWSER if browser_extensions.CERTAIN.fullmatch(text) else "", True)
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
    silent = ""
    if "browser" in kinds or "extension" in kinds:
        clear = "browser" not in kinds and EDITOR.fullmatch(name) and (not extensions or VERSION.fullmatch(word))
        silent = "" if clear and not certain else BROWSER if extensions else DISPLAY
    elif "editor" in kinds and not EDITOR.fullmatch(name):
        silent = DISPLAY
    elif certain or None not in extensions.values() and extensions:
        silent = BROWSER
    elif "client" in kinds and name.lower() not in {x.replace(" ", "-").lower() for x in LOCAL_MARKERS}:
        silent = CLIENT
    elif extensions and not kinds & EXACT and not VERSION.fullmatch(word):
        silent = "" if "plugin" in kinds and COMMIT.fullmatch(word) else PLUGIN if "plugin" in kinds else BROWSER
    if not silent and ("skill" in kinds or "mcp" in kinds and not (registry or scoped)):
        silent = OWN_NAME
    unsaid = not certain and (strange or not (kinds - {"extension"} or registry or scoped))
    if "browser" in kinds or not name:  # it can be nothing else
        return Question("name", (next(iter(extensions), f"browser:{rest}"),), None, extensions, silent or BROWSER, unsaid and not extensions, True)
    names = [name]
    if not registry and re.fullmatch(_PART, name) and not kinds - {"mcp", "package"} and _pypi(name) != name.lower():
        names.append(f"pypi:{_pypi(name)}")  # PyPI has one spelling for Some_Pkg and some.pkg
    covers = "package" if registry or scoped else next((k for k in COVERS if k in kinds), "editor" if "extension" in kinds else "")
    return Question("name", tuple(names), version or None, extensions, silent, unsaid, "extension" in kinds, COVERS.get(covers, ""))
