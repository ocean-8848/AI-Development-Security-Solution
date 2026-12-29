"""The command line of one tool. A command loads its own module only, so a broken module or a wrong setting stops that command and no other.

The `cli.py` of each tool has a table COMMANDS: command -> (module of the same package, the line that --help shows). The module describes its arguments
in `arguments(parser)`. A tool with one task has the key "": its actions follow the name of the tool directly."""
from __future__ import annotations

import argparse
import importlib
import json
import re
import sys
from collections.abc import Collection
from pathlib import Path

import yaml

from .config_files import broken
from .data_types import printable

# The exit codes of every command, see products/README.md. A finding is 1 (a person has to look) or 2 (refused)
NOT_DONE = 3  # wrong arguments, a file that cannot be read, a missing tool: the command did not do its work


def _catalog() -> dict:
    try:
        return json.loads((Path(__file__).with_name("cli_catalog.json")).read_text())
    except (FileNotFoundError, OSError, json.JSONDecodeError):
        return {}


def _catalog_about(package: str, about: str) -> str:
    catalog = _catalog()
    program_name = program(package)
    purpose = catalog.get("tools", {}).get(program_name)
    components = [
        name for component_id, name in catalog.get("components", {}).items()
        if catalog.get("component_tools", {}).get(component_id) == program_name
    ]
    parts = [x for x in [purpose, about] if x]
    if components:
        parts.append(f"组件：{'、'.join(components)}")
    return "。".join(dict.fromkeys(parts))


def _component_help(text: str) -> str:
    components = _catalog().get("components", {})
    return re.sub(r"\bK\d\d\b", lambda m: f"{components.get(m.group(), m.group())}（{m.group()}）", text)


class Parser(argparse.ArgumentParser):
    not_done = NOT_DONE

    def error(self, message: str) -> None:
        if len(sys.argv) < 2:  # nothing was asked for: show what there is
            self.print_help(sys.stderr)
        else:
            self.print_usage(sys.stderr)
        self.exit(self.not_done, f"错误：参数不对：{message}\n下一步：{self.prog} --help 查看用法\n")


def program(package: str) -> str:
    """The name of the command: the package name with hyphens."""
    return package.replace("_", "-")


def parser(package: str, about: str, commands: dict[str, tuple[str, str]], load: Collection[str]) -> argparse.ArgumentParser:
    """All commands by name; the ones in `load` with their arguments, which imports their modules."""
    name = program(package)
    p = Parser(prog=name, description=_catalog_about(package, about))
    if "" in commands:
        importlib.import_module(f"{package}.{commands[''][0]}").arguments(p)
    else:
        sub = p.add_subparsers(dest="cmd", required=True)
        for c, (module, text) in commands.items():
            x = sub.add_parser(c, help=_component_help(text))
            if c in load:
                importlib.import_module(f"{package}.{module}").arguments(x)
    more = f"{name} <子命令> --help 查看参数；" if any(isinstance(a, argparse._SubParsersAction) for a in p._actions) else ""
    p.epilog = f"下一步：{more}python -m inspection_runtime.installed_tools 列出已安装的全部工具"
    return p


def reason(e: Exception) -> str:
    """One line that a person can act on."""
    if isinstance(e, yaml.YAMLError):
        return broken(e, "读入的内容")
    if isinstance(e, KeyError):
        return f"没有找到 {e.args[0] if e.args else ''}。核对编号，或文件中的字段"
    if isinstance(e, OSError) and e.filename is not None:
        what = {FileNotFoundError: "找不到文件或目录", PermissionError: "没有权限读写", IsADirectoryError: "这是目录，需要一个文件", NotADirectoryError: "这是文件，需要一个目录"}.get(type(e), e.strerror)
        return f"{what}：{e.filename}。核对路径后重新运行"
    return str(e) or type(e).__name__


def run(package: str, about: str, commands: dict[str, tuple[str, str]], not_done: int = NOT_DONE) -> None:
    """Read the command line, run the command and end the process with its exit code. `not_done` differs only for a caller that needs another number."""
    argv, command = sys.argv[1:], []
    if "--" in argv:  # what follows is the command of another program
        i = argv.index("--")
        argv, command = argv[:i], argv[i + 1:]
    name = next((x for x in argv if not x.startswith("-")), "")
    p = parser(package, about, commands, {name} & commands.keys())
    p.not_done = not_done
    a = p.parse_args(argv)
    if command:
        a.command = command
    try:
        code = a.fn(a)
    except (OSError, ValueError, KeyError, RuntimeError, yaml.YAMLError) as e:
        print(f"错误：{printable(reason(e), 600)}", file=sys.stderr)
        code = not_done
    sys.exit(code)


def llm_option(p, default: str = "on") -> None:
    p.add_argument("--llm", choices=["on", "off"], default=default, help="大模型判定；on 时不可用则裁决为 REVIEW")
