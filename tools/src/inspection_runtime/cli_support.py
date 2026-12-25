"""The command line of one tool. A command loads its own module only, so a broken module or a wrong setting stops that command and no other.

The `cli.py` of each tool has a table COMMANDS: command -> (module of the same package, the line that --help shows). The module describes its arguments
in `arguments(parser)`. A tool with one task has the key "": its actions follow the name of the tool directly."""
from __future__ import annotations

import argparse
import importlib
import sys
from collections.abc import Collection

from .data_types import printable


def program(package: str) -> str:
    """The name of the command: the package name with hyphens."""
    return package.replace("_", "-")


def parser(package: str, about: str, commands: dict[str, tuple[str, str]], load: Collection[str]) -> argparse.ArgumentParser:
    """All commands by name; the ones in `load` with their arguments, which imports their modules."""
    p = argparse.ArgumentParser(prog=program(package), description=about)
    if "" in commands:
        importlib.import_module(f"{package}.{commands[''][0]}").arguments(p)
        return p
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, (module, text) in commands.items():
        x = sub.add_parser(name, help=text)
        if name in load:
            importlib.import_module(f"{package}.{module}").arguments(x)
    return p


def run(package: str, about: str, commands: dict[str, tuple[str, str]]) -> None:
    """Read the command line, run the command and end the process with its exit code: 2 for wrong arguments, 3 when the command could not do its work."""
    argv, command = sys.argv[1:], []
    if "--" in argv:  # what follows is the command of another program
        i = argv.index("--")
        argv, command = argv[:i], argv[i + 1:]
    name = next((x for x in argv if not x.startswith("-")), "")
    a = parser(package, about, commands, {name} & commands.keys()).parse_args(argv)
    if command:
        a.command = command
    try:
        code = a.fn(a)
    except (OSError, ValueError, KeyError, RuntimeError, PermissionError) as e:
        print(f"错误：{printable(str(e), 400)}", file=sys.stderr)
        code = 3
    sys.exit(code)
