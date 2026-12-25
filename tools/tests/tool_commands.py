"""The commands as they are installed: the programs of pyproject.toml and the parser that each of them really starts."""
import argparse
import importlib
import sys
import tomllib
from pathlib import Path

from inspection_runtime import cli_support

TOOLS = Path(__file__).resolve().parents[1]
SCRIPTS = tomllib.loads((TOOLS / "pyproject.toml").read_text("utf-8"))["project"]["scripts"]  # program -> module:function
PROGRAMS = {name: target.removesuffix(":main") for name, target in SCRIPTS.items() if target.endswith(".cli:main")}


def table(program: str) -> dict[str, tuple[str, str]]:
    return importlib.import_module(PROGRAMS[program]).COMMANDS


def full_names() -> dict[str, tuple[str, str, str]]:
    """`component-trust scan` -> (package, module, help) for every command of every tool."""
    return {" ".join(filter(None, (p, c))): (PROGRAMS[p].partition(".")[0], module, text) for p in PROGRAMS for c, (module, text) in table(p).items()}


def parser(program: str) -> argparse.ArgumentParser:
    """With every module of this tool loaded."""
    return cli_support.parser(PROGRAMS[program].partition(".")[0], "", table(program), table(program))


def subcommands(p: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    return next((a.choices for a in p._actions if isinstance(a, argparse._SubParsersAction)), {})


def start(program: str, *argv) -> int:
    """Run the program with these arguments in this process. Returns its exit code."""
    module, _, function = SCRIPTS[program].partition(":")
    main, before = getattr(importlib.import_module(module), function), sys.argv
    sys.argv = [program, *map(str, argv)]
    try:
        return main() or 0
    except SystemExit as e:
        return e.code or 0
    finally:
        sys.argv = before
