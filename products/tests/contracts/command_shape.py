"""What each command accepts, written as data: its arguments with their type, choices, default and help, and what the code gets for the smallest call.

commands.json was recorded before the modules were taken apart and got other names. Only the names were changed in it then, so it still says what must stay the same.
Record it again only when a command is changed on purpose:
  uv run python tests/contracts/command_shape.py"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))
from tool_testing.commands import PROGRAMS, parser, subcommands, table  # noqa: E402

FILE = Path(__file__).with_name("commands.json")
READ_FROM = ("CI_SERVER_URL",)  # variables that a default is read from


def _plain(v):
    """A value that JSON can hold, the same on every computer."""
    if isinstance(v, (list, tuple)):
        return [_plain(x) for x in v]
    if isinstance(v, Path):
        return str(v).replace(str(Path.home()), "~")
    return v if isinstance(v, (str, int, float, bool, dict, type(None))) else str(v)


def _argument(a: argparse.Action) -> dict:
    d = {"names": a.option_strings, "dest": a.dest, "kind": type(a).__name__.strip("_"), "nargs": a.nargs, "required": a.required,
         "type": getattr(a.type, "__name__", None), "choices": sorted(map(str, a.choices)) if a.choices is not None else None,
         "const": a.const, "default": _plain(a.default), "help": a.help}
    return {k: v for k, v in d.items() if v not in (None, [], False) or k == "default" and v is False}


def tree(p: argparse.ArgumentParser, path: tuple, help_: str | None = None):
    """(words, help, parser) of every command and of every group of commands, in the order in which --help shows them."""
    yield path, help_, p
    subs = next((a for a in p._actions if isinstance(a, argparse._SubParsersAction)), None)
    if subs:
        helps = {c.dest: c.help for c in subs._choices_actions}
        for n, q in subs.choices.items():
            yield from tree(q, (*path, n), helps.get(n))


def leaves():
    return [(path, q) for p in PROGRAMS for path, _, q in tree(parser(p), (p,)) if not subcommands(q)]


def needed(p: argparse.ArgumentParser) -> list[argparse.Action]:
    """The arguments that a call cannot leave out. Where one of several has to be given, it is the first."""
    first = [g._group_actions[0] for g in p._mutually_exclusive_groups if g.required]
    return [a for a in p._actions if a in first or not isinstance(a, argparse._HelpAction) and (a.required if a.option_strings else a.nargs in (None, "+"))]


def smallest(p: argparse.ArgumentParser) -> list[str]:
    """The shortest arguments that the parser accepts."""
    out = []
    for a in needed(p):
        value = min(map(str, a.choices)) if a.choices is not None else "{}" if getattr(a.type, "__name__", "") == "loads" else "1"
        out += [*a.option_strings[:1], value]
    return out


def record() -> dict[str, dict]:
    """Every command of every program, by the words that a person types."""
    return {k: v for p in PROGRAMS for k, v in _record(p).items()}


def _record(program: str) -> dict[str, dict]:
    out, p = {}, parser(program)
    for path, help_, q in tree(p, (program,), table(program).get("", (None, None))[1]):
        one = {"help": help_, "arguments": [_argument(a) for a in q._actions if not isinstance(a, (argparse._HelpAction, argparse._SubParsersAction))]}
        if not subcommands(q):
            got = vars(p.parse_args([*path[1:], *smallest(q)]))
            assert callable(got.pop("fn")), path
            one["parsed"] = {k: _plain(v) for k, v in sorted(got.items())}
        out[" ".join(path)] = one
    return out


def text(data: dict[str, dict]) -> str:
    """One line for each command, so that a change is easy to read in a diff."""
    return "{\n" + ",\n".join(f"{json.dumps(k, ensure_ascii=False)}: {json.dumps(v, ensure_ascii=False)}" for k, v in data.items()) + "\n}\n"


if __name__ == "__main__":
    for v in READ_FROM:
        os.environ.pop(v, None)
    found = record()
    FILE.write_text(text(found), "utf-8")
    print(len(found), "commands and groups")
