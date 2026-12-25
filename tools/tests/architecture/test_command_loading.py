"""A command loads its own module and what that needs. Everything else may be broken."""
import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import code_map
import pytest

from adss import cli

SRC = code_map.sources()
SAMPLES = Path(__file__).parents[2] / "samples"
# Runs `adss …` in a new process in which the modules named in BROKEN cannot be imported
BREAK = """import importlib.abc, json, os, sys
class Broken(importlib.abc.MetaPathFinder):
    names = set(json.loads(os.environ["BROKEN"]))
    def find_spec(self, name, path=None, target=None):
        if name in self.names:
            raise ImportError("broken on purpose: " + name)
sys.meta_path.insert(0, Broken())
from adss import cli
cli.main()"""


def needs(command: str) -> set[str]:
    todo, seen, graph = [f"adss.{cli.COMMANDS[command][0]}"], {"adss", "adss.cli", "adss.models"}, code_map.imports(SRC)
    while todo:
        if (m := todo.pop()) not in seen:
            seen.add(m)
            todo += graph[m]
    return seen


def adss(*argv, broken=(), **env):
    return subprocess.run([sys.executable, "-c", BREAK, *map(str, argv)], capture_output=True, text=True, env={**os.environ, "BROKEN": json.dumps(sorted(broken)), **env})


@pytest.mark.parametrize("argv,code,said", [
    (["deploy-check", "--help"], 0, "usage: adss deploy-check"),
    (["deploy-check", SAMPLES / "deploy/bad"], 2, "B014"),
    (["people", "list"], 0, ""),
    (["siem", "run"], 0, "0 条新告警")])
def test_a_command_works_while_every_module_that_it_does_not_need_is_broken(argv, code, said):
    others = set(SRC) - needs(argv[0])
    assert len(others) > 30
    r = adss(*argv, broken=others)
    assert (r.returncode, r.stderr) == (code, "") and said in r.stdout


def test_the_other_command_is_really_broken():
    r = adss("redteam", "--help", broken={"adss.redteam"})
    assert r.returncode == 1 and "broken on purpose" in r.stderr
    assert adss("--help", broken=set(SRC) - {"adss", "adss.cli", "adss.models"}).returncode == 0


@pytest.mark.parametrize("argv,code", [(["deploy-check", "--help"], 0), (["people", "list"], 0), (["scan", "--help"], 0), (["guard", "--help"], 0),
                                       (["scan", SAMPLES / "benign/changelog", "--llm", "off"], 0)])
def test_a_wrong_model_setting_does_not_stop_a_command_that_asks_no_model(argv, code):
    r = adss(*argv, ADSS_LLM_TIMEOUT="invalid")
    assert (r.returncode, r.stderr) == (code, "")


def test_a_wrong_model_setting_counts_as_no_answer(monkeypatch):
    from adss import llm
    monkeypatch.setenv("ADSS_LLM_TIMEOUT", "invalid")
    monkeypatch.setenv("ADSS_LLM_BACKEND", "openai")
    monkeypatch.setenv("ADSS_LLM_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("ADSS_LLM_MODELS", "m")
    with pytest.raises(llm.JudgeUnavailable, match="ADSS_LLM_TIMEOUT"):
        llm.judge("skill", {"a": "text"})
    assert llm.judge_content("text") == "unavailable"


# ---------- the table, the modules and the imports ----------

def table_keys(text: str) -> list[str]:
    """The keys as they are written. A dict keeps only the last of two equal ones."""
    value = next(n.value for n in ast.parse(text).body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "COMMANDS" for t in n.targets))
    assert isinstance(value, ast.Dict) and all(isinstance(k, ast.Constant) for k in value.keys), "every key of COMMANDS is a literal"
    return [k.value for k in value.keys]


def with_register(src: dict[str, str]) -> set[str]:
    """Modules that offer commands: a name `register` at the top level, defined, assigned or imported, also under `if` or `try`."""
    def names(body):
        for n in body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                yield n.name
                continue
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                yield from (a.asname or a.name for a in n.names)
            yield from (t.id for t in ast.walk(n) if isinstance(t, ast.Name) and isinstance(t.ctx, ast.Store))
            for part in ("body", "orelse", "finalbody"):
                yield from names(getattr(n, part, []))
            for h in getattr(n, "handlers", []):
                yield from names(h.body)
    return {m.removeprefix("adss.") for m, text in src.items() if "register" in names(ast.parse(text).body)}


def test_every_command_is_written_once():
    keys = table_keys(SRC["adss.cli"])
    assert len(keys) == len(set(keys)) and keys == list(cli.COMMANDS)
    assert table_keys('COMMANDS = {"a": 1, "a": 2}') == ["a", "a"]


def test_every_module_with_commands_is_in_the_table():
    """Both ways: a module that nobody loads has commands that nobody can call. A module that a command module registers below its own command is loaded with that one."""
    below = {to.removeprefix("adss.") for m in code_map.read(SRC).values() for n in ast.walk(m.tree)
             if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "register" and (to := m.module_of(n.func.value))}
    assert below == {"spend"} and with_register(SRC) - below == {m for m, _ in cli.COMMANDS.values()}
    for text in ("def register(sub): pass", "from .x import register", "from .x import go as register", "register = f", "if A:\n    def register(sub): pass", "try:\n    pass\nexcept E:\n    register = 1"):
        assert with_register({"adss.new": text}) == {"new"}, text
    assert not with_register({"adss.new": "class X:\n    def register(self): pass\ndef f():\n    register = 1"})


# What an import may not do: write, print, start something, reach the network, read the state, change the process. Python itself reports these actions (PEP 578).
WATCH = """import os, sys
home, seen = os.environ["ADSS_HOME"], []
def hook(event, args):
    if event == "open" and isinstance(args[0], (str, bytes)):
        path, mode, flags = os.fsdecode(args[0]), args[1] or "", args[2] or 0
        writes = any(x in mode for x in "wax+") or flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT)
        if (writes or path.startswith(home)) and not path.endswith((".pyc", os.devnull)) and "__pycache__" not in path:
            seen.append(f"{event} {path}")
    elif event in ("os.mkdir", "os.remove", "os.rename", "os.putenv", "os.unsetenv", "subprocess.Popen", "os.system", "os.fork", "socket.connect", "socket.getaddrinfo", "socket.bind",
                   "sqlite3.connect", "signal.signal") and "__pycache__" not in str(args):
        seen.append(f"{event} {args}"[:200])
import sqlite3, threading, signal, asyncio, fastmcp, pydantic, yaml, httpx2, starlette.applications, jwt, cryptography
before = dict(os.environ), sys.path[:], threading.active_count(), signal.getsignal(signal.SIGINT)
sys.addaudithook(hook)
import importlib
importlib.import_module(sys.argv[1])
after = dict(os.environ), sys.path[:], threading.active_count(), signal.getsignal(signal.SIGINT)
found = seen + [name for name, a, b in zip(("os.environ", "sys.path", "threads", "signal"), before, after) if a != b]
print("\\n".join([*found, "END"]), end="")"""


def side_effects(module: str, tmp_path, path=None) -> str:
    home = tmp_path / "state"
    r = subprocess.run([sys.executable, "-c", WATCH, module], capture_output=True, text=True, cwd=tmp_path,
                       env={**os.environ, "ADSS_HOME": str(home), "PYTHONPATH": str(path or ""), "PYTHONDONTWRITEBYTECODE": "1"})
    assert not home.exists() or "open" in r.stdout or "mkdir" in r.stdout
    return r.stdout.removesuffix("END") + r.stderr + ("" if r.returncode == 0 and r.stdout.endswith("END") else f" exit {r.returncode} before the end")


@pytest.mark.parametrize("module", sorted(set(SRC) - {"adss"}))
def test_an_import_does_nothing_but_define(module, tmp_path):
    """Also for a module that no command loads. An import that prints would be in the output of every command that needs the module."""
    assert side_effects(module, tmp_path) == ""


@pytest.mark.parametrize("line", ["print('x')", "import sys; print('x', file=sys.stderr)", "open('left', 'w').write('x')", "import os; os.environ['A_B'] = '1'", "import subprocess; subprocess.run(['true'])",
                                  "import os; os.makedirs(os.environ['ADSS_HOME'])", "import sqlite3; sqlite3.connect(':memory:')", "import sys; sys.path.append('/x')",
                                  "import socket; socket.socket().bind(('127.0.0.1', 0))", "import threading, time; threading.Thread(target=time.sleep, args=(1,)).start()", "raise SystemExit(0)"])
def test_a_side_effect_of_an_import_is_found(line, tmp_path):
    (tmp_path / "toy.py").write_text(line)
    assert side_effects("toy", tmp_path, tmp_path)


def test_the_table_says_what_the_modules_register():
    """The names, the help and the order. --help shows the table; the arguments come from the module."""
    import argparse
    import importlib
    said, real = {}, {}
    for command, (module, text) in cli.COMMANDS.items():
        said.setdefault(module, []).append((command, text))
    for module in said:
        sub = argparse.ArgumentParser().add_subparsers()
        importlib.import_module(f"adss.{module}").register(sub)
        real[module] = [(c.dest, c.help) for c in sub._choices_actions]
        assert list(sub.choices) == [c for c, _ in real[module]], "a command without a help line"
    assert said == real
