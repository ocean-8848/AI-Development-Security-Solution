"""A command loads its own module and what that needs. Everything else may be broken, also every other tool."""
import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import code_map
import pytest

from tool_testing.commands import PROGRAMS, SCRIPTS, full_names, table

SRC = code_map.sources()
SAMPLES = Path(__file__).parents[2] / "samples"
# Runs a program in a new process in which the modules named in BROKEN cannot be imported
BREAK = """import importlib.abc, json, os, sys
class Broken(importlib.abc.MetaPathFinder):
    names = set(json.loads(os.environ["BROKEN"]))
    def find_spec(self, name, path=None, target=None):
        if name in self.names:
            raise ImportError("broken on purpose: " + name)
sys.meta_path.insert(0, Broken())
import importlib
importlib.import_module(sys.argv.pop(1)).main()"""


def closure(*start: str, graph=None) -> set[str]:
    todo, seen, graph = list(start), set(), graph or code_map.loads(SRC)
    while todo:
        if (m := todo.pop()) not in seen:
            seen.add(m)
            todo += graph[m]
    return seen


def of_every_command(program: str) -> set[str]:
    """What --help of a program with several commands needs: its table and the shared command line."""
    package = PROGRAMS[program].partition(".")[0]
    graph = code_map.loads(SRC) | {f"{package}.cli": {package, "inspection_runtime.cli_support"}}
    return closure(f"{package}.cli", graph=graph)


def needs(command: str) -> set[str]:
    package, module, _ = full_names()[command]
    return closure(f"{package}.{module}") | of_every_command(command.split(" ")[0])


def run(program, *argv, broken=(), **env):
    return subprocess.run([sys.executable, "-c", BREAK, SCRIPTS[program].partition(":")[0], *map(str, argv)], capture_output=True, text=True,
                          env={**os.environ, "BROKEN": json.dumps(sorted(broken)), **env})


@pytest.mark.parametrize("command,argv,code,said", [
    ("configuration-checks deployment", ["--help"], 0, "usage: configuration-checks deployment"),
    ("configuration-checks deployment", [SAMPLES / "deploy/bad"], 2, "B014"),
    ("reviewer-directory", ["list"], 0, ""),
    ("incident-response detection", ["run"], 0, "0 条新告警")])
def test_a_command_works_while_every_module_that_it_does_not_need_is_broken(command, argv, code, said):
    others = set(SRC) - needs(command)
    assert len(others) > 30
    r = run(*command.split(" "), *argv, broken=others)
    assert (r.returncode, r.stderr) == (code, "") and said in r.stdout


def test_the_other_command_is_really_broken():
    r = run("agent-assessment", "safety-regression", "--help", broken={"agent_assessment.safety_regression"})
    assert r.returncode == 1 and "broken on purpose" in r.stderr
    assert all(run(p, "--help", broken=set(SRC) - of_every_command(p)).returncode == 0 for p in PROGRAMS if "" not in table(p))


@pytest.mark.parametrize("argv,code", [(["configuration-checks", "deployment", "--help"], 0), (["reviewer-directory", "list"], 0), (["component-trust", "scan", "--help"], 0), (["content-protection", "guard", "--help"], 0),
                                       (["component-trust", "scan", SAMPLES / "benign/changelog", "--llm", "off"], 1)])
def test_a_wrong_model_setting_does_not_stop_a_command_that_asks_no_model(argv, code):
    r = run(*argv, ADSS_LLM_TIMEOUT="invalid")
    assert (r.returncode, r.stderr) == (code, "")


def test_a_wrong_model_setting_counts_as_no_answer(monkeypatch):
    from security_policies import model_review
    monkeypatch.setenv("ADSS_LLM_TIMEOUT", "invalid")
    monkeypatch.setenv("ADSS_LLM_BACKEND", "openai")
    monkeypatch.setenv("ADSS_LLM_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("ADSS_LLM_MODELS", "m")
    with pytest.raises(model_review.JudgeUnavailable, match="ADSS_LLM_TIMEOUT"):
        model_review.judge("skill", {"a": "text"})
    assert model_review.judge_content("text") == "unavailable"


# ---------- the table, the modules and the imports ----------

def table_keys(text: str) -> list[str]:
    """The keys as they are written. A dict keeps only the last of two equal ones."""
    value = next(n.value for n in ast.parse(text).body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "COMMANDS" for t in n.targets))
    assert isinstance(value, ast.Dict) and all(isinstance(k, ast.Constant) for k in value.keys), "every key of COMMANDS is a literal"
    return [k.value for k in value.keys]


def with_arguments(src: dict[str, str]) -> set[str]:
    """Modules that offer commands: a name `arguments` at the top level, defined, assigned or imported, also under `if` or `try`."""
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
    return {m for m, text in src.items() if "arguments" in names(ast.parse(text).body)}


def test_every_command_is_written_once():
    for program, module in PROGRAMS.items():
        keys = table_keys(SRC[module])
        assert len(keys) == len(set(keys)) and keys == list(table(program))
    assert table_keys('COMMANDS = {"a": 1, "a": 2}') == ["a", "a"]


def test_every_tool_with_commands_can_be_started():
    """A cli.py without an entry in pyproject.toml is a tool that nobody can call."""
    assert {m for m in SRC if m.endswith(".cli")} == set(PROGRAMS.values())
    assert all(module == f"{program.replace('-', '_')}.cli" for program, module in PROGRAMS.items())


def test_every_module_with_commands_is_in_a_table():
    """Both ways: a module that nobody loads has commands that nobody can call. A module that a command module calls for a command below its own is loaded with that one."""
    below = {to for m in code_map.read(SRC).values() for n in ast.walk(m.tree)
             if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "arguments" and (to := m.module_of(n.func.value))}
    assert below == {"action_verification.budget_ledger", "ai_asset_registry.asset_intake", "ai_asset_registry.public_exposure", "ai_asset_registry.supplier_impact", "endpoint_inventory.endpoint_commands", "model_gateway.gateway_keys"} and with_arguments(SRC) - below == {f"{package}.{m}" for package, m, _ in full_names().values()}
    for text in ("def arguments(p): pass", "from .x import arguments", "from .x import go as arguments", "arguments = f", "if A:\n    def arguments(p): pass", "try:\n    pass\nexcept E:\n    arguments = 1"):
        assert with_arguments({"tool.new": text}) == {"tool.new"}, text
    assert not with_arguments({"tool.new": "class X:\n    def arguments(self): pass\ndef f():\n    arguments = 1"})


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
