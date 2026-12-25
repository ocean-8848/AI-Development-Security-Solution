"""Each tool is a package of its own. Which package may import what:

  inspection_runtime   only itself
  security_policies    inspection_runtime
  a tool               inspection_runtime and security_policies; another tool only in its other_tools.py, and there only the api.py of that tool
  command_compat       nothing: it starts the cli.py that its table names

Each rule is also asked about a wrong example."""
import ast
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import code_map
import pytest
from test_command_loading import BREAK

from command_compat import legacy_entry
from tool_commands import PROGRAMS, full_names, start

ROOT = Path(__file__).resolve().parents[3]
SRC = code_map.sources()
SHARED = ("inspection_runtime", "security_policies")
TOOLS = sorted({m.split(".")[0] for m in SRC} - {*SHARED, "command_compat"})
# These modules put several tools together, so they need many of them: what a person or an Agent leaves behind, the steps that stop damage, the pages, and commands that call two tools
COMPOSITION = {"nonhuman_identity.offboarding", "incident_response.containment", "reviewer_directory.reviewer_command", "content_protection.intent_command", "security_dashboard.read_only_console",
               "coding_agent_hooks.client_events", "endpoint_inventory.macos_collection", "endpoint_inventory.inventory_command"}
# Three tools need each other without them. The modules have no cycle; the packages cannot be installed one by one
MUTUAL = {"component_trust": "the registry probes a new component in the sandbox", "execution_isolation": "the sandbox and the egress proxy ask the tool gateway whether an Agent is stopped",
          "tool_gateway": "the gateway scans the description of a tool before it trusts it"}


def imported(text: str) -> list[tuple[str, str, bool]]:
    """(package, member, is it inside a function) for every absolute import; a relative import that leaves the package is ('..', …)."""
    tree, out = ast.parse(text), []
    inner = {id(n) for f in ast.walk(tree) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) for n in ast.walk(f)}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            out += [(a.name.split(".")[0], a.name.partition(".")[2], id(n) in inner) for a in n.names]
        elif isinstance(n, ast.ImportFrom) and n.level > 1:
            out.append(("..", n.module or "", id(n) in inner))
        elif isinstance(n, ast.ImportFrom) and not n.level:
            package, _, rest = n.module.partition(".")
            out += [(package, ".".join(filter(None, (rest, a.name))), id(n) in inner) for a in n.names]
    return out


def wrong_direction(src: dict[str, str]) -> list[str]:
    packages, out = {m.split(".")[0] for m in src} | {"adss", ".."}, []
    for name, text in src.items():
        own, _, module = name.partition(".")
        allowed = {"inspection_runtime": {own}, "security_policies": {own, "inspection_runtime"}, "command_compat": {own}}.get(own, {own, *SHARED})
        for package, member, inner in imported(text):
            if package not in packages or package in allowed:
                continue
            if module == "other_tools" and own not in (*SHARED, "command_compat") and package not in ("adss", "..", "command_compat") and member == "api" and inner:
                continue
            out.append(f"{name} imports {package}.{member}")
    return out


def package_graph(src: dict[str, str], without=()) -> dict[str, set[str]]:
    out = {m.split(".")[0]: set() for m in src}
    for m, to in code_map.imports(src).items():
        if m not in without:
            out[m.split(".")[0]] |= {t.split(".")[0] for t in to} - {m.split(".")[0]}
    return out


def test_every_import_goes_in_the_allowed_direction():
    assert wrong_direction(SRC) == []


@pytest.mark.parametrize("module,text", [
    ("inspection_runtime.a", "from security_policies import redaction"), ("inspection_runtime.a", "def f():\n    from tool_gateway import api"), ("security_policies.a", "import tool_gateway.call_gateway"),
    ("tool_gateway.a", "from component_trust.component_scan import scan"), ("tool_gateway.a", "from component_trust import api"), ("tool_gateway.a", "def f():\n    from component_trust import api"),
    ("tool_gateway.other_tools", "def components():\n    from component_trust import component_scan"), ("tool_gateway.other_tools", "from component_trust import api"),
    ("tool_gateway.other_tools", "def f():\n    from component_trust.api import scan"), ("tool_gateway.cli", "from component_trust import cli"), ("tool_gateway.a", "from adss import gate"),
    ("tool_gateway.a", "from .. import component_trust"), ("command_compat.a", "from tool_gateway import cli"), ("tool_gateway.other_tools", "def f():\n    from command_compat import api"),
    ("security_policies.other_tools", "def f():\n    from component_trust import api")])
def test_an_import_in_the_wrong_direction_is_found(module, text):
    src = {"component_trust": "", "tool_gateway": "", "command_compat": "", "inspection_runtime": "", "security_policies": ""}
    assert len(wrong_direction(src | {module: text})) == 1


def test_allowed_imports_pass():
    src = {"component_trust": "", "inspection_runtime": "", "security_policies": "", "security_policies.b": "from inspection_runtime import state_store\nfrom . import a",
           "tool_gateway.a": "import json\nfrom security_policies import redaction\nfrom .other_tools import components", "tool_gateway.other_tools": "def components():\n    from component_trust import api\n    return api"}
    assert wrong_direction(src) == []


def test_the_tools_that_need_each_other_are_named():
    """Both ways: a new dependency in a circle is a finding, and a circle that is gone leaves this list."""
    graph = package_graph(SRC, COMPOSITION)
    found = code_map.cycles(graph)
    assert {p for c in found for p in c} == set(MUTUAL) and all(MUTUAL.values()), found
    assert COMPOSITION <= set(SRC)
    assert code_map.cycles(package_graph({"a": "", "a.x": "from b import y", "b": "", "b.y": "from a import z", "a.z": ""}))


@pytest.mark.parametrize("package", [*SHARED, *TOOLS])
def test_a_package_can_be_imported_while_every_other_tool_is_missing(package):
    mine = sorted(m for m in SRC if m.split(".")[0] == package)
    others = [m for m in SRC if m.split(".")[0] not in (package, *SHARED[:1 if package == SHARED[0] else 2])]
    code = BREAK.replace("importlib.import_module(sys.argv.pop(1)).main()", "[importlib.import_module(m) for m in sys.argv[1:]]")
    r = subprocess.run([sys.executable, "-c", code, *mine], capture_output=True, text=True, env={**os.environ, "BROKEN": json.dumps(others)})
    assert (r.returncode, r.stderr) == (0, "") and len(others) > 50
    if package == "tool_gateway":  # the check really blocks: the other tool cannot be loaded
        r = subprocess.run([sys.executable, "-c", code.replace("[importlib", "from tool_gateway import other_tools; other_tools.components(); [importlib"), *mine], capture_output=True, text=True, env={**os.environ, "BROKEN": json.dumps(others)})
        assert "broken on purpose" in r.stderr


# ---------- the examples use what a tool offers ----------

def not_offered(text: str) -> list[str]:
    """An example is a program of a user: of a tool it may use only the api."""
    return [f"{p}.{m}" for p, m, _ in imported(text) if p in TOOLS and m != "api" or p in ("adss", "command_compat")]


@pytest.mark.parametrize("example", sorted(p.name for p in (ROOT / "tools/examples").glob("*.py")))
def test_an_example_uses_only_the_api_of_a_tool(example):
    assert not_offered((ROOT / "tools/examples" / example).read_text("utf-8")) == []


def test_an_example_that_reaches_into_a_tool_is_found():
    assert not_offered("from tool_gateway import call_gateway") == ["tool_gateway.call_gateway"] and not_offered("from tool_gateway.call_gateway import Engine") and not_offered("import adss.gate")
    assert not not_offered("from tool_gateway import api\nfrom security_policies import tool_call_policy")


# ---------- names ----------

VAGUE = {"adss", "core", "common", "utils", "util", "helpers", "misc", "base", "lib", "shared", "main", "tools"}


def test_a_name_says_what_the_tool_does():
    assert not [m for m in SRC if VAGUE & set(m.split("."))] and not [p for p in PROGRAMS if p.startswith("adss") or VAGUE & {p}]
    assert not {m.split(".")[0] for m in SRC} & set(sys.stdlib_module_names)


OLD_NAME = re.compile(r"\bfrom adss\b|\bimport adss\b|[\"']adss\.(?!db\b)[a-z_]+(?:\.|[\"'])|src/adss\b")
STORED = set(json.loads((ROOT / "tools/tests/contracts/stored_names.json").read_text("utf-8"))["texts with adss"])  # attributes of a trace, such as adss.decision


def test_no_text_names_a_module_of_the_old_package():
    """A name in a text is not found by Python: a replacement in a test would reach nothing."""
    files = [p for d in ("src", "tests", "examples", "skills", "hooks", "ci", "deploy") for p in (ROOT / "tools" / d).rglob("*") if p.suffix in (".py", ".json", ".yaml", ".yml", ".sh", ".md")
             and p.name not in (Path(__file__).name, "stored_names.json", "stored_names.py")]
    found = [f"{p.relative_to(ROOT)}: {m[0]}" for p in files for m in OLD_NAME.finditer(p.read_text("utf-8")) if m[0].strip("\"'") not in STORED]
    assert found == []
    assert all(OLD_NAME.search(t) for t in ('monkeypatch.setattr("adss.people.login", f)', "from adss import gate", 'child("import adss.gate")', "see src/adss/gate.py")) and not OLD_NAME.search('home() / "adss.db"')


# ---------- the old command ----------

def test_the_old_command_knows_every_new_one():
    assert sorted(legacy_entry.MOVED.values()) == sorted(full_names())


@pytest.mark.parametrize("old,new", legacy_entry.MOVED.items())
def test_an_old_command_is_the_new_one(old, new, capsys):
    results = []
    for words in ((new.split(" "), ("adss", old))):
        for more in (["--help"], ["--gone"]):
            results.append((start(*words, *more), *capsys.readouterr()))
    assert results[:2] == results[2:] and [r[0] for r in results] == [0, 2, 0, 2]


def test_the_old_command_passes_everything_on(monkeypatch, capsys):
    seen = []
    monkeypatch.setattr("execution_isolation.disposable_sandbox.run", lambda cmd, *a, **k: seen.append(cmd) or (_ for _ in ()).throw(ValueError("stop")))
    assert start("adss", "sandbox", "run", "--", "ls", "-l") == 3 and seen == [["ls", "-l"]]
    capsys.readouterr()
    for argv, code in ((("--help",), 0), ((), 2), (("gone",), 2), (("component-trust",), 2)):
        assert start("adss", *argv) == code
        text = "".join(capsys.readouterr())
        assert all(f"{old} " in text and new in text for old, new in legacy_entry.MOVED.items())
