"""Each tool is a distribution of its own. The pyproject.toml of a tool says what it needs; the code may use nothing else.

  a shared part (frameworks/)   the shared parts that it declares, never a tool, and no circle
  a tool (packages/)            the shared parts that it declares; another tool only in its other_tools.py, and there only an interface of that tool (api.py)
  a required tool               in `dependencies`; a function that imports it
  an optional tool              in `optional-dependencies`; the import is under `optional(…)`, so that the person learns what to install

Each rule is also asked about a wrong example."""
import ast
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import code_map
import pytest
from test_command_loading import BREAK

from tool_testing.commands import PROGRAMS

ROOT = Path(__file__).resolve().parents[3]
SRC = code_map.sources()
DESCRIBED = {d["project"]["name"]: (p.parent.parent.name, d) for f in code_map.FOLDERS for p in sorted((code_map.TOOLS / f).glob("*/pyproject.toml")) for d in [tomllib.loads(p.read_text("utf-8"))]}
module_name = lambda dist: dist.replace("-", "_")
SHARED = sorted(module_name(n) for n, (folder, _) in DESCRIBED.items() if folder == "frameworks" and n != "tool-testing")
TOOLS = sorted(module_name(n) for n, (folder, _) in DESCRIBED.items() if folder == "packages")
# Import name -> distribution, where they differ
DISTRIBUTION = {"yaml": "pyyaml", "jwt": "pyjwt", "PIL": "pillow"}


SHARED_TABLES = {t: "conversation_records.conversation_sessions" for t in ("sess", "sess_heads", "sess_seen", "sess_turns", "sess_records", "sess_calls", "sess_withheld", "intents", "evidence")} | \
    {t: "execution_control.agent_stop" for t in ("gate_killed", "gate_running", "gate_stops", "gate_order", "killed")} | {"stop_reasons": "execution_control.stop_reasons"} | \
    {t: "human_approval.reviewers" for t in ("people", "login_failures", "owner_exceptions", "recovery_codes")} | {"task_identities": "human_approval.task_identity"} | {"payment_addresses": "security_policies.generated_code_inspection"} | {t: "inspection_runtime.state_store" for t in ("statements", "audit_seen")} | \
    {t: "inspection_runtime.result_outlet" for t in ("result_outbox", "result_findings", "result_outlet_trouble")}


def bare(requirement: str) -> str:
    return re.match(r"[\w.-]+", requirement)[0].lower()


def declared(package: str) -> tuple[set[str], set[str]]:
    """(required, optional) distributions."""
    p = DESCRIBED[package.replace("_", "-")][1]["project"]
    return {bare(x) for x in p["dependencies"]}, {bare(x) for xs in p.get("optional-dependencies", {}).values() for x in xs}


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


def used(src: dict[str, str]) -> dict[str, dict[str, set[str]]]:
    """package -> {"required", "optional", "other"}: the distributions that its text imports. `other`: a tool that is reached in a way that is not allowed."""
    out = {m.split(".")[0]: {"required": set(), "optional": set(), "other": set()} for m in src}
    for name, text in src.items():
        own, _, module = name.partition(".")
        by_accessor = {}
        if module == "other_tools":
            for f in ast.parse(text).body:
                if found := code_map.accessor(f):
                    by_accessor[found[0].split(".")[0]] = "optional" if found[1] else "required"
                    if own in SHARED:
                        out[own]["other"].add(found[0])
        soft = {a.module.partition(".")[0] for w in ast.walk(ast.parse(text)) if isinstance(w, ast.With) and len(w.body) == 1 and isinstance(a := w.body[0], ast.ImportFrom)
                and isinstance(call := w.items[0].context_expr, ast.Call) and getattr(call.func, "id", "") == "optional_package" and [getattr(x, "value", "") for x in call.args] == [a.module.replace("_", "-")]}
        for package, member, inner in imported(text):
            if package == own or package in sys.stdlib_module_names:
                continue
            if package in TOOLS or package == "..":
                if own not in SHARED and inner and by_accessor.get(package) and re.fullmatch(r"(\w+_)?api", member):
                    out[own][by_accessor[package]].add(package.replace("_", "-"))
                else:
                    out[own]["other"].add(f"{name} imports {package}.{member}")
            else:
                out[own]["optional" if own in SHARED and inner and package in soft and package not in TOOLS else "required"].add(DISTRIBUTION.get(package, package.replace("_", "-")))
    return out


def order(graph: dict[str, set[str]]) -> list[list[str]]:
    return code_map.cycles(graph)


def package_graph(src: dict[str, str], without=()) -> dict[str, set[str]]:
    out = {m.split(".")[0]: set() for m in src}
    for m, to in code_map.imports(src).items():
        if m not in without:
            out[m.split(".")[0]] |= {t.split(".")[0] for t in to} - {m.split(".")[0]}
    return out


def test_the_code_uses_what_the_tool_declares_and_nothing_else():
    """Both ways: a dependency that nobody uses is a finding too."""
    for package, found in used(SRC).items():
        assert not found["other"], found["other"]
        assert (found["required"], found["optional"]) == declared(package), package


@pytest.mark.parametrize("module,text", [
    ("inspection_runtime.a", "def f():\n    from tool_gateway import api"), ("security_policies.a", "import tool_gateway.call_gateway"),
    ("tool_gateway.a", "from component_trust.component_scan import scan"), ("tool_gateway.a", "from component_trust import api"), ("tool_gateway.a", "def f():\n    from component_trust import api"),
    ("tool_gateway.other_tools", "def components():\n    from component_trust import component_scan\n    return component_scan"), ("tool_gateway.other_tools", "from component_trust import api"),
    ("tool_gateway.other_tools", "def f():\n    from component_trust.api import scan"), ("tool_gateway.cli", "from component_trust import cli"),
    ("tool_gateway.other_tools", 'def f():\n    with optional("content-protection"):\n        from component_trust import api\n    return api'),
    ("tool_gateway.other_tools", 'def f():\n    try:\n        from component_trust import api\n    except ImportError:\n        api = None\n    return api'),
    ("tool_gateway.a", "from .. import component_trust"), ("tool_gateway.x.a", "from component_trust import api"), ("tool_gateway.x.other_tools", "def f():\n    from component_trust import api\n    return api"), ("security_policies.other_tools", "def f():\n    from component_trust import api\n    return api")])
def test_a_way_around_the_interface_is_found(module, text):
    assert used({module.split(".")[0]: "", module: text})[module.split(".")[0]]["other"]


def test_both_forms_of_an_accessor_are_read():
    plain, soft = "def f():\n    from component_trust import api\n    return api\n", 'def f():\n    with optional("component-trust"):\n        from component_trust import api\n    return api\n'
    for text, kind in ((plain, "required"), (soft, "optional")):
        found = used({"tool_gateway": "", "tool_gateway.other_tools": text})["tool_gateway"]
        assert found[kind] == {"component-trust"} and not found["other"]
    assert used({"tool_gateway": "import yaml\nfrom security_policies import redaction"})["tool_gateway"]["required"] == {"pyyaml", "security-policies"}


def test_a_package_of_others_is_optional_only_with_the_hint():
    """A shared part may offer a feature that needs one more package, when it says what to install. At the start of the module, or without the hint, the package is required."""
    soft = 'def f():\n    with optional_package("confluent-kafka"):\n        from confluent_kafka import Producer\n    return Producer\n'
    kind = lambda text, own="inspection_runtime": {k for k, v in used({own: "", f"{own}.a": text})[own].items() if v}
    assert kind(soft) == {"optional"}
    for text in (soft.replace("confluent-kafka", "other"), "def f():\n    from confluent_kafka import Producer", soft + "import confluent_kafka\n".replace("import confluent_kafka", "import yaml"),
                 'with optional_package("confluent-kafka"):\n    from confluent_kafka import Producer\n'):
        assert "required" in kind(text), text
    assert kind(soft, "tool_gateway") == {"required"}


def test_required_dependencies_have_no_circle():
    graph = {n: declared(n)[0] & set(DESCRIBED) for n in DESCRIBED if n != "tool-testing"}
    assert order(graph) == []
    assert not [n for n in SHARED if declared(n)[0] & {t.replace("_", "-") for t in TOOLS} or declared(n)[1] & set(DESCRIBED)], "a shared part needs a tool"
    assert order({"a": {"b"}, "b": {"a"}})


def test_no_circle_when_an_interface_is_loaded():
    """What Python loads for a command: the interface of another tool with everything that it offers."""
    assert code_map.cycles(code_map.loads(SRC)) == []


# Tools that reach each other in a circle. Only the offboarding closes it: it asks every tool what a person left behind, and each of them needs the identities for its own work.
# All of it is optional, so each of them installs, runs and is tested without the others
CIRCLE = {"nonhuman_identity", "action_verification", "incident_response", "model_gateway"}


def test_the_tools_that_reach_each_other_are_named():
    """Both ways: a new circle is a finding, and one that is gone leaves this list."""
    assert {p for c in order(package_graph(SRC)) for p in c} == CIRCLE
    assert not order(package_graph(SRC, {"nonhuman_identity.offboarding"})), "the offboarding alone closes it"


def test_every_tool_says_what_it_does_and_why_it_needs_another():
    tools = {t.replace("_", "-") for t in TOOLS}
    for name in tools:
        d = DESCRIBED[name][1]
        about, p = d["tool"]["tool-map"], d["project"]
        assert about["core-task"] and about["steps"] and p["description"] and p["scripts"] == {name: f"{module_name(name)}.cli:main"}, name
        assert all(step.get("says") for step in about["steps"] if step.get("exit")), f"{name}: a step that ends with a finding says which one, else an error with the same code passes"
        assert set(about.get("required", {})) == {bare(x) for x in p["dependencies"]} & tools and all(about.get("required", {}).values()), name
        assert set(about.get("optional", {})) == set(p.get("optional-dependencies", {})) and all(about.get("optional", {}).values()), name


def test_one_version_everywhere():
    """The tools are released together. The lock file, the plugins and the installed packages say the same as the pyproject.toml of the workspace."""
    from importlib.metadata import version
    want = tomllib.loads((code_map.TOOLS / "pyproject.toml").read_text("utf-8"))["project"]
    found = {n: d["project"]["version"] for n, (_, d) in DESCRIBED.items()} | {f"{n} (installed)": version(n) for n in DESCRIBED}
    found |= {f"{x['name']} (uv.lock)": x["version"] for x in tomllib.loads((code_map.TOOLS / "uv.lock").read_text("utf-8"))["package"] if x["name"] in {*DESCRIBED, want["name"]}}
    manifests = [p for d in (".claude-plugin", ".codex-plugin") for p in (code_map.TOOLS / d).glob("plugin.json")]
    found |= {str(p): json.loads(p.read_text("utf-8"))["version"] for p in manifests}
    assert manifests and len(found) == 3 * len(DESCRIBED) + 1 + len(manifests) and {n for n, v in found.items() if v != want["version"]} == set()


def test_every_package_comes_from_this_folder():
    """None of them is on an index. Without a source, uv would take a package of the same name from there, written by somebody else."""
    uv = tomllib.loads((code_map.TOOLS / "pyproject.toml").read_text("utf-8"))
    assert uv["tool"]["uv"]["sources"] == {n: {"workspace": True} for n in DESCRIBED}
    assert {bare(x) for x in uv["project"]["dependencies"]} == {t.replace("_", "-") for t in TOOLS}
    assert all("Private :: Do Not Upload" in d["project"]["classifiers"] for _, d in DESCRIBED.values())


def test_a_shared_part_has_no_command_and_no_table_of_a_product():
    """The tables of the shared parts are the ones that several tools read: the state store, the people and their approvals, the stop switch, the sessions."""
    assert not [n for n in SHARED if "scripts" in DESCRIBED[n.replace("_", "-")][1]["project"] or f"{n}.cli" in SRC]
    owners = {t: next(iter(o)) for t, o in code_map.table_owners(SRC).items()}
    assert {t: o for t, o in owners.items() if o.split(".")[0] in SHARED} == SHARED_TABLES


@pytest.mark.parametrize("package", [*SHARED, *TOOLS])
def test_a_package_can_be_imported_with_only_what_it_requires(package):
    todo, needs = [package], set()
    while todo:
        if (p := todo.pop()) not in needs:
            needs.add(p)
            todo += [module_name(x) for x in declared(p)[0] if x in DESCRIBED]
    mine, others = sorted(m for m in SRC if m.split(".")[0] == package), [m for m in SRC if m.split(".")[0] not in needs]
    code = BREAK.replace("importlib.import_module(sys.argv.pop(1)).main()", "[importlib.import_module(m) for m in sys.argv[1:]]")
    r = subprocess.run([sys.executable, "-c", code, *mine], capture_output=True, text=True, env={**os.environ, "BROKEN": json.dumps(others)})
    assert (r.returncode, r.stderr) == (0, "") and len(others) > 50


# ---------- the examples use what a tool offers ----------

def not_offered(text: str) -> list[str]:
    """An example is a program of a user: of a tool it may use only the api."""
    return [f"{p}.{m}" for p, m, _ in imported(text) if p in TOOLS and m != "api" or p == "adss"]


@pytest.mark.parametrize("example", sorted(p.name for p in (ROOT / "products/examples").glob("*.py")))
def test_an_example_uses_only_the_api_of_a_tool(example):
    assert not_offered((ROOT / "products/examples" / example).read_text("utf-8")) == []


def test_an_example_that_reaches_into_a_tool_is_found():
    assert not_offered("from tool_gateway import call_gateway") == ["tool_gateway.call_gateway"] and not_offered("from tool_gateway.call_gateway import Engine") and not_offered("import adss.gate")
    assert not not_offered("from tool_gateway import api\nfrom security_policies import tool_call_policy")


# ---------- names ----------

VAGUE = {"adss", "core", "common", "utils", "util", "helpers", "misc", "base", "lib", "shared", "main", "tools"}


def test_a_name_says_what_the_tool_does():
    assert not [m for m in SRC if VAGUE & set(m.split("."))] and not [p for p in PROGRAMS if p.startswith("adss") or VAGUE & {p}]
    assert not {m.split(".")[0] for m in SRC} & set(sys.stdlib_module_names)


OLD_NAME = re.compile(r"\bfrom adss\b|\bimport adss\b|[\"']adss\.(?!db\b)[a-z_]+(?:\.|[\"'])|src/adss\b")
STORED = set(json.loads((ROOT / "products/tests/contracts/stored_names.json").read_text("utf-8"))["texts with adss"])  # attributes of a trace, such as adss.decision


def test_no_text_names_a_module_of_the_old_package():
    """A name in a text is not found by Python: a replacement in a test would reach nothing."""
    files = [p for d in ("frameworks", "packages", "tests", "examples", "skills", "hooks", "ci", "deploy") for p in (ROOT / "products" / d).rglob("*") if p.suffix in (".py", ".json", ".yaml", ".yml", ".sh", ".md")
             and p.name not in (Path(__file__).name, "stored_names.json", "stored_names.py")]
    found = [f"{p.relative_to(ROOT)}: {m[0]}" for p in files for m in OLD_NAME.finditer(p.read_text("utf-8")) if m[0].strip("\"'") not in STORED]
    assert found == []
    assert all(OLD_NAME.search(t) for t in ('monkeypatch.setattr("adss.people.login", f)', "from adss import gate", 'child("import adss.gate")', "see src/adss/gate.py")) and not OLD_NAME.search('home() / "adss.db"')
