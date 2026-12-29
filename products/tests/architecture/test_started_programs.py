"""Every place that starts a program stands here: what it starts, how often, and what that can change. test_writes_ask_who.py reads only our own text, so a write by another program needs this list."""
import ast
from typing import NamedTuple

import code_map
import pytest
import started_programs
import write_functions


class Start(NamedTuple):
    times: int     # how often the function starts something. A second one needs a new look at this line
    program: str
    writes: str    # what the program can change that stays. "": nothing
    why: str = ""  # needed when it writes and the function does not ask who is there


GIT = "git, only to read the repository"
REGISTERED: dict[str, Start] = {
    "coding_agent_hooks.client_events.before_stop": Start(1, GIT, ""),
    "coding_agent_hooks.outgoing_secrets._Git._started": Start(1, "git, only to read the repository, without its hooks, filters, textconv and pager", ""),
    "component_trust.plugin_marketplace._git": Start(1, "git rev-parse and ls-tree, only to read the commit of the checkout; it fetches nothing", ""),
    "component_trust.quarantined_install._checkout": Start(1, "git init, fetch and checkout, without hooks", "", "a temporary folder"),
    "component_trust.quarantined_install.install_mcp": Start(1, "claude mcp add or codex mcp add", "the settings of the client", "after gate_verdict(): the scan passed, or a person at the terminal took the risk"),
    "credential_management.credential_vault.scan_history": Start(1, GIT, ""),
    "development_review.audit_skills.run": Start(1, "the program `audit` in a Skill folder", "whatever its author wrote: it has the rights of this account", "the operator names the folder, and it never comes from the repository that is audited"),
    "development_review.gitlab_adapter.GitLab.fetch": Start(1, "git init and fetch into a bare repository", "", "a temporary folder"),
    "development_review.repository_history.run_git": Start(1, GIT, ""),
    "endpoint_inventory.endpoint_collector.as_owner": Start(1, "this collector again with --print, as the owner of the home directory", ""),
    "execution_isolation.disposable_sandbox.backend": Start(1, "docker info", ""),
    "execution_isolation.disposable_sandbox._Relay.__init__": Start(1, "docker run of the relay container: no network, no rights", "", "the container is removed after the run, and it sees only its control folder"),
    "execution_isolation.disposable_sandbox._Relay._count": Start(1, "docker exec cat of the network counters in the relay container", ""),
    "execution_isolation.disposable_sandbox._remove_container": Start(1, "docker rm of a container that this run made", ""),
    "execution_isolation.disposable_sandbox._check_container": Start(1, "docker inspect of the container that this run made", ""),
    "execution_isolation.disposable_sandbox._run": Start(1, "the command that somebody wants to try, in a sandbox", "", "the sandbox gives it a copy of the folder"),
    "inspection_runtime.model_client.claude_command": Start(1, "claude -p without tools, hooks and MCP servers", ""),
    "inspection_runtime.result_outlet._commit": Start(1, GIT, ""),
    "security_policies.repository_files.Repository._branch": Start(1, GIT, ""),
    "security_policies.repository_files.Repository.git": Start(1, GIT, ""),
    # the support for tests, never part of a product
    **{f"tool_testing.scenes.plain.{x}": Start(1, "git, on a repository that the test makes", "", "a temporary folder") for x in ("repo", "Fake.__init__", "Fake.push")},
    "tool_testing.containers._daemon_answers": Start(1, "docker info", ""),
    "tool_testing.containers._unix_socket_mounts_work": Start(1, "docker run of the AF_UNIX capability probe", "", "a temporary folder"),
    "tool_testing.https_service": Start(1, "git --exec-path", ""),
    "tool_testing.https_service.Upstream._git": Start(1, "git http-backend", "the repository that the test makes", "a temporary folder, and only the test calls it"),
    "tool_testing.scenes.external_vault.RealVault.__init__": Start(1, "the vault program that TEST_VAULT_BINARY names, in dev mode", "", "dev mode keeps everything in memory, and only the test calls it"),
    "tool_testing.scenes.external_vault.nowhere": Start(1, "grep, only to read the state directory of the test", ""),
    "tool_testing.typed_answers.at_terminal": Start(2, "a command of the product at a terminal of the test (fork and exec)", "whatever that command writes, in the state directory of the test", "the test types the answers, and the command asks by itself"),
}


def wrong(found: dict[str, int], registered: dict[str, Start], asks: set[str]) -> dict[str, str]:
    out = {k: "not registered" for k in found.keys() - registered.keys()} | {k: "gone" for k in registered.keys() - found.keys()}
    for k in found.keys() & registered.keys():
        r = registered[k]
        if found[k] != r.times or not r.program:
            out[k] = f"starts {found[k]}, registered {r.times}"
        elif r.writes and not r.why and k not in asks:
            out[k] = "writes: ask with reviewers.require(), or say why nobody is asked"
    return out


def asking(sources: dict[str, str]) -> set[str]:
    """Functions that ask by themselves, with one of the questions of human_approval.reviewers."""
    return {".".join(k) for k, f in write_functions._functions(code_map.read(sources)).items()
            if any(isinstance(n, ast.Call) and ast.unparse(n.func) in {f"reviewers.{x}" for x in write_functions.ASKS} for n in ast.walk(f))}


def test_every_started_program_is_registered():
    sources = started_programs.sources()
    assert not wrong(started_programs.read(sources), REGISTERED, asking(sources)), "write into REGISTERED what it starts and what that changes"


HEAD = "import asyncio, os, pty, subprocess\nfrom human_approval import reviewers\n"
UPDATE = "['sqlite3', 'x.db', 'UPDATE t SET x=1']"
WAYS = {
    "run": f"subprocess.run({UPDATE})", "shell": "subprocess.run('echo x > state.json', shell=True)", "Popen": f"subprocess.Popen({UPDATE})", "check_output": f"subprocess.check_output({UPDATE})", "getoutput": "subprocess.getoutput('x')",
    "os.system": "os.system(\"sqlite3 x.db 'UPDATE t SET x=1'\")", "os.popen": "os.popen('x')", "os.execvp": "os.execvp('x', ['x'])", "os.spawnl": "os.spawnl(os.P_WAIT, 'x')", "posix_spawn": "os.posix_spawn('x', [], {})", "fork": "os.fork()",
    "pty": "pty.spawn('x')", "asyncio": "asyncio.create_subprocess_exec('x')", "asyncio shell": "asyncio.subprocess.create_subprocess_shell('x')", "loop": "asyncio.get_event_loop().subprocess_shell(None, 'x')",
    "import as": "import subprocess as sp\n    sp.run('x')", "from": "from subprocess import run\n    run('x')", "from as": "from subprocess import Popen as P\n    P('x')", "os as": "import os as o\n    o.system('x')", "os from": "from os import system as go\n    go('x')",
    "posix": "import posix\n    posix.system('x')", "star": "from subprocess import *\n    run('x')", "of another module": "from .other import subprocess\n    subprocess.run('x')", "of another module as": "from .other import subprocess as s\n    s.run('x')",
    "through another module": "from . import other\n    other.subprocess.run('x')", "a name for it": "go = subprocess.run\n    go('x')", "a name for the module": "s = subprocess\n    s.run('x')", "getattr": "getattr(subprocess, 'run')('x')",
    "getattr os": "getattr(os, 'system')('x')", "given away": "map(os.system, ['x'])", "lambda": "g = lambda: subprocess.run('x')\n    g()", "in an annotation": "p: subprocess.run('x') = by", "nested": "def g():\n        subprocess.run('x')\n    g()"}


def sample(body: str, **more) -> dict[str, str]:
    return {"human_approval": "", "human_approval.reviewers": "", "x_tool": "", "x_tool.other": "import subprocess\n", "x_tool.a": HEAD + f"def public(by):\n    {body}\n"} | more


@pytest.mark.parametrize("name", WAYS)
def test_every_way_to_start_a_program_is_seen(name):
    s = sample(WAYS[name])
    assert wrong(started_programs.read(s), {}, asking(s)) == {"x_tool.a.public": "not registered"}


def test_outside_of_a_function_and_in_a_class():
    assert started_programs.read({"x_tool": "", "x_tool.a": HEAD + "subprocess.run('x')\nclass A:\n    def f(self):\n        os.system('x')\n"}) == {"x_tool.a": 1, "x_tool.a.A.f": 1}


@pytest.mark.parametrize("body", ["os.path.join('a', 'b')", "os.environ.get('x')", "return subprocess.PIPE", "try:\n        pass\n    except subprocess.TimeoutExpired:\n        pass", "asyncio.run(by)", "by.run('x')", "by.system('x')", "text = 'subprocess.run(1)'",
                                  "import re\n    re.compile('os.system')", "os.getpid()", "by.execute('x')", "hasattr(os, 'fork')",
                                  "getattr(os, 'O_NOFOLLOW', 0)", "p: subprocess.Popen = by"])
def test_what_starts_nothing_is_not_named(body):
    assert not started_programs.read(sample(body))


def test_a_line_in_the_list_is_checked_too():
    s = sample("subprocess.run('x')")
    judge = lambda s, r: wrong(started_programs.read(s), {"x_tool.a.public": r}, asking(s))
    assert not judge(s, Start(1, "x", "")) and not judge(s, Start(1, "x", "a table", "only at night"))
    assert judge(s, Start(1, "x", "a table")) and judge(s, Start(2, "x", "")) and judge(s, Start(1, "", "")) and judge(sample("pass"), Start(1, "x", "")) == {"x_tool.a.public": "gone"}
    assert not judge(sample("reviewers.require(by, 'x', 'admin')\n    subprocess.run('x')"), Start(1, "x", "a table"))
