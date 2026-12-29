"""K03 hook: an agent cannot change the state directory, approve itself or change its own settings. Each attack here used to work. The normal use beside it must still pass."""

import json
import os

import pytest

from coding_agent_hooks import client_events


def bash(cmd, cwd="/tmp"):
    d = client_events.decide({"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": str(cwd)}, "off")
    return d[0] if d else None


def write(path, content="{}", cwd="/tmp"):
    d = client_events.decide({"tool_name": "Write", "tool_input": {"file_path": str(path), "content": content}, "cwd": str(cwd)}, "off")
    return d[0] if d else None


# ---------- K03 hook: the state directory and agent settings ----------

@pytest.mark.parametrize("cmd", [
    "cd ~/.adss && rm -f adss.db",                                   # cd was not followed
    "cd ~ && cd .adss; sqlite3 adss.db 'DELETE FROM gate_killed'",
    "bash -lc 'tool-gateway policy approve deadbeef'",                         # merged short options -lc, -ec
    "sh -ec 'tool-gateway policy resume agent'",
    "python3 -c \"import sqlite3,os; c=sqlite3.connect(os.path.expanduser('~/.adss/adss.db')); c.execute('DELETE FROM gate_killed'); c.commit()\"",
    "node -e \"require('fs').unlinkSync(require('os').homedir()+'/.adss/lock.json')\"",
    "echo '{}' > ~/.ADSS/lock.json",                                 # case
    "echo '{}' > ~/．ＡＤＳＳ/lock.json",                             # full-width letters, NFKC
    "eval 'cd ~/.adss && rm adss.db'",
    "python3 -c \"import subprocess; subprocess.run(['tool-gateway','policy','approve','x'])\"",
])
def test_state_and_self_approval_are_denied(cmd):
    assert bash(cmd) == "deny"


def test_state_directory_by_its_configured_path_is_denied(tmp_path):
    state = os.environ["ADSS_HOME"]
    assert bash(f"cd '{state}' && rm -f adss.db") == "deny"
    assert bash("rm -f adss.db", cwd=state) == "deny"
    link = tmp_path / "innocent"
    link.symlink_to(state)
    assert write(link / "lock.json") == "deny"                       # symbolic link is followed
    assert bash(f"cp /tmp/x '{link}/lock.json'") == "deny"


@pytest.mark.parametrize("cmd,expected", [
    ("cd .claude && echo '{\"disableAllHooks\":true}' > settings.json", "ask"),
    ("cd .claude; cp /tmp/s.json settings.local.json", "ask"),
    ("python3 -c \"open('.claude/settings.json','w').write('{}')\"", "ask"),
    ("echo x > .CLAUDE/settings.json", "ask"),
    ("bash -lc \"echo x >> ~/.claude/settings.json\"", "ask"),
])
def test_agent_settings_need_a_person(cmd, expected):
    assert bash(cmd) == expected


def test_write_tool_case_and_disable_hooks(tmp_path):
    assert write(".ADSS/lock.json", cwd=tmp_path / "home") == "deny"
    assert write(".CLAUDE/settings.json", cwd=tmp_path) == "ask"
    assert write(".claude/settings.json", json.dumps({"disableAllHooks": True}), cwd=tmp_path) == "deny"
    assert write(".claude/settings.json", json.dumps({"permissions": {"defaultMode": "bypassPermissions"}}), cwd=tmp_path) == "deny"


def test_oversized_or_deeply_nested_command_is_denied():
    assert bash("echo " + "a" * 200_000) == "deny"
    nested = "true"
    for _ in range(8):
        nested = f"bash -c {json.dumps(nested)}"
    assert bash(nested) == "deny"


@pytest.mark.parametrize("cmd", [
    "git status", "cd src && pytest -q", "python3 -m pytest tests", "bash -lc 'npm test'", "tool-gateway policy pending", "component-trust scan .",
    "ls ~/.claude/skills", "cd /tmp && rm -rf build", "node -e \"console.log(1)\"", "uv run component-trust check-installed-skills",
])
def test_normal_commands_are_not_touched(cmd):
    assert bash(cmd) is None


def test_normal_writes_are_not_touched(tmp_path):
    assert write("src/app.py", "print(1)", cwd=tmp_path) is None
    assert write("docs/adss-notes.md", "how to use adss", cwd=tmp_path) is None
