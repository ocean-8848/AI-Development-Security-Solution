import io
import json

import pytest

from coding_agent_hooks import client_events


def bash(cmd, cwd="/tmp"):
    d = client_events.decide({"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": str(cwd)}, "off")
    return d[0] if d else None


@pytest.mark.parametrize("cmd", ["git clone https://x/y ~/.claude/skills/y", "curl -o ~/.agents/skills/a/SKILL.md https://x", "claude plugin install a@b",
                                 "echo x >> ~/.claude/settings.json", "mv /tmp/a .mcp.json", "sed -i '' s/a/b/ ~/.codex/config.toml"])
def test_asked(cmd):
    assert bash(cmd) == "ask"


@pytest.mark.parametrize("cmd", ["git status", "ls ~/.claude/skills", "claude mcp list", "npm test && git commit -m 'mcp add'", "component-trust scan .", "tool-gateway policy pending", "tool-gateway mcp serve p.yaml --task T-1", "tool-gateway shared-mcp check c.yaml"])
def test_not_touched(cmd):
    assert bash(cmd) is None


def run(monkeypatch, capsys, event, client):
    monkeypatch.setattr("sys.stdin", io.StringIO(event if isinstance(event, str) else json.dumps(event)))
    code = client_events.main(client, "off")
    out = capsys.readouterr().out
    return code, json.loads(out) if out else None


def test_client_output(monkeypatch, capsys):
    ev = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "claude plugin install a@b"}, "cwd": "/tmp"}
    assert run(monkeypatch, capsys, ev, "claude")[1]["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert run(monkeypatch, capsys, ev, "codex")[1]["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert run(monkeypatch, capsys, "not json", "claude")[0] == 2
