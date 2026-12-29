"""K08 intent and K06 sessions: what a call wants, which messages are new, which result belongs to which call."""
from pathlib import Path

import pytest

from security_policies import tool_call_intent


# ---------- what a command wants ----------

def test_joined_separators_do_not_hide_a_command():
    from coding_agent_hooks.client_events import check_bash
    assert tool_call_intent.of_command("(cd web && vercel --prod);true")[0].target == "vercel.com"
    assert check_bash("(true);claude mcp add x -- npx y", Path("/tmp"))[0][0] == "deny"


@pytest.mark.parametrize("command", ["timeout 300 claude mcp add x -- npx y", "sudo -u dev claude mcp add x -- npx y", "timeout -k 5 60 claude mcp add x -- npx y"])
def test_a_wrapper_does_not_hide_a_command_from_the_hook(command):
    from coding_agent_hooks.client_events import check_bash
    assert check_bash(command, Path("/tmp"))[0][0] == "deny"
