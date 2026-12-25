"""K08 intent and K06 sessions: what a call wants, which messages are new, which result belongs to which call."""
from tool_testing.places import TOOLS

NORMS = TOOLS / "examples/norms.yaml"


# ---------- through the gateway ----------

def test_command_line(person):
    assert person("content-protection", "intent", "check", str(NORMS), "vercel --prod")[0] == 2
    assert person("content-protection", "intent", "check", str(NORMS), "npm test")[0] == 0
