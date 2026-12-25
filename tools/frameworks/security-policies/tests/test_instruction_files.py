"""One list of the files that an agent reads by itself. The scanner (K03), the hook and the change gate (K23) all use it."""
import pytest

RULES = ["CLAUDE.md", "CLAUDE.local.md", "sub/AGENTS.md", "AGENTS.override.md", "GEMINI.md", ".cursorrules", ".cursor/rules/style.mdc",
         ".claude/rules/x.md", ".claude/commands/x.md", ".claude/agents/x.md", ".github/copilot-instructions.md", ".github/instructions/py/a.instructions.md"]
CONFIG = [".claude/settings.json", ".codex/hooks.json", ".gemini/settings.json", ".agents/x.md", ".mcp.json", ".cursor/environment.json"]
CONTEXT = ["README.md", "docs/README", "readme.zh.md"]
OTHER = ["src/app.py", "docs/guide.md", "my-readme-notes.md", "CLAUDE.txt", "docs/instructions.md", "docs/cursor/rules/a.md", "figures/readme.svg"]


@pytest.mark.parametrize("path,kind", [*((p, "rule") for p in RULES), *((p, "config") for p in CONFIG), *((p, "context") for p in CONTEXT), *((p, None) for p in OTHER)])
def test_the_list(path, kind):
    from security_policies import instruction_files
    assert instruction_files.kind_of(path) == kind
