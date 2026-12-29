"""The installer of the coding standard, run against a directory in place of the real root."""
import os
import subprocess
import sys

import pytest

from development_review import coding_standard
from security_policies import coding_rules
from tool_testing.places import TOOLS

TOOL = TOOLS / "deploy/workstation/coding-standard/install-standard.sh"
MAC = sys.platform == "darwin"


@pytest.fixture
def host(tmp_path):
    std, root = coding_rules.load(), tmp_path / "root"
    for n, t in coding_standard.compile_all(std).items():
        (tmp_path / "std" / n).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "std" / n).write_text(t, "utf-8")
    home = root / ("Users" if MAC else "home") / "ann"
    (home / ".codex").mkdir(parents=True)
    managed = root / ("Library/Application Support/ClaudeCode" if MAC else "etc/claude-code")
    run = lambda: subprocess.run(["sh", str(TOOL), str(tmp_path / "std")], env={**os.environ, "ADSS_ROOT": str(root)}, capture_output=True, text=True)
    return std, home, managed, run


def test_installed_standard_passes_the_check_and_keeps_own_text(host):
    std, home, managed, run = host
    (home / ".codex/AGENTS.md").write_text("my own notes\n")
    assert coding_standard.check_host(std, home, managed)[0]
    for _ in range(2):
        assert run().returncode == 0
    assert not coding_standard.check_host(std, home, managed)[0]
    text = (home / ".codex/AGENTS.md").read_text("utf-8")
    assert "my own notes" in text and text.count(coding_standard.BEGIN) == 1


def test_broken_markers_are_not_guessed_at(host):
    _, home, _, run = host
    (home / ".codex/AGENTS.md").write_text(coding_standard.BEGIN + "\nmy own notes\n", "utf-8")
    assert run().returncode == 1 and "my own notes" in (home / ".codex/AGENTS.md").read_text("utf-8")
