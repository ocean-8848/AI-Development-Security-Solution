"""K13 secure coding standard: what agents read, whether it is still there, and the same rules on code."""
import json
import os
import subprocess

import pytest

from configuration_checks.workstation import managed_baseline
from development_review import coding_standard
from security_policies import coding_rules
from tool_testing.places import TOOLS

ROOT = TOOLS
STD = coding_rules.load()


def test_host_check(tmp_path):
    managed, home = tmp_path / "m", tmp_path / "h"
    managed.mkdir(), (home / ".codex").mkdir(parents=True)
    assert [x.rule for x in coding_standard.check_host(STD, home, managed)[0]] == ["H030", "H030", "H030"]
    assert all("coding-standard compile" in x.evidence for x in coding_standard.check_host(STD, home, managed)[0]), "it says what to do"
    d = managed_baseline.load(ROOT / "examples/baseline.yaml")
    (managed / "managed-settings.json").write_text(json.dumps(managed_baseline.claude(d)))
    (managed / coding_rules.FILE).write_bytes(coding_rules.STANDARD.read_bytes())
    (home / ".codex/AGENTS.md").write_text("mine\n" + coding_standard.block(STD))
    assert coding_standard.check_host(STD, home, managed)[0] == []
    (managed / coding_rules.FILE).write_text("version: old\n")
    assert [x.rule for x in coding_standard.check_host(STD, home, managed)[0]] == ["H031"], "the hook would check with another version than the agents read"
    (managed / coding_rules.FILE).write_bytes(coding_rules.STANDARD.read_bytes())
    (home / ".codex/AGENTS.override.md").write_text("x")
    assert [x.rule for x in coding_standard.check_host(STD, home, managed)[0]] == ["H032"]


# ---------- hooks ----------

@pytest.mark.parametrize("name", ["hooks.json", "codex.json"])
def test_plugin_registers_the_checks(name):
    h = json.loads((ROOT / "hooks" / name).read_text())["hooks"]
    assert {"PreToolUse", "SessionStart", "PostToolUse", "Stop"} == set(h)


def test_the_installer_puts_the_codex_defaults_only_when_there_is_a_gateway(tmp_path):
    for name, login in (("with", {"gateway": "https://ai-gw.corp.example"}), ("without", {})):
        out, root = tmp_path / name, tmp_path / f"{name}-root"
        out.mkdir()
        files = managed_baseline.build({"login": login})
        for n, text in files.items():
            (out / n).write_text(text if isinstance(text, str) else json.dumps(text))
        std = tmp_path / "std"
        for n in (coding_rules.FILE, "claude/CLAUDE.md", "codex/AGENTS.md"):
            (std / n).parent.mkdir(parents=True, exist_ok=True)
            (std / n).write_text(coding_standard.compile_all(coding_rules.load())[n], "utf-8")
        r = subprocess.run(["sh", str(ROOT / "deploy/workstation/coding-standard/install-standard.sh"), str(std), str(out)], env={**os.environ, "ADSS_ROOT": str(root)}, capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        assert (root / "etc/codex/managed_config.toml").exists() == (name == "with")
