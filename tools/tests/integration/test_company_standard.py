"""The company standard goes from one file to the three places that use it, by the steps of the deployment guide and with no variable set by hand:
the installer puts it on a computer, where the hook reads it; the image of the audit service carries it, where the review of a merge request reads it."""
import io
import json
import os
import re
import shutil
import subprocess
import sys

import pytest

from coding_agent_hooks import client_events
from security_policies import coding_rules
from tool_testing.commands import start
from tool_testing.places import TOOLS
from tool_testing.scenes.plain import repo  # noqa: F401

MAC = sys.platform == "darwin"
RULE = """  - id: CS77
    title: 不直接调用旧的支付接口
    core: true
    rule: 支付只用公司的支付网关客户端 `pay_gateway`，不调用 `legacy_pay`。
    checks:
      - {lang: python, severity: high, code: true, pattern: '\\blegacy_pay\\('}

exceptions: []
"""
BAD = "def charge(order):\n    return legacy_pay(order)\n"


@pytest.fixture
def company(tmp_path):
    """The file that the security team writes: the example with one rule of its own."""
    p = tmp_path / "company/secure_coding_standard.yaml"
    p.parent.mkdir()
    p.write_text(coding_rules.STANDARD.read_text("utf-8").replace("exceptions: []\n", RULE).replace('version: "2026.12"', 'version: "corp-7"'), "utf-8")
    return p


@pytest.fixture
def machine(company, tmp_path, monkeypatch, capsys):
    """A computer on which the two steps of the guide were done: compile, then the installer. Returns the folder with the managed files."""
    monkeypatch.delenv("ADSS_STANDARD", raising=False)
    baseline = company.parent / "baseline.yaml"
    baseline.write_text((TOOLS / "examples/baseline.yaml").read_text("utf-8").replace("coding_standard: default", "coding_standard: secure_coding_standard.yaml"), "utf-8")
    assert start("development-review", "coding-standard", "compile", "--standard", company, "--out", tmp_path / "std") == 0
    assert start("configuration-checks", "baseline", "compile", baseline, "--out", tmp_path / "base") == 0
    root = tmp_path / "root"
    (root / ("Users" if MAC else "home") / "ann").mkdir(parents=True)
    r = subprocess.run(["sh", str(TOOLS / "deploy/install-standard.sh"), str(tmp_path / "std"), str(tmp_path / "base")], env={**os.environ, "ADSS_ROOT": str(root)}, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    capsys.readouterr()
    managed = root / ("Library/Application Support/ClaudeCode" if MAC else "etc/claude-code")
    monkeypatch.setattr(coding_rules, "MANAGED", {"darwin": str(managed), "linux": str(managed)})
    return managed


def hook(monkeypatch, capsys, event):
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(event)))
    code = client_events.main("claude", "off")
    out = capsys.readouterr().out
    return code, json.loads(out) if out else {}


def wrote(folder, text=BAD):
    return {"hook_event_name": "PostToolUse", "tool_name": "Write", "cwd": str(folder), "session_id": "s", "tool_input": {"file_path": str(folder / "pay.py"), "content": text}}


# ---------- the hook on an installed computer ----------

def test_the_hook_of_an_installed_computer_reports_the_company_rule(machine, tmp_path, monkeypatch, capsys):
    code, out = hook(monkeypatch, capsys, wrote(tmp_path))
    assert code == 0 and "CS77" in out["reason"] and "corp-7" in out["reason"] and "示例" not in out["reason"]
    (machine / coding_rules.FILE).unlink()  # without the installed file nothing knows the company rule, and the start of a session says so
    assert hook(monkeypatch, capsys, wrote(tmp_path)) == (0, {})
    _, out = hook(monkeypatch, capsys, {"hook_event_name": "SessionStart", "cwd": str(tmp_path)})
    assert "没有配置公司规范" in out["systemMessage"]


def test_the_start_of_a_session_is_quiet_when_the_company_standard_is_there(machine, tmp_path, monkeypatch, capsys):
    assert hook(monkeypatch, capsys, {"hook_event_name": "SessionStart", "cwd": str(tmp_path)}) == (0, {})
    (machine / coding_rules.FILE).write_text("rules: [", "utf-8")
    _, out = hook(monkeypatch, capsys, {"hook_event_name": "SessionStart", "cwd": str(tmp_path)})
    assert "编码规范读不出来" in out["systemMessage"], "a broken file must not look like a clean start"


def test_a_finding_of_the_example_says_that_it_is_the_example(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("ADSS_STANDARD", raising=False)
    monkeypatch.setattr(coding_rules, "MANAGED", {"darwin": str(tmp_path), "linux": str(tmp_path)})
    _, out = hook(monkeypatch, capsys, wrote(tmp_path, "subprocess.run(x, shell=True)\n"))
    assert "CS02" in out["reason"] and "没有配置公司规范" in out["reason"]


def test_the_collector_reports_the_standard_with_the_same_fields_and_states(machine, tmp_path):
    """The collector needs no development-review, so nothing but this test keeps the two reports of a computer the same."""
    from development_review import coding_standard
    from endpoint_inventory import endpoint_collector
    home = next((tmp_path / "root" / ("Users" if MAC else "home")).iterdir())
    agents, claude, rules = home / ".codex/AGENTS.md", machine / "CLAUDE.md", machine / coding_rules.FILE
    (machine / "managed-settings.json").unlink()  # it holds the same text as CLAUDE.md

    def both():
        d = coding_rules.load()
        mine = endpoint_collector.collect_home(home, machine, {})["standard"]
        assert set(mine) == {*coding_standard.about_standard(d), "places"}
        return mine, coding_standard.about_standard(d) | {"places": coding_standard.places(d, home, machine)}

    states = lambda x: {p["client"]: p["state"] for p in x["places"]}
    mine, theirs = both()
    assert {k: mine[k] for k in mine if k != "places"} == {k: theirs[k] for k in theirs if k != "places"} and mine["origin"] == "managed" and mine["version"] == "corp-7"
    assert states(mine) == states(theirs) == {"claude": "current", "hook": "current", "codex": "current"}
    for change, client, state in ((lambda: claude.write_text(claude.read_text("utf-8").replace("corp-7", "corp-6"), "utf-8"), "claude", "changed"), (claude.unlink, "claude", "missing"),
                                  (lambda: agents.write_text("mine", "utf-8"), "codex", "changed"), (agents.unlink, "codex", "missing"), (lambda: agents.with_name("AGENTS.override.md").write_text("x"), "codex", "overridden"),
                                  (rules.unlink, "hook", "missing")):
        change()
        mine, theirs = both()
        assert states(mine)[client] == states(theirs)[client] == state
    assert mine["origin"] == theirs["origin"] == "example" and mine["version"] == "", "the collector does not know which example the hook carries"


# ---------- the audit service and the pipeline ----------

def image_folder(company, tmp_path):
    """What the image has in the managed folder: the line of the Dockerfile, done by hand."""
    source, target = re.search(r"^COPY (deploy/\S+/) (/etc/claude-code/)$", (TOOLS / "deploy/Dockerfile").read_text("utf-8"), re.M).groups()
    etc = tmp_path / "image" / target.strip("/")
    shutil.copytree(TOOLS / source, etc)
    if company:
        shutil.copy(company, etc)
    return etc


def test_the_review_of_a_merge_request_in_the_image_uses_the_company_rule(company, repo, tmp_path, monkeypatch, capsys):
    r, commit, _ = repo
    commit({"pay.py": BAD})
    monkeypatch.delenv("ADSS_STANDARD", raising=False)
    for has, code in ((company, 2), (None, 0)):
        etc = image_folder(has, tmp_path / str(bool(has)))
        monkeypatch.setattr(coding_rules, "MANAGED", {"darwin": str(etc), "linux": str(etc)})
        assert start("development-review", "merge-request", "run", "main", "--repo", r, "--no-ai", "--out", tmp_path / "out") == code
        said, report = capsys.readouterr().out, json.loads((tmp_path / "out/report.json").read_text("utf-8"))
        assert ("CS77" in said) == bool(has) and ("没有配置公司规范" in said) == (not has)
        assert report["standard_source"]["origin"] == ("managed" if has else "example") and len(report["standard_source"]["sha256"]) == 64


def test_the_installer_refuses_two_versions_of_the_standard(company, machine, tmp_path):
    (tmp_path / "base" / coding_rules.FILE).write_text("other", "utf-8")
    r = subprocess.run(["sh", str(TOOLS / "deploy/install-standard.sh"), str(tmp_path / "std"), str(tmp_path / "base")], env={**os.environ, "ADSS_ROOT": str(tmp_path / "root2")}, capture_output=True, text=True)
    assert r.returncode == 1 and "不是同一版本" in r.stderr and not (tmp_path / "root2").exists()


# ---------- the example for Jamf Pro. Only its scripts run here; no Jamf Pro was used ----------

@pytest.mark.skipif(not MAC, reason="the scripts are for macOS")
def test_the_jamf_example_installs_the_standard_and_reports_its_version(company, tmp_path, person):
    place, root = tmp_path / "Security Standard", tmp_path / "root"
    env = {**os.environ, "ADSS_ROOT": str(root)}
    go = lambda name, *args: subprocess.run(["sh", str(TOOLS / "deploy/jamf" / name), *args], env=env, capture_output=True, text=True)
    policy = lambda: go("install-standard-policy.sh", "/", "mac", "ann", str(place))
    assert go("extension-attribute-standard-version.sh").stdout == "<result>missing</result>\n" and policy().returncode == 1, "nothing is there before the package"
    person("development-review", "coding-standard", "compile", "--standard", str(company), "--out", str(place / "standard"))
    shutil.copy(TOOLS / "deploy/install-standard.sh", place)
    done = policy()
    folder = root / "Library/Application Support/ClaudeCode"
    assert done.returncode == 0 and (folder / coding_rules.FILE).read_bytes() == company.read_bytes(), done.stderr
    assert not (folder / "managed-settings.json").exists(), "the settings come with the configuration profile"
    assert re.fullmatch(r"<result>corp-7 [0-9a-f]{12}</result>\n", go("extension-attribute-standard-version.sh").stdout)


@pytest.mark.skipif(not MAC, reason="plutil belongs to macOS")
def test_the_property_lists_of_the_jamf_example_hold_the_same_settings(tmp_path, person):
    """The commands of deploy/jamf/README.md, run as they are written."""
    import base64
    import plistlib
    mine = tmp_path / "baseline.yaml"  # with a gateway: without one there are no Codex defaults, as the guide says
    mine.write_text((TOOLS / "examples/baseline.yaml").read_text("utf-8").replace("\nlogin:\n", "\nlogin:\n  gateway: https://ai-gw.corp.example\n"), "utf-8")
    person("configuration-checks", "baseline", "compile", str(mine), "--out", str(tmp_path / "out/baseline"))
    lines = [x for x in (TOOLS / "deploy/jamf/README.md").read_text("utf-8").splitlines() if x.startswith("plutil ")]
    assert len(lines) == 3
    subprocess.run(["sh", "-ec", "\n".join(lines)], cwd=tmp_path, check=True)
    read = lambda name: plistlib.loads((tmp_path / "out" / name).read_bytes())
    assert read("baseline/com.anthropic.claudecode.plist") == json.loads((tmp_path / "out/baseline/claude-managed-settings.json").read_text("utf-8"))
    for key, name in (("requirements_toml_base64", "codex-requirements.toml"), ("config_toml_base64", "codex-managed_config.toml")):
        assert base64.b64decode(read("com.openai.codex.plist")[key]) == (tmp_path / "out/baseline" / name).read_bytes()
