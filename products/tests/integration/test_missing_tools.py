"""Without a tool that another one only sometimes needs: each command that needs it names it and says how to install it, or does the rest and says what was not looked at."""
import io
import json
import sys
import time
import tomllib

import pytest

from tool_testing.commands import start
from tool_testing.places import TOOLS
from tool_testing.people import seed

PW = "correct horse battery"


def told(tool: str) -> str:
    return f"这一步要用工具 {tool}，但它没有安装。在仓库的 products/ 目录运行 uv pip install ./packages/{tool} 安装它"


@pytest.fixture
def without(monkeypatch, capsys):
    """Run a command as in an environment that does not have these tools. A person who is asked for something at the terminal answers."""
    from human_approval import reviewers
    for pid, role in (("dev", "employee"), ("sec", "security"), ("fin", "finance"), ("boss", "admin")):
        seed(pid, pid, role, "010-1", PW)
    monkeypatch.setattr("getpass.getpass", lambda prompt="": PW)

    def run(tools: str, *argv):
        for t in tools.split():
            monkeypatch.setitem(sys.modules, t.replace("-", "_"), None)
        for s in (sys.stdin, sys.stdout, sys.stderr):
            monkeypatch.setattr(s, "isatty", lambda: True, raising=False)
        capsys.readouterr()
        code = start(*argv)
        out = capsys.readouterr()
        return code, out.out, out.err
    return run


@pytest.fixture
def files(tmp_path):
    (tmp_path / "text.md").write_text("# 需求\n用户可以查询订单。\n", "utf-8")
    (tmp_path / "app.py").write_text("print(1)\n", "utf-8")
    skill = tmp_path / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("---\nname: notes\ndescription: 整理笔记\n---\n整理笔记。\n", "utf-8")
    return tmp_path


# tool that is missing, command. These commands cannot do their work without it: exit code 3
STOPS = [
    ("nonhuman-identity", "action-verification budget reserve {grant} r1 1 T1 --by dev"),
    ("component-trust", "agent-assessment scanner-accuracy {tools}/samples --llm off"),
    ("execution-isolation", "agent-assessment admission {tools}/examples/external-agent.yaml -- true"),
    ("tool-gateway", "agent-assessment safety-regression agent --model m --repeat 1"),
    ("ai-asset-registry", "component-trust registry bom"),
    ("execution-isolation", "configuration-checks runtime --sandbox"),
    ("credential-management", "credential-proxy check {tools}/examples/credential-proxy.yaml"),
    ("nonhuman-identity", "credential-proxy token coding-agent --service github-git"),
    ("ai-asset-registry", "development-review code run {files} --model a --model b --registered-only"),
    ("content-protection", "development-review design {files}/text.md"),
    ("content-protection", "development-review code run {files} --model a --model b"),
    ("component-trust", "endpoint-inventory local --skill-dir Codex={files}"),
    ("nonhuman-identity", "tool-gateway shared-mcp serve {tools}/examples/shared-mcp-gateway.yaml"),
]


@pytest.fixture
def grant():
    from action_verification import budget_ledger, out_of_band
    out_of_band.confirm_contact(out_of_band.set_contact("A", "010-2", "fin"), "sec")
    return budget_ledger.grant("fin", "bot", "A", "1", "CNY", 100, 100, int(time.time()) + 3600)


@pytest.mark.parametrize("tool,command", STOPS, ids=[f"{c.partition(' {')[0]} without {t}" for t, c in STOPS])
def test_a_command_that_needs_it_names_it(without, files, request, monkeypatch, tool, command):
    if command.startswith("endpoint-inventory local"):  # it runs on a Mac only, and says that first on another computer
        monkeypatch.setattr("endpoint_inventory.macos_collection.current", lambda: {"expected": ["Mac-local"], "snapshots": [{"device": "Mac-local", "coverage": "partial", "assets": []}]})
    gid = request.getfixturevalue("grant") if "{grant}" in command else ""
    program, *argv = command.split()
    code, out, err = without(tool, program, *(a.format(tools=TOOLS, files=files, grant=gid) for a in argv))
    assert code == 3 and told(tool) in err and "Traceback" not in err, (code, out[-500:], err[-500:])


def test_the_rest_of_an_endpoint_inventory_goes_on(without):
    code, out, err = without("ai-asset-registry component-trust", "endpoint-inventory", "fleet", TOOLS / "examples/fleet.json")
    assert code == 1 and json.loads(out)["unknown"]


def test_offboarding_names_what_it_did_not_look_at(without):
    code, out, err = without("action-verification credential-management decision-review incident-response", "nonhuman-identity", "offboarding", "list", "dev")
    assert code == 1 and all(t in out + err for t in ("action-verification", "credential-management", "decision-review", "incident-response"))


def test_a_person_can_still_be_switched_off(without):
    from human_approval import reviewers
    code, out, err = without("nonhuman-identity", "reviewer-directory", "deactivate", "dev", "--by", "boss")
    assert code == 0 and "没有核对此人名下的身份" in err and told("nonhuman-identity") in err, err
    with pytest.raises(reviewers.PeopleError):
        reviewers.get("dev")


def test_a_component_is_not_published_without_a_word_about_the_missing_test(without, files):
    without("execution-isolation", "component-trust", "registry", "submit", files / "skill", "--version", "1.0.0", "--by", "dev", "--llm", "off")
    from component_trust import artifact_registry
    (row,) = artifact_registry.listing()
    assert row["state"] != "published" and any("execution-isolation" in g for g in row["report"]["gaps"])


def test_the_key_audit_says_that_nobody_checked_the_application(without):
    from credential_management import credential_vault
    credential_vault.put("llm-key", "value-0123456789-abcdef", ["bot"], asset="AI-AGT-0001")
    code, out, err = without("ai-asset-registry", "credential-management", "audit")
    assert "没有核对对应的 AI 应用是否批准" in out and "ai-asset-registry" in out


def test_the_hook_blocks_what_it_cannot_scan_and_nothing_else(without, files, monkeypatch):
    def event(path, content):
        text = json.dumps({"hook_event_name": "PreToolUse", "session_id": "s", "cwd": str(files), "tool_name": "Write", "tool_input": {"file_path": str(files / path), "content": content}})
        monkeypatch.setattr(sys, "stdin", io.StringIO(text))
        return without("component-trust", "coding-agent-hooks", "--client", "claude")
    code, out, err = event(".claude/skills/x/SKILL.md", "整理笔记")
    assert "component-trust" in out + err and (code == 2 or '"deny"' in out)
    code, out, err = event("src/a.py", "x = 1")
    assert (code, out) == (0, "")


# step of a playbook, its arguments -> the tool that does it
STEPS = [("revoke_identity", {"agent": "bot"}, "nonhuman-identity"), ("disable_secret", {"name": "k"}, "credential-management"), ("disable_secrets_of", {"agent": "bot"}, "credential-management"),
         ("disable_model", {"model": "m"}, "model-gateway"), ("take_down", {"target": "wiki"}, "content-protection"), ("revoke_component", {"name": "notes"}, "component-trust")]


@pytest.mark.parametrize("do,args,tool", STEPS, ids=[x[0] for x in STEPS])
def test_a_containment_step_that_cannot_run_is_not_reported_as_done(without, monkeypatch, do, args, tool):
    from incident_response import containment
    book = {"title": "t", "steps": [{"do": do, "with": {k: "{%s}" % k for k in args}, "containment": True}]}
    monkeypatch.setattr(containment, "load", lambda: {"p": book})
    without(tool, "incident-response", "containment", "list")
    code, out, err = without(tool, "incident-response", "containment", "start", "p", *(f"{k}={v}" for k, v in args.items()), "--by", "sec")
    (case,) = containment.listing() or [err]
    assert code == 1 and "止损没有完成" in out and "✅" not in out and case["state"] != "contained", (out, err)
    assert tool in out or do == "revoke_component" and "在装有它的每台设备上停用或移除" in out


def test_events_are_judged_without_the_inventory(without):
    code, out, err = without("ai-asset-registry nonhuman-identity", "incident-response", "detection", "run")
    assert code == 0 and not err
    code, out, err = without("ai-asset-registry", "incident-response", "triage", "run")
    assert code == 0 and not err


def test_a_gateway_check_without_the_scanner_goes_to_a_person(without, files):
    (files / "config.yaml").write_text("model_list: []\ngeneral_settings: {master_key: os.environ/K, disable_env_credential_login: true, maximum_spend_logs_retention_period: 30d}\nmcp_servers: {notes: {command: notes-mcp}}\n")
    code, out, err = without("component-trust", "configuration-checks", "model-gateway", files / "config.yaml")
    assert code == 1 and "G037" in out and told("component-trust") in out and not err


def test_every_declared_tool_is_covered_here():
    """A new optional tool needs a line in this file."""
    covered = {(c.split()[0], t) for t, c in STOPS} | {("incident-response", t) for *_, t in STEPS} | {("incident-response", "ai-asset-registry")}
    covered |= {("nonhuman-identity", t) for t in ("action-verification", "credential-management", "decision-review", "incident-response")}
    covered |= {("reviewer-directory", "nonhuman-identity"), ("component-trust", "execution-isolation"), ("credential-management", "ai-asset-registry"),
                ("coding-agent-hooks", "component-trust"), ("configuration-checks", "component-trust"), ("endpoint-inventory", "ai-asset-registry")}
    declared = set()
    for p in (TOOLS / "packages").glob("*/pyproject.toml"):
        d = tomllib.loads(p.read_text("utf-8"))["project"]
        declared |= {(d["name"], t) for ts in d.get("optional-dependencies", {}).values() for t in ts}
    declared = {(a, b) for a, b in declared if a != "security-dashboard"}  # packages/security-dashboard/tests looks at all of them
    assert covered == declared
