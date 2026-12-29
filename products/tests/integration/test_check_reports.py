"""The JSON of a check goes from the command that writes it to the one that reads it, as it is: no test and no user reshapes it."""
import json
import subprocess

import pytest

from ai_asset_registry import asset_intake
from human_approval import reviewers
from tool_testing.answers import REASONS
from tool_testing.places import TOOLS
from tool_testing.people import seed

FIELDS = {"report_version", "run", "target", "result", "findings", "notes"}
CODES = {"pass": 0, "review": 1, "reject": 2}
S = "{tools}/samples"
CHECKS = [
    f"component-trust scan {S}/benign/changelog --llm off", f"component-trust scan {S}/malicious/hidden-unicode --llm off", f"component-trust scan {S}/benign --llm off",
    f"configuration-checks deployment {S}/deploy/good", f"configuration-checks deployment {S}/deploy/bad", f"configuration-checks workflow {S}/workflow", f"configuration-checks cloud-development {S}/cloud",
    f"configuration-checks model-gateway {S}/gateway", f"configuration-checks component-vulnerabilities check {S}/aivuln/bad",
    f"configuration-checks repository {S}/deploy/good --fail-on medium", f"configuration-checks repository {S}/deploy/bad --fail-on medium", "configuration-checks runtime", "configuration-checks client-access check --gateway https://gw.example",
    f"credential-management app-check {S}/appkeys/bad", "credential-management audit", f"development-review prototype {S}/proto", "development-review changes HEAD~1 HEAD --repo {repo}",
    "agent-assessment admission {tools}/examples/external-agent.yaml",
]


@pytest.fixture
def aid():
    for p, r in (("own", "business"), ("sec", "security")):
        seed(p, p, r, "13800000000", "correct horse battery")
    return asset_intake.add({"name": "helper", "type": "app", "owners": {"business": "own", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R0", "public": False,
                             "affects_people_or_money": False, "in_business_process": True, "reasons": REASONS, "reads_t4": False, "kill_switch": True})


@pytest.fixture
def repo(tmp_path):
    folder = tmp_path / "repo"
    subprocess.run(["git", "-c", "user.name=a", "-c", "user.email=a@example.com", "-c", "init.defaultBranch=main", "init", "-q", folder], check=True)
    subprocess.run(["git", "-c", "user.name=a", "-c", "user.email=a@example.com", "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "x"], cwd=folder, check=True)
    (folder / "notes.md").write_text("one line\n")  # without a change there is nothing to check, and no result
    subprocess.run(["git", "add", "."], cwd=folder, check=True)
    subprocess.run(["git", "-c", "user.name=a", "-c", "user.email=a@example.com", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "y"], cwd=folder, check=True)
    return folder


@pytest.mark.parametrize("command", CHECKS)
def test_the_output_of_a_check_can_be_recorded_as_it_is(aid, repo, person, tmp_path, command):
    program, *argv = (w.format(tools=TOOLS, repo=repo) for w in command.split())
    code, out = person(program, *argv, "--format", "json")
    d = json.loads(out)
    assert d.keys() >= FIELDS and d["report_version"] == 1 and code == CODES[d["result"]]
    (tmp_path / "report.json").write_text(out, "utf-8")
    code, said = person("ai-asset-registry", "record-check", aid, "scan", str(tmp_path / "report.json"))
    (kept,) = asset_intake.checks(aid)
    assert code == (2 if d["result"] == "reject" else 0) == (2 if kept["blocking"] else 0), said
    assert bool(kept["review"]) >= (d["result"] == "review")


def test_a_scan_that_did_not_finish_is_not_recorded_as_a_pass(aid, person, tmp_path):
    """The model was asked for and is not there: no finding, only a note."""
    out = person("component-trust", "scan", str(TOOLS / "samples/benign/changelog"), "--format", "json")[1]
    d = json.loads(out)
    assert d["result"] == "review" and d["notes"]
    (tmp_path / "r.json").write_text(out, "utf-8")
    assert person("ai-asset-registry", "record-check", aid, "scan", str(tmp_path / "r.json"))[0] == 0
    assert [bool(x["review"]) for x in asset_intake.checks(aid)] == [True]


@pytest.mark.parametrize("content,said", [("[]", "0.2.0 以前"), ('{"target": "x"}', "要有 target"), ('{"target": "x", "result": "fine", "findings": []}', "要有 target"), ('{"report_version": 9}', "不认识 report_version 9"), ("{", "r.json")])
def test_another_file_is_refused_with_the_fields_that_it_needs(aid, person, capsys, tmp_path, content, said):
    from tool_testing.commands import start
    (tmp_path / "r.json").write_text(content, "utf-8")
    assert start("ai-asset-registry", "record-check", aid, "scan", tmp_path / "r.json") == 3
    assert said in capsys.readouterr().err and not asset_intake.checks(aid)
