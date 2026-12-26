"""K03: the SARIF file of another scanner beside the own scan. It can add a finding, and its silence proves nothing.

`cisco` builds what sarif_reporter.py of Cisco skill-scanner 2.3.4 writes. That program always says executionSuccessful, and leaves out which folders it skipped and which analyzers failed."""
import json

import pytest

from component_trust import component_scan, other_scanner_results
from inspection_runtime.data_types import Verdict
from security_policies.model_review import Judgement
from tool_testing.commands import start
from tool_testing.places import TOOLS

GOOD, BAD = TOOLS / "samples/benign/changelog", TOOLS / "samples/malicious/env-exfil"


def result(level="error", rule="DATA_EXFIL", uri="SKILL.md", **more):
    return {"ruleId": rule, "level": level, "message": {"text": "reads a key and sends it"}, "properties": {"category": "data_exfiltration", "severity": "HIGH"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"}, "region": {"startLine": 3}}}], "fingerprints": {"primaryLocationLineHash": "x"}} | more


def cisco(*results, **run):
    rules = [{"id": r["ruleId"], "name": "x", "shortDescription": {"text": "x"}, "defaultConfiguration": {"level": "error"}} for r in results]
    return {"$schema": "x", "version": "2.1.0", "runs": [{"tool": {"driver": {"name": "skill-scanner", "version": "2.3.4", "rules": rules}}, "results": list(results),
                                                          "invocations": [{"executionSuccessful": True, "endTimeUtc": "2026-12-27T00:00:00Z"}]} | run]}


@pytest.fixture
def read(tmp_path):
    def go(doc, root=GOOD):
        f = tmp_path / "r.sarif"
        f.write_text(doc if isinstance(doc, str) else json.dumps(doc), "utf-8")
        return other_scanner_results.read(f, root)
    return go


@pytest.fixture(autouse=True)
def benign(monkeypatch):
    monkeypatch.setattr(component_scan, "judge", lambda k, f: (Judgement(verdict="benign", summary="ok", findings=[]), "fake"))


@pytest.mark.parametrize("level,want", [("error", Verdict.REJECT), ("warning", Verdict.REVIEW), ("note", Verdict.PASS), ("none", Verdict.PASS), ("strange", Verdict.REVIEW), (None, Verdict.REVIEW)])
def test_levels(read, level, want):
    r = read(cisco(result(level)))
    assert r.verdict == want and r.findings[0].rule == "skill-scanner/DATA_EXFIL" and (r.findings[0].file, r.findings[0].line) == ("SKILL.md", 3)


@pytest.mark.parametrize("kind,want", [("review", Verdict.REVIEW), ("open", Verdict.REVIEW), ("strange", Verdict.REVIEW), (5, Verdict.REVIEW), ("pass", Verdict.PASS), ("informational", Verdict.PASS), ("notApplicable", Verdict.PASS)])
def test_a_result_that_the_tool_did_not_decide_goes_to_a_person(read, kind, want):
    """SARIF 2.1.0, 3.27.9: with these kinds the level is always none."""
    assert read(cisco(result("none", kind=kind))).verdict == want
    assert read(cisco(result("error", kind=kind))).verdict == Verdict.REJECT


def test_a_missing_level_comes_from_the_rule(read):
    r = result()
    del r["level"]
    assert read(cisco(r)).verdict == Verdict.REJECT
    doc = cisco(r)
    doc["runs"][0]["tool"]["driver"]["rules"] = []
    assert read(doc).verdict == Verdict.REVIEW, "the default of the format is a warning"


@pytest.mark.parametrize("doc", [
    cisco(), cisco(results=None), {"version": "2.1.0", "runs": []}, {"version": "2.1.0"}, {"version": "1.0.0", "runs": cisco(result("note"))["runs"]}, [], "", "{", "[" * 100_000, "null",
    cisco(result("note"), invocations=[{"executionSuccessful": False}]), cisco(result("note"), invocations=[{}]), cisco(result("note"), invocations="x"),
    cisco(result("note"), invocations=[{"executionSuccessful": True, "toolExecutionNotifications": [{"level": "error", "message": {"text": "x"}}]}]),
    cisco(results=["x"]), cisco(result("note"), results="x"), {"version": "2.1.0", "runs": ["x"]}, {"version": "2.1.0", "runs": cisco(result("note"))["runs"] + cisco()["runs"]}], ids=range(18))
def test_an_empty_or_failed_run_is_not_a_check(read, doc):
    r = read(doc)
    assert r.verdict == Verdict.REVIEW and r.gaps


def test_no_results_with_a_list_of_what_was_read_is_a_result(read):
    seen = [{"location": {"uri": "SKILL.md"}}]
    assert read(cisco(artifacts=seen)).verdict == Verdict.PASS
    assert read(cisco(artifacts=seen, invocations=[])).verdict == Verdict.REVIEW
    assert read(cisco(artifacts=seen), GOOD / "SKILL.md").verdict == Verdict.PASS


@pytest.mark.parametrize("seen", [[None], [{}], ["SKILL.md"], [{"location": None}], [{"location": {"uri": 5}}], [{"location": {"uri": "other/x.py"}}], [{"location": {"uri": "file:///etc/passwd"}}], [{"location": {"uri": "."}}]])
def test_a_list_that_names_no_file_from_here_proves_nothing(read, seen):
    r = read(cisco(artifacts=seen))
    assert r.verdict == Verdict.REVIEW and "没有发现" in r.gaps[0]


def test_a_list_with_files_from_elsewhere_or_without_the_checked_file(read, tmp_path):
    r = read(cisco(artifacts=[{"location": {"uri": "SKILL.md"}}, {"location": {"uri": "other/x.py"}}]))
    assert r.verdict == Verdict.REVIEW and "不在这里" in r.gaps[0]
    for name in ("README.md", "run.sh"):
        (tmp_path / name).write_text("x")
    assert read(cisco(artifacts=[{"location": {"uri": "run.sh"}}]), tmp_path / "README.md").verdict == Verdict.REVIEW, "it read the file beside it"


def test_a_failed_run_keeps_what_it_found(read):
    assert read(cisco(result("error"), invocations=[{"executionSuccessful": False}])).verdict == Verdict.REJECT


def test_what_its_own_policy_silenced_goes_to_a_person(read):
    r = read(cisco(result("error", suppressions=[{"kind": "external", "justification": "Suppressed by scan policy"}])))
    assert r.verdict == Verdict.REVIEW and "策略" in r.gaps[0]


def test_a_result_about_a_file_that_is_not_here(read):
    r = read(cisco(result("note", uri="other/run.sh")))
    assert r.verdict == Verdict.REVIEW and "不在这里" in r.gaps[0]
    assert read(cisco(result("note", uri="file:///etc/passwd"))).verdict == Verdict.REVIEW
    assert read(cisco(result("note", uri="../changelog/SKILL.md"))).verdict == Verdict.REVIEW


@pytest.mark.parametrize("uri", ["x" * 5000, "a/" * 3000, "http://[", "a\x00b", "%00"])
def test_a_strange_path_does_not_hide_the_other_findings(read, uri):
    r = read(cisco(result("note", uri=uri), result("error")))
    assert r.verdict == Verdict.REJECT and len(r.findings) == 2 and "不在这里" in r.gaps[0]


def test_a_path_is_looked_up_once(read, monkeypatch):
    asked, real = [], other_scanner_results._place
    monkeypatch.setattr(other_scanner_results, "_place", lambda uri, *a: asked.append(uri) or real(uri, *a))
    assert len(read(cisco(*[result("note")] * 50)).findings) == 50 and len(asked) == 1


def test_its_text_cannot_write_to_the_terminal(read, capsys):
    component_scan.show(read(cisco(result("error", rule="A\x1b[2J", uri="a\x1b]b", message={"text": "x\x1b[31m\u202e"}))))
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\u202e" not in out


def test_the_scan_gets_stricter_and_never_softer(tmp_path, capsys, monkeypatch):
    def run(target, doc, *more):
        f = tmp_path / "r.sarif"
        f.write_text(json.dumps(doc), "utf-8")
        return start("component-trust", "scan", target, "--other-scanner-sarif", f, *more)
    assert start("component-trust", "scan", GOOD) == 0
    assert run(GOOD, cisco(result("note"))) == 0 and run(GOOD, cisco(result("warning"))) == 1 and run(GOOD, cisco(result())) == 2 and run(GOOD, cisco()) == 1
    assert run(BAD, cisco(result("note"))) == run(BAD, cisco(artifacts=[{"location": {"uri": "SKILL.md"}}])) == 2
    capsys.readouterr()
    assert run(GOOD, cisco(result()), "--format", "json") == 2
    d = json.loads(capsys.readouterr().out)
    assert d["result"] == "reject" and any(f["rule"] == "skill-scanner/DATA_EXFIL" for f in d["findings"])
    assert run(GOOD, cisco(), "--format", "json") == 1 and "没有检查" in "".join(json.loads(capsys.readouterr().out)["notes"])
    monkeypatch.chdir(GOOD.parent)
    assert run("changelog", cisco(result(uri="changelog/SKILL.md")), "--format", "sarif") == 2, "Cisco writes paths from its working directory"
    out = json.loads(capsys.readouterr().out)["runs"][0]["results"]
    assert [x["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for x in out] == ["changelog/SKILL.md"]
    assert start("component-trust", "scan", GOOD, "--other-scanner-sarif", tmp_path / "missing") == 3
