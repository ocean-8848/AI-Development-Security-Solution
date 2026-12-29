"""A check that got nothing to read does not say that something is safe. One empty file or an empty standard input is a mistake in the call (3); a folder without such a file is normal and is said."""
import io
import json

import pytest

from tool_testing.commands import start
from tool_testing.places import TOOLS

NORMS = str(TOOLS / "examples/norms.yaml")


@pytest.mark.parametrize("text", ["", " \n\t\n"])
@pytest.mark.parametrize("direction", ["input", "output"])
def test_nothing_on_the_standard_input_is_no_allow(monkeypatch, capsys, text, direction):
    monkeypatch.setattr("sys.stdin", io.StringIO(text))
    assert start("content-protection", "guard", "check", "--direction", direction) == 3
    out = capsys.readouterr()
    assert not out.out and "没有内容可检查" in out.err and "guard check <" in out.err, "it says how to pass the text"


def test_a_text_on_the_standard_input_still_works(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("今天的会议改到三点"))
    assert start("content-protection", "guard", "check") == 0 and json.loads(capsys.readouterr().out)["action"] == "allow"


@pytest.mark.parametrize("words", [["configuration-checks", "deployment"], ["configuration-checks", "repository"], ["configuration-checks", "workflow"], ["configuration-checks", "cloud-development"], ["credential-management", "app-check"],
                                   ["development-review", "prototype"], ["development-review", "coding-standard", "scan"], ["content-protection", "sensitive-data", "check"], ["component-trust", "scan"]], ids=" ".join)
def test_an_empty_file_is_a_mistake_in_the_call(capsys, tmp_path, words):
    (f := tmp_path / "empty.md").write_text("")
    assert start(*words, str(f)) == 3
    out = capsys.readouterr()
    assert "没有内容可检查" in out.err and "通过" not in out.out


@pytest.mark.parametrize("words", [["configuration-checks", "deployment"], ["configuration-checks", "workflow"], ["configuration-checks", "cloud-development"], ["configuration-checks", "baseline", "extensions"],
                                   ["credential-management", "app-check"], ["credential-management", "scan"], ["development-review", "coding-standard", "scan"], ["development-review", "prototype"], ["execution-isolation", "sandbox", "probe"]], ids=" ".join)
def test_a_folder_without_anything_to_read_says_so(capsys, tmp_path, words):
    assert start(*words, str(tmp_path)) == 0, "a pipeline can run the check in every repository"
    out = capsys.readouterr().out
    assert "没有内容可检查" in out and "✅" not in out


def test_a_check_that_read_nothing_is_no_evidence_for_an_asset(capsys, tmp_path):
    from inspection_runtime import finding_output
    for words in (["configuration-checks", "deployment"], ["development-review", "prototype"]):
        assert start(*words, str(tmp_path), "--format", "json") == 0
        with pytest.raises(ValueError, match="没有读到任何内容"):
            finding_output.outcome_of(json.loads(capsys.readouterr().out))
    (tmp_path / "Dockerfile").write_text("FROM python:3.12-slim@sha256:" + "a" * 64 + "\nUSER 1000\n")
    assert start("configuration-checks", "deployment", str(tmp_path), "--format", "json") in (0, 1)
    assert finding_output.outcome_of(json.loads(capsys.readouterr().out))


def test_a_command_without_words(capsys):
    assert start("content-protection", "intent", "check", NORMS, " ") == 3 and "没有内容可检查" in capsys.readouterr().err


def test_a_repository_without_code_registers_nothing(person, capsys, tmp_path):
    code, *_ = person("content-protection", "sensitive-data", "register", str(tmp_path), "--by", "ann")
    assert code == 3


@pytest.fixture
def same(tmp_path):
    """A repository whose two branches are the same."""
    import subprocess
    git = lambda *a: subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=x", "-c", "user.email=x@example.com", *a], check=True, capture_output=True)
    git("init", "-q", "-b", "main"), (tmp_path / "a.py").write_text("x = 1\n"), git("add", "."), git("commit", "-qm", "a"), git("branch", "work")
    return tmp_path


@pytest.mark.parametrize("words", [["development-review", "changes"], ["development-review", "merge-request", "run", "--no-ai"]], ids=" ".join)
def test_two_commits_without_a_change_between_them_are_a_mistake_in_the_call(capsys, same, words):
    assert start(*words, "main", "work", "--repo", str(same)) == 3
    out = capsys.readouterr()
    assert "没有内容可检查" in out.err and "git fetch" in out.err and not out.out


def test_the_service_answers_an_empty_merge_request_and_calls_it_no_pass(same):
    from development_review import merge_request_audit
    r = merge_request_audit.audit(same, "main", "work", use=[])
    assert merge_request_audit.headline(r) == "⚪ 没有内容可检查，不表示通过" and merge_request_audit.to_envelope(r)["result"] == "review"


@pytest.mark.parametrize("text", ["", "\n \n"])
def test_an_empty_file_of_events_is_no_sign_that_nothing_happened(capsys, tmp_path, text):
    (f := tmp_path / "events.jsonl").write_text(text)
    assert start("incident-response", "detection", "ingest", str(f)) == 3
    out = capsys.readouterr()
    assert "没有内容可检查" in out.err and "导入" not in out.out
