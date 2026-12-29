"""One change that is released in several parts is one decision. The person who releases writes its number, and the rules that look at habits read it."""
import re

import pytest

from content_protection import retrieval_access
from human_approval import reviewers
from incident_response import event_detection
from inspection_runtime.state_store import Audit
from tool_testing.commands import start
from tool_testing.people import seed

PASS = "correct horse battery"
yes = lambda: [e for e in Audit().read() if e["event"] == "human_approval"]
found = lambda uc: [a for a in event_detection.run() if a["rule"] == uc]


@pytest.fixture
def wiki(monkeypatch):
    seed("ann", "ann", "security", "13800000000", PASS)
    reviewers.sign_in("ann", PASS)
    monkeypatch.setattr(reviewers, "login", lambda who: reviewers.get(who))
    retrieval_access.add_source("wiki", "main", "T2", "ann")


def quarantined(monkeypatch):
    """The document waits again, as after an edit of its text."""
    monkeypatch.setattr(retrieval_access, "_release", lambda c, doc, by: None)
    with retrieval_access.db(retrieval_access.SCHEMA) as c:
        names = [r[1] for r in c.execute("PRAGMA table_info(rag_docs)")]
        row = {"id": "D-1", "source": "wiki", "title": "价格表", "state": "quarantine", "acl": '["all"]'}
        c.execute(f"INSERT INTO rag_docs({','.join(names)}) VALUES({','.join('?' * len(names))})", [row.get(n, "") for n in names])


def test_three_releases_of_one_change_count_once(wiki, monkeypatch, capsys):
    quarantined(monkeypatch)
    for _ in range(3):
        assert start("content-protection", "retrieval", "release", "D-1", "--by", "ann", "--change", "CHG-7") == 0
    assert [e["change"] for e in yes()] == ["CHG-7"] * 3 and not found("UC-50")


def test_without_a_number_each_release_counts(wiki, monkeypatch, capsys):
    quarantined(monkeypatch)
    for _ in range(3):
        assert start("content-protection", "retrieval", "release", "D-1", "--by", "ann") == 0
    assert not any("change" in e for e in yes()) and len(found("UC-50")) == 1


def test_three_changes_are_three_decisions(wiki, monkeypatch, capsys):
    quarantined(monkeypatch)
    for i in range(3):
        assert start("content-protection", "retrieval", "release", "D-1", "--by", "ann", "--change", f"CHG-{i}") == 0
    assert len(found("UC-50")) == 1


@pytest.mark.parametrize("bad", ["", "two words", "-x", "a\nb", "x" * 65])
def test_what_is_no_number_is_refused_before_anything_changes(wiki, monkeypatch, capsys, bad):
    quarantined(monkeypatch)
    assert start("content-protection", "retrieval", "release", "D-1", "--by", "ann", f"--change={bad}") == 3
    assert "变更单号" in capsys.readouterr().err and not yes()


# Every command that writes an exception which the rules count. The value goes into the event through the same call
COMMANDS = ["content-protection retrieval release", "content-protection retrieval release-batch", "component-trust package accept", "component-trust verdicts forget", "component-trust install skill", "component-trust install mcp",
            "tool-gateway policy resume", "tool-gateway policy task", "tool-gateway policy store-empty", "nonhuman-identity agent restore", "nonhuman-identity offboarding exempt", "ai-asset-registry accept-risk",
            "ai-asset-registry sign-risk", "development-review code accept-gaps", "development-review merge-request accept-gaps"]


@pytest.mark.parametrize("command", COMMANDS)
def test_every_command_of_an_exception_takes_the_number(capsys, command):
    assert start(*command.split(), "--help") == 0 and re.search(r"--change\s+变更单号", capsys.readouterr().out)


def test_the_number_of_a_kind_that_counts_is_not_lost_on_the_way():
    """record_approval() of each of these kinds gets the number from its caller, not only from the command."""
    import ast

    import code_map
    counted = {"document_release", "document_release_batch", "source_release", "risk", "absent_owner", "audit_gaps", "install", "package", "empty_store", "agent_resume", "identity_restore"}
    seen = {}
    for text in code_map.sources().values():
        for n in ast.walk(ast.parse(text)):
            if isinstance(n, ast.Call) and getattr(n.func, "attr", getattr(n.func, "id", "")) == "record_approval":
                a = n.args[0]
                for v in (a.body, a.orelse) if isinstance(a, ast.IfExp) else (a,):
                    if v.value in counted:
                        seen.setdefault(v.value, []).append(len(n.args) == 5 and getattr(n.args[4], "id", getattr(n.args[4], "attr", "")) == "change")
    assert seen.keys() == counted and all(all(x) for x in seen.values()), seen
