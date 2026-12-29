"""Sending refused results again is a step of a person. The outlet itself: inspection-runtime/tests/test_result_outlet.py."""
import pytest
import yaml

from human_approval import result_retry, reviewers, task_identity
from inspection_runtime import result_outlet
from inspection_runtime.state_store import Audit, db
from tool_testing.people import seed


@pytest.fixture
def refused(tmp_path, monkeypatch):
    for pid, role in (("sec", "security"), ("ann", "employee")):
        seed(pid, pid, role, "1", "correct horse battery")
    cfg = tmp_path / "outlet.yaml"
    cfg.write_text(yaml.safe_dump({"file": str(tmp_path / "out.jsonl")}))
    monkeypatch.setenv("RESULT_OUTLET", str(cfg))
    with db(result_outlet.SCHEMA) as c:
        c.execute("INSERT INTO result_outbox(id, sink, body, state, tries, due, note, at) VALUES('r1','file','{}','refused',20,0,'',0)")
    return tmp_path / "out.jsonl"


def test_only_a_person_in_the_role(refused):
    for who in ("", None, "nobody", "agent:refund", "ann"):
        with pytest.raises(reviewers.PeopleError):
            result_retry.retry(who)
    assert result_outlet.status()[0]["state"] == "refused"


def test_the_command_asks_for_the_person(refused, monkeypatch, capsys):
    assert result_retry.main(["--by", "sec"]) == 3 and "终端" in capsys.readouterr().err and not refused.exists(), "a script has no terminal"
    monkeypatch.setattr(reviewers, "login", reviewers.get)
    assert result_retry.main(["--by", "sec"]) == 0 and refused.read_text() == "{}\n"
    assert [e["user"] for e in Audit().read() if e["event"] == "result_retry"] == ["sec"]


def test_a_job_sends_again_without_a_person(refused, tmp_path, monkeypatch):
    seed("boss", "B", "admin", "1", "correct horse battery")
    f = task_identity.issue("resend", "python -m human_approval.result_retry", "0-23", 30, tmp_path / "id.json", "boss")
    reviewers.sign_out()
    assert result_retry.main(["--task-identity", str(f)]) == 0 and refused.read_text() == "{}\n"
    assert [e["user"] for e in Audit().read() if e["event"] == "result_retry"] == ["task:resend"]
