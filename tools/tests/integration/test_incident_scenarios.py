"""Incidents in which every check was green: an audit that did not finish, samples that the model has seen, a promise that the process does not keep, a backup that fails together with the first model."""
from dataclasses import replace

import pytest

from action_verification import out_of_band
from content_protection import data_classification
from development_review import code_audit
from human_approval import reviewers
from inspection_runtime.state_store import Audit, db
from nonhuman_identity import offboarding
from security_policies.model_review import JudgeUnavailable
from tool_testing.answers import approvals
from tool_testing.replacing import replace_everywhere
from tool_testing.people import seed, somebody

PW = "correct horse battery"


@pytest.fixture
def staff():
    for pid, role in (("sec", "security"), ("sec2", "security"), ("own", "business"), ("bob", "reviewer"), ("cat", "reviewer"), ("emp", "employee"), ("req", "business"), ("fin1", "finance"), ("fin2", "finance"), ("fin3", "finance")):
        seed(pid, pid, role, "13800000000", PW)


def audit(tmp_path, down=()):
    (tmp_path / "code").mkdir(exist_ok=True)
    (tmp_path / "code" / "a.py").write_text("x = 1\n")
    (tmp_path / "code" / "notes.txt").write_text("not code\n")

    def llm(system, user, schema, prefer=None, component=""):
        if prefer in down:
            raise JudgeUnavailable("429")
        return code_audit.Vulns(findings=[]), prefer
    return code_audit.run(tmp_path / "code", ["m1", "m2"], llm)


# ---------- AUD-09, AUD-10, AUD-17: one of two models is throttled ----------

def test_aud09_an_audit_with_a_throttled_model_is_incomplete_and_cannot_be_signed(staff, tmp_path):
    r = audit(tmp_path, down={"m2"})
    assert any("m2 没有完成：429" in g for g in r["open"]) and any("没有交叉验证" in g for g in r["open"])
    assert not r["complete"] and not code_audit.get(r["id"])["complete"]
    with pytest.raises(ValueError, match="不完整.*m2 没有完成"):
        code_audit.sign(r["id"], "sec")
    assert code_audit.get(r["id"])["signed_by"] is None and approvals() == []
    # Running it again when the model answers gives a complete audit. A file that is no code stays a note and does not block
    again = audit(tmp_path)
    assert again["complete"] and again["gaps"] and again["open"] == []
    code_audit.sign(again["id"], "sec")
    assert code_audit.get(again["id"])["complete"]


def test_aud09_a_named_person_other_than_the_signer_accepts_the_gaps(staff, tmp_path):
    aid = audit(tmp_path, down={"m2"})["id"]
    for who, note, why in (("emp", "人工补审了 a.py", "接受"), ("sec2", " ", "说明")):
        with pytest.raises(ValueError, match=why):
            code_audit.accept_gaps(aid, who, note)
    code_audit.accept_gaps(aid, "sec2", "人工补审了 a.py，记录在工单 12")
    with pytest.raises(ValueError, match="不能是签字人"):
        code_audit.sign(aid, "sec2")
    code_audit.sign(aid, "sec")
    a = code_audit.get(aid)
    assert not a["complete"] and a["open"] and (a["accepted_by"], a["accepted_note"], a["signed_by"]) == ("sec2", "人工补审了 a.py，记录在工单 12", "sec")
    assert approvals() == [("audit_gaps", aid, "sec2"), ("audit_report", aid, "sec")]
    assert [e["complete"] for e in Audit().read() if e.get("kind") == "audit_report"] == [False]


def test_aud09_nothing_to_accept_and_records_of_an_earlier_release(staff, tmp_path):
    aid = audit(tmp_path)["id"]
    with pytest.raises(ValueError, match="没有缺口"):
        code_audit.accept_gaps(aid, "sec2", "x")
    with db(code_audit.SCHEMA) as c:
        c.execute("DELETE FROM audit_completion WHERE audit=?", (aid,))
    with pytest.raises(ValueError, match="重新运行"):  # nobody knows whether it was complete
        code_audit.sign(aid, "sec")


def test_aud09_a_file_that_was_not_sent_makes_the_audit_incomplete(staff, tmp_path, monkeypatch):
    real = data_classification.classify
    replace_everywhere(monkeypatch, data_classification, "classify", lambda text: replace(real(text), clean_level="L4") if "secret" in text else real(text))
    (tmp_path / "code").mkdir()
    (tmp_path / "code" / "b.py").write_text("secret = 1\n")
    r = audit(tmp_path)
    assert not r["complete"] and r["open"] == ["b.py：L4 内容，没有送审"]
    with pytest.raises(ValueError, match="不完整"):
        code_audit.sign(r["id"], "sec")


def test_aud17_the_command_line_says_incomplete_first(staff, tmp_path, person, monkeypatch):
    r = audit(tmp_path, down={"m2"})
    monkeypatch.setattr(code_audit, "run", lambda *a, **k: r)
    code, out = person("development-review", "code", "run", str(tmp_path))
    assert code == 1 and "不完整" in out.splitlines()[0]
    monkeypatch.setattr(reviewers, "login", reviewers.get)
    code, out = person("development-review", "code", "accept-gaps", r["id"], "--by", "sec2", "--note", "人工补审")
    assert code == 0 and "m2 没有完成" in out


# ---------- IAM-08, AGT-13: what K22 does about the second person ----------

def test_iam08_every_approval_needs_a_new_login_and_an_active_person(staff, monkeypatch, person):
    rid = out_of_band.request("payment", "req", "video", {"payee": "ACME", "account": "ACC-1", "amount": 8000})
    out_of_band.callback(rid, "fin3", "phone", "confirmed")
    asked = []
    monkeypatch.setattr(reviewers, "login", lambda pid: asked.append(pid) or reviewers.get(pid))
    assert person("action-verification", "approve", rid, "--by", "fin1")[0] == 0
    assert person("action-verification", "approve", rid, "--by", "fin1")[0] == 0
    assert asked == ["fin1", "fin1"]
    offboarding.deactivate("fin2", somebody("admin"))
    with pytest.raises(reviewers.PeopleError):
        out_of_band.approve(rid, "fin2")
    assert out_of_band.status(rid)["approvers"] == ["fin1"]
