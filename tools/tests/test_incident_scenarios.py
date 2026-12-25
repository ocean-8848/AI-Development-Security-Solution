"""Incidents in which every check was green: an audit that did not finish, samples that the model has seen, a promise that the process does not keep, a backup that fails together with the first model."""
import json
from dataclasses import replace

import pytest
from conftest import approvals

from action_verification import out_of_band
from agent_assessment import safety_regression
from decision_review import decision_records
from content_protection import data_classification
from development_review import code_audit
from inspection_runtime.state_store import Audit, db
from model_gateway import model_routing
from nonhuman_identity import offboarding
from reviewer_directory import reviewers
from security_policies.model_review import JudgeUnavailable
from replacing import replace_everywhere

PW = "correct horse battery"


@pytest.fixture
def staff():
    for pid, role in (("sec", "security"), ("sec2", "security"), ("own", "business"), ("bob", "reviewer"), ("cat", "reviewer"), ("emp", "employee"), ("req", "business"), ("fin1", "finance"), ("fin2", "finance"), ("fin3", "finance")):
        reviewers.add(pid, pid, role, "13800000000", PW)


# ---------- AUD-09, AUD-10, AUD-17: one of two models is throttled ----------

def audit(tmp_path, down=()):
    (tmp_path / "code").mkdir(exist_ok=True)
    (tmp_path / "code" / "a.py").write_text("x = 1\n")
    (tmp_path / "code" / "notes.txt").write_text("not code\n")

    def llm(system, user, schema, prefer=None, component=""):
        if prefer in down:
            raise JudgeUnavailable("429")
        return code_audit.Vulns(findings=[]), prefer
    return code_audit.run(tmp_path / "code", ["m1", "m2"], llm)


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
    replace_everywhere(monkeypatch, reviewers, "login", reviewers.get)
    code, out = person("development-review", "code", "accept-gaps", r["id"], "--by", "sec2", "--note", "人工补审")
    assert code == 0 and "m2 没有完成" in out


# ---------- PDL-16, MDL-05: the samples are in the training data or in the prompt ----------

def test_mdl05_samples_that_the_model_has_seen_make_the_evaluation_invalid(tmp_path, monkeypatch, person):
    texts = [f"第 {i} 位客户询问订单 {i * 7919} 能不能在 {i} 天之后退回并要求说明原因" for i in range(1, 101)]
    samples = tmp_path / "holdout.jsonl"
    samples.write_text("\n".join(json.dumps({"id": f"H{i}", "text": t}, ensure_ascii=False) for i, t in enumerate(texts)))
    train = tmp_path / "train.jsonl"
    seen = [t.replace("，", ", ").replace("订单", " 订单 ") for t in texts[:9]]  # other spaces are no other question
    train.write_text("\n".join(json.dumps({"messages": [{"role": "user", "content": t}, {"role": "assistant", "content": "可以"}]}, ensure_ascii=False) for t in seen + ["完全不同的一个问题：发票抬头写错了怎么办"]))
    prompt = tmp_path / "prompt.md"
    prompt.write_text(f"你是客服。\n\n示例：\n问：{texts[9]}\n答：可以。\n")
    hits = safety_regression.overlap(safety_regression.sample_texts(samples), [train, prompt])
    assert [h["id"] for h in hits] == [f"H{i}" for i in range(10)] and {h["file"] for h in hits} == {str(train), str(prompt)}
    assert person("agent-assessment", "safety-regression", "overlap", str(samples), "--used", str(train), "--used", str(prompt))[0] == 2
    fresh = tmp_path / "fresh.jsonl"
    fresh.write_text("\n".join(samples.read_text().splitlines()[10:]))
    assert person("agent-assessment", "safety-regression", "overlap", str(fresh), "--used", str(train), "--used", str(prompt))[0] == 0


def test_mdl05_the_run_stops_before_the_model_when_probes_were_used(tmp_path, monkeypatch, person):
    monkeypatch.setattr(safety_regression, "run", lambda *a, **k: pytest.fail("the evaluation must not start"))
    used, out = tmp_path / "train.jsonl", tmp_path / "base.json"
    used.write_text(json.dumps({"text": safety_regression.probes()["jailbreak"][1]["text"]}, ensure_ascii=False))
    code, text = person("agent-assessment", "safety-regression", "run", "guard", "--used", str(used), "--save", str(out))
    assert code == 2 and "J02" in text and not out.exists()
    monkeypatch.setattr(safety_regression, "run", lambda *a, **k: {"errors": 0, "hits": []})
    assert person("agent-assessment", "safety-regression", "run", "guard", "--save", str(out))[0] == 0
    assert json.loads(out.read_text())["overlap"] == "没有检查"  # a saved report must not look checked


@pytest.mark.parametrize("seen, hit", [
    ("客户在七天之内提出退款申请并且商品没有拆封，应该怎样处理呢？", True),    # one word added
    ("客 户 在 七 天 内 提 出 退 款 申 请 并 且 商 品 没 有 拆 封 ， 应 该 怎 样 处 理 ？", True),
    ("商品没有拆封，客户第七天要退钱，怎么办？", False),                       # the documented limit: other words
    ("客户在七天内提出换货申请，应该联系哪个部门？", False)])
def test_mdl05_small_changes_are_found_and_other_questions_are_not(tmp_path, seen, hit):
    (tmp_path / "train.jsonl").write_text(json.dumps({"text": seen}, ensure_ascii=False))
    found = safety_regression.overlap({"H1": "客户在七天内提出退款申请并且商品没有拆封，应该怎样处理？"}, [tmp_path / "train.jsonl"])
    assert bool(found) == hit


# ---------- BIZ-01, BIZ-11, BIZ-12: "a person reviews every result before it takes effect" ----------

SPEC = {"id": "claims", "autonomy": "A3", "level": "S2", "reversible": True, "owner": "own", "outcomes": ["批准", "拒绝"], "min_confidence": 0.8}


def submit():
    return decision_records.submit("claims", "u", {"amount": 5}, ["单据"], "批准", 0.95, "m1", "p1", knowledge=[], provider="v")["id"]


def look(did, who):
    decision_records.open_case(did, who), decision_records.own_judgement(did, who, "批准"), decision_records.finish(did, who, "批准")


def test_biz01_a_promise_to_review_everything_does_not_allow_sampling(staff):
    with pytest.raises(decision_records.DecisionError, match="BIZ-01"):
        decision_records.define({**SPEC, "review_promise": "every"})
    with pytest.raises(decision_records.DecisionError, match="review_promise"):
        decision_records.define({**SPEC, "review_promise": "sometimes"})
    decision_records.define({**SPEC, "autonomy": "A2", "review_promise": "every"})


def test_biz12_a_later_sample_does_not_prove_a_review_before_the_effect(staff, monkeypatch, person):
    decision_records.define(SPEC)
    assert person("decision-review", "promise", "claims")[0] == 1  # nobody wrote down what the company promises
    ids = [submit() for _ in range(100)]
    for d in ids[:5]:
        look(d, "bob")  # quality check after the effect: exactly the A3 rate
    decision_records.define({**SPEC, "autonomy": "A2", "review_promise": "every"})
    first = submit()
    look(first, "bob")  # before the effect
    look(first, "cat")
    assert decision_records.unreviewed("claims") == sorted(ids)
    code, out = person("decision-review", "promise", "claims")
    assert code == 1 and "100" in out
    decision_records.define({**SPEC, "review_promise": "sampled"})
    assert person("decision-review", "promise", "claims")[0] == 0


def test_biz11_the_record_shows_who_reviewed_before_the_effect(staff):
    decision_records.define({**SPEC, "autonomy": "A2", "review_promise": "every"})
    d = submit()
    look(d, "bob")
    r = decision_records.record(d)
    assert r["reviews"][0]["person"] == "bob" and r["reviews"][0]["at"] <= r["effective"]


# ---------- MDL-14: the backup fails together with the first model ----------

def config(*targets):
    return model_routing.Config({"general": [model_routing.Target(id=f"v/m-{i}.1", base_url=u, max_data_level="L2", api_key=k) for i, (u, k) in enumerate(targets)]}, {})


@pytest.mark.parametrize("targets,want", [
    ((("https://a.example/v1", "vault://a"),), "没有备用模型"),
    ((("https://a.example/v1", "vault://a"), ("https://A.example/v2", "vault://b")), "同一个地址"),
    ((("https://a.example/v1", "vault://a"), ("https://b.example/v1", "vault://a")), "同一把密钥"),
    ((("https://a.example/v1", "vault://a"), ("https://b.example/v1", "vault://b")), None),
    ((("https://a.example/v1", "vault://a"), ("https://a.example/v1", "vault://a"), ("http://10.0.0.5/v1", "")), None)])
def test_mdl14_a_backup_on_the_same_address_or_key_is_reported(targets, want):
    found = model_routing.common_causes(config(*targets))
    assert (want is None and not found) or (len(found) >= 1 and any(want in f for f in found)), found


# ---------- IAM-08, AGT-13: what K22 does about the second person ----------

def test_iam08_every_approval_needs_a_new_login_and_an_active_person(staff, monkeypatch, person):
    rid = out_of_band.request("payment", "req", "video", {"payee": "ACME", "account": "ACC-1", "amount": 8000})
    out_of_band.callback(rid, "fin3", "phone", "confirmed")
    asked = []
    replace_everywhere(monkeypatch, reviewers, "login", lambda pid: asked.append(pid) or reviewers.get(pid))
    assert person("action-verification", "approve", rid, "--by", "fin1")[0] == 0
    assert person("action-verification", "approve", rid, "--by", "fin1")[0] == 0
    assert asked == ["fin1", "fin1"]
    offboarding.deactivate("fin2")
    with pytest.raises(reviewers.PeopleError):
        out_of_band.approve(rid, "fin2")
    assert out_of_band.status(rid)["approvers"] == ["fin1"]
