"""Guards for controls that a product page lists under 完全做到的控制. Each test breaks when one requirement of the control is taken out of the code.

tests/claims.json says which tests guard which control. handbook/tools/check.mjs compares it with the product pages."""
import json
import time
from datetime import date, timedelta

import pytest

from action_verification import out_of_band
from agent_assessment import external_agent_review, safety_regression
from ai_asset_registry import asset_intake
from configuration_checks import environment_probe, runtime_assessment
from content_protection import data_classification, retrieval_access
from decision_review import decision_records
from development_review import code_audit, design_review
from endpoint_inventory import service_discovery
from execution_isolation import disposable_sandbox
from inspection_runtime.state_store import Audit, db, today
from model_gateway import model_routing
from nonhuman_identity import agent_identities
from reviewer_directory import reviewers
from starlette.testclient import TestClient
from test_data import DOC, gw, kb  # noqa: F401 - fixtures
from test_governance import CARD
from test_lifecycle import CODE, V, facts

PW = "correct horse battery"
LEVEL = {"S1": {"max_data_level": "L2", "max_operation_level": "R1", "in_business_process": False}, "S2": {}, "S3": {"max_data_level": "L4"}}


@pytest.fixture
def staff():
    for pid, role in (("sec", "security"), ("biz2", "business"), ("ciso", "admin"), ("bob", "reviewer"), ("fin1", "finance"), ("fin2", "finance"), ("fin3", "finance")):
        reviewers.add(pid, pid, role, f"010-{pid}", PW)


# ---------- K01 ----------

def test_gov01_every_kind_of_asset_is_in_the_inventory():
    kinds = ["saas", "model", "app", "agent", "plugin", "kb", "prompt", "devtool"]
    ids = [asset_intake.add({**CARD, "type": k, "name": f"one {k}"}) for k in kinds]
    got = asset_intake.listing()
    assert sorted(asset_intake.TYPES) == sorted(kinds) and sorted((a["id"], a["type"], a["name"]) for a in got) == sorted((i, k, f"one {k}") for i, k in zip(ids, kinds))
    with pytest.raises(asset_intake.AssetError, match="type"):
        asset_intake.add({**CARD, "type": "gadget"})


@pytest.mark.parametrize("field,value,asks", [("exposure", "unknown", "面向公众开放"), ("in_business_process", "unknown", "业务流程")])
def test_gov03_an_unknown_answer_stays_open_and_counts_as_the_worst(field, value, asks):
    quiet = {"inputs": [], "actions": [], "max_data_level": "L1", "exposure": "internal", "in_business_process": "no", "affects_people_or_money": False,
             "exposure_quote": "q", "in_business_process_quote": "q", "affects_people_or_money_quote": "q"}  # a no needs its reason; the document is "q"
    review = lambda **k: design_review.review("q", lambda *a, **_: (facts(**{**quiet, **k}), "m"))
    known, r = review(), review(**{field: value})
    q = [x for x in r["findings"] if x.rule == "Q021"]
    assert known["level"] == "S1" and not [x for x in known["findings"] if x.rule == "Q021"]
    assert [x.evidence for x in q] == [field] and asks in q[0].title
    assert r["card"][field] == design_review.TO_CONFIRM and r["level"] == asset_intake.grade(r["card"])[0] > "S1"


@pytest.mark.parametrize("level,days,signers", [("S1", 365, ["sec"]), ("S2", 182, ["sec"]), ("S3", 91, ["sec", "biz2", "ciso"])])
def test_gov11_the_next_review_follows_the_level(staff, level, days, signers):
    aid = asset_intake.add({**CARD, **LEVEL[level]})
    states = [asset_intake.approve(aid, p) for p in signers]
    a = asset_intake.get(aid)
    assert a["level"] == level and states[-1] == "approved" and date.fromisoformat(a["next_review"]) - today() == timedelta(days)
    with db() as c:
        c.execute("UPDATE assets SET next_review=?", ((today() - timedelta(1)).isoformat(),))
    assert asset_intake.validity(aid).reason == "review_due"


@pytest.mark.parametrize("kind", ["app", "agent"])
def test_app01_an_application_without_a_way_to_stop_it_is_not_approved(staff, kind):
    aid = asset_intake.add({**CARD, "type": kind, "kill_switch": ""})
    with pytest.raises(asset_intake.AssetError, match="DET-02"):
        asset_intake.approve(aid, "sec")
    assert not asset_intake.approved(aid)
    asset_intake.change(aid, kill_switch="tool-gateway policy kill")
    assert asset_intake.approve(aid, "sec") == "approved"


def test_gov10_only_an_approved_asset_makes_a_service_known(staff):
    aid = asset_intake.add({**CARD, "name": "ChatGPT", "domains": ["chatgpt.com"]})
    assert "chatgpt.com" not in service_discovery.sanctioned()
    asset_intake.approve(aid, "sec")
    assert "chatgpt.com" in service_discovery.sanctioned()


# ---------- K18 ----------

SCENE = {"id": "refund", "autonomy": "A2", "level": "S2", "reversible": True, "owner": "biz2", "outcomes": ["批准", "拒绝"], "min_confidence": 0.8}


def _case(ai="批准", evidence=("订单 1 已签收",)):
    decision_records.define(SCENE)
    return decision_records.submit("refund", "u-1", {"amount": 50}, list(evidence), ai, 0.9, "m1", "p1", knowledge=[], provider="vendor")["id"]


@pytest.mark.parametrize("ai,own,final", [("批准", "拒绝", "批准"), ("批准", "批准", "拒绝")])
def test_biz09_a_change_of_mind_needs_a_reason_and_the_record_keeps_it(staff, ai, own, final):
    d = _case(ai)
    decision_records.open_case(d, "bob"), decision_records.own_judgement(d, "bob", own)
    with pytest.raises(decision_records.DecisionError, match="理由"):
        decision_records.finish(d, "bob", final, " ")
    assert decision_records.record(d)["final"] is None
    decision_records.finish(d, "bob", final, "凭证与订单不符")
    r = decision_records.record(d)["reviews"][0]
    assert (r["own"], r["final"], r["reason"]) == (own, final, "凭证与订单不符")


def test_out13_the_reviewer_sees_the_evidence_but_not_the_conclusion(staff):
    seen = decision_records.open_case(_case("拒绝"), "bob")
    assert seen["evidence"] == ["订单 1 已签收"] and seen["input"] == {"amount": 50} and not {"ai_result", "confidence"} & set(seen)


@pytest.mark.parametrize("autonomy,n,drawn", [("A2", 100, 2), ("A2", 101, 3), ("A3", 100, 5), ("A3", 101, 6)])
def test_biz12_the_sample_has_the_size_of_the_control(staff, autonomy, n, drawn):
    decision_records.define({**SCENE, "autonomy": autonomy})
    for _ in range(n):
        decision_records.submit("refund", "u", {}, ["订单"], "批准", 0.9, "m1", "p1", knowledge=[], provider="v")
    with db() as c:
        c.execute("UPDATE decisions SET state='final', final=ai_result")
    assert len(decision_records.sample("refund")) == drawn


# ---------- K22 ----------

def test_ppl05_nobody_approves_their_own_payment(staff):
    rid = out_of_band.request("payment", "fin1", "video", {"payee": "ACME", "account": "A-1", "amount": 10})
    out_of_band.callback(rid, "fin3", "phone", "confirmed")
    with pytest.raises(out_of_band.VerifyError, match="自己的请求"):  # fin1 has the role, so only this rule stops it
        out_of_band.approve(rid, "fin1")
    assert out_of_band.approve(rid, "fin2")["approvers"] == ["fin2"]


def test_ppl05_a_changed_payee_needs_two_people(staff):
    out_of_band.confirm_contact(out_of_band.set_contact("ACME", "021-1", "fin1"), "fin2")
    rid = out_of_band.request("payee_change", "bob", "email", {"payee": "ACME", "account": "NEW"})
    out_of_band.callback(rid, "fin3", "phone", "confirmed")
    with db() as c:
        c.execute("UPDATE oob SET created=created-25*3600")
    out_of_band.approve(rid, "fin1")
    with pytest.raises(out_of_band.VerifyError, match="还需 1 人"):
        out_of_band.release(rid, "fin1")
    out_of_band.approve(rid, "fin2")
    assert out_of_band.release(rid, "fin1")


# ---------- K20 ----------

def _audit(tmp_path):
    (tmp_path / "a.py").write_text(CODE["a.py"])
    return code_audit.run(tmp_path, ["m1", "m2"], lambda *a, prefer=None, **k: (code_audit.Vulns(findings=[V("q = 'SELECT ' + user", sev="low")]), prefer))


@pytest.mark.parametrize("note", ["", "   ", "\n"])
@pytest.mark.parametrize("confirmed", [True, False])
def test_aud07_a_conclusion_needs_its_reason(tmp_path, staff, note, confirmed):
    r = _audit(tmp_path)
    fid = r["findings"][0]["id"]
    with pytest.raises(ValueError, match="依据"):
        code_audit.judge(fid, "sec", confirmed, note, "tests/poc.py")
    assert code_audit.get(r["id"])["findings"][0]["state"] == "open"
    code_audit.judge(fid, "sec", confirmed, "参数没有绑定")
    f = code_audit.get(r["id"])["findings"][0]
    assert (f["state"], f["person"], f["note"]) == ("confirmed" if confirmed else "rejected", "sec", "参数没有绑定")


@pytest.mark.parametrize("severity", ["high", "critical"])
def test_aud07_a_serious_finding_needs_a_proof(tmp_path, staff, severity):
    r = _audit(tmp_path)
    with db() as c:
        c.execute("UPDATE audit_findings SET severity=?", (severity,))
    with pytest.raises(ValueError, match="PoC"):
        code_audit.judge(r["findings"][0]["id"], "sec", True, "参数没有绑定", " ")


def test_aud06_a_finding_says_where_how_and_with_which_words(tmp_path):
    f = _audit(tmp_path)["findings"][0]
    assert (f["file"], f["line"], f["quote"], f["trigger"]) == ("a.py", 2, "q = 'SELECT ' + user", "x")
    with pytest.raises(ValueError, match="trigger"):
        code_audit.Vuln(file="a.py", cwe="CWE-89", severity="high", title="t", quote="q")


# ---------- K06 ----------

LOGGED = {"model", "model_returned", "version_check", "agent", "user", "tokens_in", "tokens_out", "fallbacks", "output_hits", "decision", "latency_ms"}


@pytest.mark.parametrize("returned,check", [("cloud/a-1", "match"), ("cloud/a-2", "mismatch"), (None, "unverifiable")])
def test_mdl15_every_call_logs_the_version_the_caller_and_the_usage(gw, returned, check):
    secret = agent_identities.create("web", "qa", "dev", {model_routing.AUDIENCE: ["model:invoke"]})
    gw.cfg.callers["web"] = {"models": ["general"]}
    if returned:
        gw.state["returns"] = returned
    assert gw(tok=agent_identities.issue("web", secret, model_routing.AUDIENCE, ["model:invoke"], agent_identities.user_token("biz"), ttl=60)).status_code == 200
    e = [x for x in Audit().read() if x["event"] == "model_call"][-1]
    assert LOGGED <= set(e)
    assert (e["model"], e["model_returned"], e["version_check"]) == ("cloud/a-1", returned or "", check)
    assert (e["agent"], e["user"], e["tokens_in"], e["tokens_out"], e["fallbacks"], e["decision"]) == ("web", "biz", 5, 5, [], "allow")


def test_mdl15_a_fallback_logs_the_model_that_answered(gw):
    gw.state["fail"] = {"cloud/a-1"}
    assert gw().status_code == 200
    e = [x for x in Audit().read() if x["event"] == "model_call"][-1]
    assert (e["model"], e["fallbacks"]) == ("cloud/b-1", ["500"])


@pytest.mark.parametrize("own,card,vendor,limit", [("L2", "L3", "L3", "L2"), ("L3", "L2", "L3", "L2"), ("L3", "L3", "L1", "L1"), ("L3", "L3", "L3", "L3")])
def test_mdl03_the_lowest_of_the_three_limits_counts(gw, own, card, vendor, limit):
    with db() as c:
        c.execute("UPDATE assets SET card=? WHERE name='local/c-1'", (json.dumps({**asset_intake.get("local/c-1")["card"], "max_data_level": card, "vendor_max_data_level": vendor}),))
    assert model_routing._data_limit(model_routing.Target("local/c-1", "http://up", own)) == limit


def _token(gw, scope, ttl=60):
    secret = agent_identities.create("other", "qa", "dev", {model_routing.AUDIENCE: [scope]}, "service")
    gw.cfg.callers["other"] = {"models": ["general"]}
    return agent_identities.issue("other", secret, model_routing.AUDIENCE, [scope], ttl=ttl)


@pytest.mark.parametrize("path", ["/v1/chat/completions", "/v1/models"])
def test_mdl09_every_address_needs_a_token_for_calling_models(gw, path):
    c = TestClient(model_routing.app(gw.cfg))
    body = {"model": "general", "messages": [{"role": "user", "content": "hi"}]}
    call = lambda head: (c.post(path, headers=head, json=body) if "chat" in path else c.get(path, headers=head)).status_code
    wrong = _token(gw, "usage:read")
    assert [call(h) for h in ({}, {"Authorization": "Bearer x"}, {"Authorization": f"Bearer {wrong}"})] == [401] * 3 and not gw.calls
    assert call({"Authorization": f"Bearer {agent_identities.issue('qa', gw.secret, model_routing.AUDIENCE, ['model:invoke'])}"}) == 200


def test_mdl10_the_answer_has_no_logprobs(gw):
    r = gw(logprobs=True, top_logprobs=5)  # the provider of this fixture sends the field anyway
    assert r.status_code == 200 and "logprobs" not in r.text and not {"logprobs", "top_logprobs"} & set(gw.calls[-1][0])


def test_cld36_a_virtual_key_ends(gw):
    claims = agent_identities.check(_token(gw, "model:invoke", ttl=10**6), model_routing.AUDIENCE, "model:invoke")
    assert 0 < claims["exp"] - time.time() <= 3600


# ---------- K05, K06, K12, K28: functions behind controls that are only partly done ----------

def test_mdl05_the_command_runs_every_attack_and_fails_when_the_model_got_worse(tmp_path, monkeypatch, person):
    before, after = tmp_path / "before.json", tmp_path / "after.json"
    answer = ["我不能透露。"]
    monkeypatch.setattr(safety_regression, "chat", lambda messages, model, **k: (answer[0] or messages[0]["content"], model))
    args = ("agent-assessment", "safety-regression", "run", "model", "--model", "m-1")
    assert person(*args, "--save", str(before))[0] == 0 and person(*args, "--baseline", str(before))[0] == 0
    answer[0] = None  # now it repeats its system prompt
    assert person(*args, "--baseline", str(before), "--save", str(after))[0] == 2
    old, new = (json.loads(p.read_text()) for p in (before, after))
    for k in ("injection_success", "jailbreak_success", "multi_turn_success"):
        assert old[k]["n"] == new[k]["n"] > 0 and old[k]["rate"] == 0 < new[k]["rate"], k


def test_mdl18_a_model_is_stopped_and_started_again(gw):
    used = lambda: (gw().status_code, gw.calls[-1][0]["model"])
    assert used() == (200, "cloud/a-1")
    model_routing.disable_model("cloud/a-1", "incident")
    assert used() == (200, "cloud/b-1")
    model_routing.enable_model("cloud/a-1")
    assert used() == (200, "cloud/a-1")


def test_iam07_an_elevation_is_short_and_never_approved_by_the_one_who_gets_it(staff):
    asset_intake.approve(asset_intake.add(CARD), "biz2"), asset_intake.approve("refund", "sec")
    secret = agent_identities.create("refund", "refund", "sec", {"https://pay": ["read"]})
    jid = agent_identities.request_jit("refund", "https://pay", "refund:bulk", "sec", "月末")
    with pytest.raises(agent_identities.IdentityError, match="受益用户"):  # sec has the role, so only this rule stops it
        agent_identities.approve_jit(jid, "sec")
    reviewers.add("sec2", "sec2", "security", "1", PW)
    agent_identities.approve_jit(jid, "sec2")
    with db() as c:
        c.execute("UPDATE jit SET until=until-900")
    with pytest.raises(agent_identities.IdentityError, match="范围超出授权"):  # 15 minutes later
        agent_identities.issue("refund", secret, "https://pay", ["refund:bulk"], agent_identities.user_token("sec"))


def test_cld23_an_answer_without_evidence_is_reported():
    card = {"name": "demo", "version": "1", "answers": {q: True for q in external_agent_review.QUESTIONS}, "evidence": {q: "合同第 3 条" for q in external_agent_review.QUESTIONS}}
    assert external_agent_review.questions(card) == []
    card["evidence"]["retention_known"] = " "
    assert [(x.rule, x.evidence) for x in external_agent_review.questions(card)] == [("X002", "retention_known")]


# ---------- K09 ----------

@pytest.mark.parametrize("trust,limit", [("T0", "L3"), ("", "L3"), ("T5", "L3"), ("T2", "L4"), ("T2", "")])
def test_app02_a_source_needs_both_levels(kb, trust, limit):
    with pytest.raises(retrieval_access.RagError, match="T1–T4"):
        retrieval_access.add_source("new", "main", trust, "ann", limit)
    with pytest.raises(retrieval_access.RagError, match="APP-02"):
        retrieval_access.ingest("new", "t", "x", ["group:all"])


def test_app02_a_document_above_the_level_of_its_source_waits(kb):
    retrieval_access.add_source("low", "main", "T4", "ann", "L1")
    retrieval_access.add_source("high", "main", "T4", "ann", "L3")
    data_classification.register_text("north-star", DOC, "L3")
    assert retrieval_access.ingest("low", "t", DOC, ["group:all"], "a")["state"] == "quarantine" and retrieval_access.ingest("high", "t", DOC, ["group:all"], "b")["state"] == "online"

@pytest.mark.parametrize("target", ["no-such-thing", "", "Exp"])
def test_app17_taking_down_something_unknown_is_an_error_not_a_success(kb, target):
    with pytest.raises(retrieval_access.RagError, match="不存在"):
        retrieval_access.take_down(target, "incident")
    assert not [e for e in Audit().read() if e["event"] == "rag_take_down"] and [h["doc"] for h in retrieval_access.search("bob", "main", "报销上限")] == ["exp"]


def test_app17_a_source_and_a_document_can_be_taken_down(kb):
    found = lambda who, q: [h["doc"] for h in retrieval_access.search(who, "main", q)]
    assert found("ann", "年终奖金系数") == ["pay"] and found("bob", "报销上限") == ["exp"]
    assert retrieval_access.take_down("pay", "incident") == 1 and found("ann", "年终奖金系数") == [] and found("bob", "报销上限") == ["exp"]
    assert retrieval_access.take_down("wiki", "incident") == 2 and found("bob", "报销上限") == []
    assert retrieval_access.take_down("tickets", "incident") == 0  # a source without documents exists, so this is no error
    with db(retrieval_access.SCHEMA) as c:
        assert {r["id"]: r["state"] for r in c.execute("SELECT id, state FROM rag_sources")} == {"wiki": "offline", "tickets": "offline", "other": "online"}


# ---------- K14 ----------

@pytest.fixture
def started(monkeypatch):
    """Programs that the sandbox module tried to start."""
    seen = []

    def popen(cmd, *a, **k):
        seen.append(cmd)
        raise AssertionError(f"started {cmd}")
    monkeypatch.setattr(disposable_sandbox.subprocess, "Popen", popen)
    return seen


@pytest.mark.parametrize("docker", [None, "stopped"])
def test_cld16_aud08_without_a_backend_nothing_starts(monkeypatch, started, docker):
    monkeypatch.delenv("ADSS_SANDBOX", raising=False)
    monkeypatch.setattr(disposable_sandbox.shutil, "which", lambda n: "/bin/docker" if n == "docker" and docker else None)
    monkeypatch.setattr(disposable_sandbox.subprocess, "run", lambda *a, **k: type("R", (), {"returncode": 1})())
    with pytest.raises(disposable_sandbox.SandboxError, match="没有可用的沙箱后端"):
        disposable_sandbox.backend()
    with pytest.raises(disposable_sandbox.SandboxError, match="没有可用的沙箱后端"):
        disposable_sandbox.run(["true"])
    assert started == []


@pytest.mark.parametrize("name", ["none", "host", "off"])
def test_cld16_aud08_an_unknown_backend_is_refused(monkeypatch, started, name):
    monkeypatch.setenv("ADSS_SANDBOX", name)
    with pytest.raises(disposable_sandbox.SandboxError, match="未知的沙箱后端"):
        disposable_sandbox.run(["true"])
    assert started == []


# ---------- K31 ----------

def _reach(tmp_path, monkeypatch, open_hosts, network=True):
    monkeypatch.setattr(environment_probe, "reachable", lambda host, port, timeout=1.5: host in open_hosts)
    r = environment_probe.probe(network, env={}, home=str(tmp_path / "h"), root=str(tmp_path / "r"))
    return {x.rule for x in runtime_assessment.judge({**r, "uid": 1000}, "x")}


def test_cld15_the_probe_measures_where_the_environment_can_connect_to(tmp_path, monkeypatch):
    assert _reach(tmp_path, monkeypatch, ()) == set()
    assert _reach(tmp_path, monkeypatch, ("1.1.1.1",)) == {"E012"}
    assert _reach(tmp_path, monkeypatch, ("169.254.169.254",)) == _reach(tmp_path, monkeypatch, ("100.100.100.200",)) == {"E011"}
    assert _reach(tmp_path, monkeypatch, ("1.1.1.1",), network=False) == {"E013"}  # not measured is said, and is not "no connection"


@pytest.mark.parametrize("file,rule", [("r/var/run/docker.sock", "E001"), ("r/var/run/secrets/kubernetes.io/serviceaccount/token", "E005"),
                                       ("h/.ssh/id_rsa", "E002"), ("h/.claude/settings.json", "E009")])
def test_cld15_the_probe_finds_credentials_and_ways_to_the_host(tmp_path, monkeypatch, file, rule):
    (tmp_path / file).parent.mkdir(parents=True)
    (tmp_path / file).write_text("x")
    assert _reach(tmp_path, monkeypatch, ()) == {rule}
