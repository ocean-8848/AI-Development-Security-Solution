"""What one component hands to the next: the object of an alert, the approval of an asset, the identity of an agent, the facts of a level."""
import json
import re
import subprocess
import sys
from datetime import timedelta

import pytest
import yaml

from ai_asset_registry import asset_intake
from component_trust import artifact_registry
from development_review import design_review
from human_approval import reviewers
from incident_response import alert_triage, containment, event_detection
from inspection_runtime.state_store import db, emit, today
from nonhuman_identity import agent_identities
from security_dashboard import read_only_console
from tool_testing.answers import REASONS
from tool_testing.places import TOOLS
from tool_testing.scenes.model_gateway import gw, judgements, model  # noqa: F401 - fixtures
from tool_testing.people import seed

CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}
PAST = (today() - timedelta(1)).isoformat()


@pytest.fixture
def staff():
    for p, r in (("sec", "security"), ("biz", "business"), ("dev", "employee"), ("rev", "reviewer")):
        seed(p, p, r, f"010-{p}", "correct horse battery")


steps = lambda case: [json.loads(s["step"]) | {"n": s["n"], "status": s["status"]} for s in containment.show(case)["steps"]]


# ---------- K16 → K17: contained means that something was stopped ----------

def test_uc07_requires_effective_containment(staff, person, monkeypatch):
    monkeypatch.setattr(reviewers, "login", lambda who: reviewers.get(who))
    emit("rag_search", "rag", user="ann", session="s", docs=[f"d{i}" for i in range(31)])
    aid = event_detection.run()[0]["id"]
    code, out = person("incident-response", "containment", "run", aid, "--by", "sec")
    c = containment.listing()[0]
    assert steps(c["id"])[0]["status"] == "done" and c["state"] == "partial" and c["contained"] is None and code == 1 and "止损没有完成" in out
    assert "止损没有完成" in read_only_console.page()
    must = [s for s in steps(c["id"]) if s.get("containment")]
    assert len(must) == 1 and "暂停用户 ann" in must[0]["manual"]
    for s in steps(c["id"]):  # the investigation alone does not stop anything
        if s["status"] == "todo" and not s.get("containment"):
            containment.finish(c["id"], s["n"], "sec", "已复核")
    assert containment.show(c["id"])["state"] == "partial"
    code, out = person("incident-response", "containment", "done", c["id"], str(must[0]["n"]), "--by", "sec", "--note", "已停用检索权限，新的检索返回 403")
    assert code == 0 and containment.show(c["id"])["state"] == "contained" and containment.show(c["id"])["contained"] and event_detection.get(aid)["state"] == "handled"
    assert c["id"] in out and aid in out  # the two numbers that T02 section 9.1 asks for


def publish(tmp_path, name):
    (tmp_path / name).mkdir()
    (tmp_path / name / "SKILL.md").write_text(f"---\nname: {name}\ndescription: 整理会议记录\n---\n整理会议记录。\n")
    artifact_registry.submit(tmp_path / name, "1.0.0", "dev", llm="off", dynamic=False)
    artifact_registry.publish(name, "1.0.0", "rev")


# ---------- K04 → K16 → K17: every object ----------

def test_every_component_in_one_event_gets_its_own_containment(staff, tmp_path):
    publish(tmp_path, "meeting-notes"), publish(tmp_path, "calendar")
    emit("component_status", "install", changed=["meeting-notes", "local-copy"], unregistered=["calendar"])
    alerts = {a["grp"].split("|")[-1]: a for a in map(event_detection.get, (x["id"] for x in event_detection.run()))}
    assert set(alerts) == {"meeting-notes", "local-copy", "calendar"} and event_detection.run() == []
    cases = {k: containment.respond(a["id"], "sec") for k, a in alerts.items()}
    must = {k: [s for s in steps(c) if s.get("containment")] for k, c in cases.items()}
    assert must["meeting-notes"][0]["with"] == {"name": "meeting-notes"} and must["meeting-notes"][0]["status"] == "done"
    for k in ("local-copy", "calendar"):  # not in the registry, or not the registered copy: a person removes it, and nothing says it was revoked
        assert must[k][0]["status"] == "todo" and k in must[k][0]["manual"]
    assert {r["name"]: r["state"] for r in artifact_registry.listing()} == {"meeting-notes": "revoked", "calendar": "published"}
    assert {containment.show(c)["state"] for c in cases.values()} == {"partial"}
    for s in must["meeting-notes"][1:]:
        containment.finish(cases["meeting-notes"], s["n"], "sec", "已确认")
    assert [containment.show(cases[k])["state"] for k in ("meeting-notes", "local-copy", "calendar")] == ["contained", "partial", "partial"]
    kept = (tmp_path / "adss/cases" / f"{cases['local-copy']}.jsonl").read_text()
    assert "local-copy" in kept


# ---------- K01 → K12, K06: one judgement on an approval ----------

def test_an_ended_exception_ends_the_approval_everywhere(gw, model):
    assert judgements(gw, model) == ("valid", True, True)
    with db() as c:
        c.execute("UPDATE risks SET expires=?", (PAST,))
    assert judgements(gw, model) == ("exception_ended", False, False)
    a = asset_intake.get(model)
    assert a["state"] == "approved" and a["next_review"] > today().isoformat() and "AGT-07" in asset_intake.validity(model).text  # the record stays
    assert "已失效" in read_only_console.page()


# ---------- K12 → K16: the identity and the asset have different names ----------

def test_triage_finds_the_asset_of_an_identity_with_another_name(staff):
    aid = asset_intake.add({**CARD, "name": "售后退款"})
    asset_intake.approve(aid, "sec")
    asset_intake.add({**CARD, "name": "refund-bot", "max_data_level": "L1"})  # another asset has the name of the identity
    agent_identities.create("refund-bot", aid, "dev", {"crm": ["read"]})
    seen = alert_triage.registered({"evidence": [{"agent": "refund-bot"}, {"agent": "ghost"}]})
    assert {x["agent"]: (x.get("asset"), x["state"]) for x in seen} == {"refund-bot": (aid, "approved"), "ghost": (None, "没有登记")}
    agent_identities.revoke_agent("refund-bot", "x")
    assert agent_identities.asset_of("refund-bot") == aid


def test_the_examples_describe_one_object():
    read = lambda f: yaml.safe_load((TOOLS / "examples" / f).read_text("utf-8"))
    agent = read("tool-call-policy.yaml")["agent"]
    assert read("agent-card.yaml")["name"] == agent and agent in read("model-gateway.yaml")["callers"] and agent in read("egress.yaml")["agents"]


def test_the_demo_stops_the_gateway_that_uses_the_policy():
    out = subprocess.run([sys.executable, "examples/lifecycle.py", "--llm", "off"], cwd=TOOLS, capture_output=True, text=True, timeout=120)
    assert "运行身份 refund-assistant 对应资产 AI-AGT-0001" in out.stdout, out.stderr
    if "没有可用的沙箱" in out.stderr:
        pytest.skip("这台机器没有可用的沙箱，演示到不了处置这一步")
    assert out.returncode == 0 and re.search(r"处置前，.*：allow_log", out.stdout) and re.search(r"处置后，同一个网关实例的决定：deny，Kill Switch", out.stdout), out.stderr


# ---------- K24 → K01: the same facts, the same level. check.mjs compares the same samples with the page ----------

@pytest.mark.parametrize("sample", json.loads((TOOLS / "tests/scoping_samples.json").read_text("utf-8")), ids=lambda s: s["name"])
def test_the_design_review_and_the_inventory_give_one_level(sample):
    f = dict(sample["facts"]) | {f"{k}_quote": "q" for k in sample["reasons"]}
    facts = design_review.Facts(uses_ai=True, summary="助手", inputs=[], covered=[], actions=[{"name": "回答", "risk": f.pop("risk"), "human_confirms": False, "quote": "q"}], **f)
    r = design_review.review("q", lambda *a, **k: (facts, "m"))
    card = yaml.safe_load(yaml.safe_dump(r["card"], allow_unicode=True))  # as `--card` writes it
    assert r["level"] == asset_intake.grade(card)[0] == sample["level"]
    assert ("待确认" in str(card)) == ("unknown" in f.values())
    assert sum(x.rule == "Q021" for x in r["findings"]) == len(asset_intake.unconfirmed(card))
