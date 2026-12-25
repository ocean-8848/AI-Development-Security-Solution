"""What one component hands to the next: the object of an alert, the approval of an asset, the identity of an agent, the facts of a level."""
import json
import re
import subprocess
import sys
from datetime import date, timedelta
from pathlib import Path

import pytest
import yaml
from test_data import DOC, gw  # noqa: F401 - fixture
from test_governance import CARD

from conftest import REASONS, KNOWN

from adss import assets, console, design, dlp, gate, identity, modelgw, people, playbook, registry, siem, triage
from adss.store import Audit, db, emit

TOOLS = Path(__file__).parents[1]
HANDBOOK = TOOLS.parent / "handbook"
PAST = (date.today() - timedelta(1)).isoformat()


@pytest.fixture
def staff():
    for p, r in (("sec", "security"), ("biz", "business"), ("dev", "employee"), ("rev", "reviewer")):
        people.add(p, p, r, f"010-{p}", "correct horse battery")


steps = lambda case: [json.loads(s["step"]) | {"n": s["n"], "status": s["status"]} for s in playbook.show(case)["steps"]]


# ---------- K16 → K17: contained means that something was stopped ----------

def test_uc07_requires_effective_containment(staff, person, monkeypatch):
    monkeypatch.setattr(people, "login", lambda who: people.get(who))
    emit("rag_search", "rag", user="ann", session="s", docs=[f"d{i}" for i in range(31)])
    aid = siem.run()[0]["id"]
    code, out = person("respond", "run", aid, "--by", "sec")
    c = playbook.listing()[0]
    assert steps(c["id"])[0]["status"] == "done" and c["state"] == "partial" and c["contained"] is None and code == 1 and "止损没有完成" in out
    assert "止损没有完成" in console.page()
    must = [s for s in steps(c["id"]) if s.get("containment")]
    assert len(must) == 1 and "暂停用户 ann" in must[0]["manual"]
    for s in steps(c["id"]):  # the investigation alone does not stop anything
        if s["status"] == "todo" and not s.get("containment"):
            playbook.finish(c["id"], s["n"], "sec", "已复核")
    assert playbook.show(c["id"])["state"] == "partial"
    code, out = person("respond", "done", c["id"], str(must[0]["n"]), "--by", "sec", "--note", "已停用检索权限，新的检索返回 403")
    assert code == 0 and playbook.show(c["id"])["state"] == "contained" and playbook.show(c["id"])["contained"] and siem.get(aid)["state"] == "handled"
    assert c["id"] in out and aid in out  # the two numbers that T02 section 9.1 asks for


def test_investigation_can_stay_open_after_containment(staff):
    emit("rag_search", "rag", user="ann", session="s", docs=[f"d{i}" for i in range(31)])
    aid = siem.run()[0]["id"]
    case = playbook.respond(aid, "sec")
    playbook.finish(case, next(s["n"] for s in steps(case) if s.get("containment")), "sec", "已停用")
    assert playbook.show(case)["state"] == "contained" and any(s["status"] == "todo" for s in steps(case))
    assert siem.get(aid)["state"] != "handled"  # the alert waits for the investigation


@pytest.mark.parametrize("bad", ["[{do: snapshot}, {manual: 联系用户}]", "[{do: snapshot, containment: true}]", "[{do: no_such_action, containment: true}]", "[{manual: x, containment: yes please}]"])
def test_a_playbook_without_a_containment_step_is_refused(tmp_path, bad):
    (tmp_path / "p.yaml").write_text(f"x:\n  title: t\n  steps: {bad}\n")
    with pytest.raises(ValueError, match="剧本 x"):
        playbook.load(tmp_path / "p.yaml")


def test_every_rule_names_a_playbook_that_exists():
    named = {p for r in siem.load() for p in [r.get("playbook"), *r.get("each", {}).values()] if p}
    assert named <= set(playbook.load()) and named


# ---------- K04 → K16 → K17: every object ----------

def publish(tmp_path, name):
    (tmp_path / name).mkdir()
    (tmp_path / name / "SKILL.md").write_text(f"---\nname: {name}\ndescription: 整理会议记录\n---\n整理会议记录。\n")
    registry.submit(tmp_path / name, "1.0.0", "dev", llm="off", dynamic=False)
    registry.publish(name, "1.0.0", "rev")


def test_every_component_in_one_event_gets_its_own_containment(staff, tmp_path):
    publish(tmp_path, "meeting-notes"), publish(tmp_path, "calendar")
    emit("component_status", "install", changed=["meeting-notes", "local-copy"], unregistered=["calendar"])
    alerts = {a["grp"].split("|")[-1]: a for a in map(siem.get, (x["id"] for x in siem.run()))}
    assert set(alerts) == {"meeting-notes", "local-copy", "calendar"} and siem.run() == []
    cases = {k: playbook.respond(a["id"], "sec") for k, a in alerts.items()}
    must = {k: [s for s in steps(c) if s.get("containment")] for k, c in cases.items()}
    assert must["meeting-notes"][0]["with"] == {"name": "meeting-notes"} and must["meeting-notes"][0]["status"] == "done"
    for k in ("local-copy", "calendar"):  # not in the registry, or not the registered copy: a person removes it, and nothing says it was revoked
        assert must[k][0]["status"] == "todo" and k in must[k][0]["manual"]
    assert {r["name"]: r["state"] for r in registry.listing()} == {"meeting-notes": "revoked", "calendar": "published"}
    assert {playbook.show(c)["state"] for c in cases.values()} == {"partial"}
    for s in must["meeting-notes"][1:]:
        playbook.finish(cases["meeting-notes"], s["n"], "sec", "已确认")
    assert [playbook.show(cases[k])["state"] for k in ("meeting-notes", "local-copy", "calendar")] == ["contained", "partial", "partial"]
    kept = (tmp_path / "adss/cases" / f"{cases['local-copy']}.jsonl").read_text()
    assert "local-copy" in kept


def test_refused_servers_and_agents_of_one_task_are_separate_alerts(staff):
    for s in ("mail", "pay"):
        emit("server_refused", "gate", agent="a", server=s, reason="x")
    for a in ("maker", "sender"):
        emit("task_effect", "external", task="t-1", agent=a, authorized_risk="R1", effect_risk="R3")
    found = [siem.get(a["id"]) for a in siem.run()]
    assert sorted(playbook.params_of(a)["component"] for a in found if a["rule"] == "UC-05") == ["mail", "pay"]
    task = [playbook.plan(a["playbook"], playbook.params_of(a)) for a in found if a["rule"] == "UC-18"]
    assert sorted(p[1]["with"]["agent"] for p in task) == ["maker", "sender"]
    assert all(any("t-1" in s.get("manual", "") and s.get("containment") for s in p) for p in task)


# ---------- K01 → K12, K06: one judgement on an approval ----------

def judgements(gw, aid):
    """What the three components say about one model asset."""
    try:
        identity.create(f"id-{len(identity.listing())}", aid, "dev", {"crm": ["read"]})
        ident = True
    except identity.IdentityError:
        ident = False
    r = gw(model="only")
    assert r.status_code in (200, 503)
    return assets.validity(aid).reason, ident, r.status_code == 200


@pytest.fixture
def model(gw):
    """An S2 model asset that was approved with an accepted gap (AGT-07)."""
    aid = assets.add({**CARD, "name": "cloud/gap-1", "type": "model", "max_data_level": "L3", "policy_gateway": False, "owners": {"business": "own", "technical": "ann"}})
    rid = assets.accept_risk(aid, "AGT-07", "试点", "人工复核", "biz", 30)
    assets.sign_risk(rid, "sec")
    assert assets.approve(aid, "sec") == "approved" and assets.get(aid)["level"] == "S2"
    gw.cfg.models["only"] = [modelgw.Target("cloud/gap-1", "http://up", "L3")]
    gw.cfg.callers["qa"]["models"].append("only")
    return aid


def test_an_ended_exception_ends_the_approval_everywhere(gw, model):
    assert judgements(gw, model) == ("valid", True, True)
    with db() as c:
        c.execute("UPDATE risks SET expires=?", (PAST,))
    assert judgements(gw, model) == ("exception_ended", False, False)
    a = assets.get(model)
    assert a["state"] == "approved" and a["next_review"] > date.today().isoformat() and "AGT-07" in assets.validity(model).text  # the record stays
    assert "已失效" in console.page()


def test_a_late_review_ends_the_approval_everywhere(gw, model):
    with db() as c:
        c.execute("UPDATE assets SET next_review=? WHERE id=?", (PAST, model))
    assert judgements(gw, model) == ("review_due", False, False)


def test_an_old_exception_does_not_stop_an_asset_that_fixed_the_gap(gw, model):
    assets.change(model, policy_gateway=True)
    assert judgements(gw, model) == ("not_approved", False, False)
    assets.approve(model, "sec")
    with db() as c:
        c.execute("UPDATE risks SET expires=?", (PAST,))
    assert judgements(gw, model) == ("valid", True, True)


# ---------- T03 → K01 → K06: the limit of the vendor assessment ----------

def test_a_card_above_the_vendor_limit_is_not_approved(staff):
    aid = assets.add({**CARD, "max_data_level": "L3", "vendor_max_data_level": "L2"})
    with pytest.raises(assets.AssetError, match="供应商评估只允许 L2"):
        assets.approve(aid, "sec")
    with pytest.raises(assets.AssetError, match="vendor_max_data_level"):
        assets.add({**CARD, "vendor_max_data_level": "高"})


@pytest.mark.parametrize("card,ok", [({"max_data_level": "L3"}, True), ({"max_data_level": "L2"}, False), ({"max_data_level": "L2", "vendor_max_data_level": "L2"}, False)])
def test_the_gateway_uses_the_stricter_of_its_own_and_the_card_limit(gw, model, card, ok):
    dlp.register_text("north-star", DOC, "L3")
    with db() as c:  # the configuration allows L3, so the card alone decides
        c.execute("UPDATE assets SET card=? WHERE id=?", (json.dumps({**assets.get(model)["card"], "policy_gateway": True, **card}), model))
    assert gw("你好", model="only").status_code == 200  # the approval itself is valid
    n = len(gw.calls)
    assert gw(DOC, model="only").status_code == (200 if ok else 403) and len(gw.calls) == n + ok


def test_no_signature_lifts_the_limit_of_the_vendor(gw, model):
    """T01 section 8: above the limit the answer is no, or a new assessment of the vendor. Also when an older version let people sign for it."""
    with pytest.raises(assets.AssetError, match="重新评估供应商"):
        assets.accept_risk(assets.add({**CARD, "name": "x", "vendor_max_data_level": "L2"}), "MDL-03", "x", "y", "biz", 7)
    with db() as c:
        c.execute("UPDATE assets SET card=? WHERE id=?", (json.dumps({**assets.get(model)["card"], "policy_gateway": True, "vendor_max_data_level": "L2"}), model))
        c.execute("INSERT INTO risks VALUES('RA-x',?,'acceptance','MDL-03','x','y','biz','2999-01-01','open')", (model,))
        c.executemany("INSERT INTO risk_signatures VALUES('RA-x',?,?,0)", [("biz", "business"), ("sec", "security")])
    assert judgements(gw, model) == ("exception_ended", False, False)
    with pytest.raises(assets.AssetError, match="供应商评估只允许 L2"):
        assets.approve(model, "sec")
    assets.change(model, vendor_max_data_level="L3")  # the new assessment
    assert assets.approve(model, "sec") == "approved" and judgements(gw, model) == ("valid", True, True)


# ---------- K12 → K16: the identity and the asset have different names ----------

def test_triage_finds_the_asset_of_an_identity_with_another_name(staff):
    aid = assets.add({**CARD, "name": "售后退款"})
    assets.approve(aid, "sec")
    assets.add({**CARD, "name": "refund-bot", "max_data_level": "L1"})  # another asset has the name of the identity
    identity.create("refund-bot", aid, "dev", {"crm": ["read"]})
    seen = triage.registered({"evidence": [{"agent": "refund-bot"}, {"agent": "ghost"}]})
    assert {x["agent"]: (x.get("asset"), x["state"]) for x in seen} == {"refund-bot": (aid, "approved"), "ghost": (None, "没有登记")}
    identity.revoke_agent("refund-bot", "x")
    assert identity.asset_of("refund-bot") == aid


def test_the_examples_describe_one_object():
    read = lambda f: yaml.safe_load((TOOLS / "examples" / f).read_text("utf-8"))
    agent = read("gateway.yaml")["agent"]
    assert read("agent-card.yaml")["name"] == agent and agent in read("modelgw.yaml")["callers"] and agent in read("egress.yaml")["agents"]


def test_the_demo_stops_the_gateway_that_uses_the_policy():
    out = subprocess.run([sys.executable, "examples/lifecycle.py", "--llm", "off"], cwd=TOOLS, capture_output=True, text=True, timeout=120)
    assert "运行身份 refund-assistant 对应资产 AI-AGT-0001" in out.stdout, out.stderr
    if "没有可用的沙箱" in out.stderr:
        pytest.skip("这台机器没有可用的沙箱，演示到不了处置这一步")
    assert out.returncode == 0 and re.search(r"处置前，.*：allow_log", out.stdout) and re.search(r"处置后，同一个网关实例的决定：deny，Kill Switch", out.stdout), out.stderr


# ---------- K24 → K01: the same facts, the same level. check.mjs compares the same samples with the page ----------

@pytest.mark.parametrize("sample", json.loads((Path(__file__).parent / "scoping_samples.json").read_text("utf-8")), ids=lambda s: s["name"])
def test_the_design_review_and_the_inventory_give_one_level(sample):
    f = dict(sample["facts"]) | {f"{k}_quote": "q" for k in sample["reasons"]}
    facts = design.Facts(uses_ai=True, summary="助手", inputs=[], covered=[], actions=[{"name": "回答", "risk": f.pop("risk"), "human_confirms": False, "quote": "q"}], **f)
    r = design.review("q", lambda *a, **k: (facts, "m"))
    card = yaml.safe_load(yaml.safe_dump(r["card"], allow_unicode=True))  # as `--card` writes it
    assert r["level"] == assets.grade(card)[0] == sample["level"]
    assert ("待确认" in str(card)) == ("unknown" in f.values())
    assert sum(x.rule == "Q021" for x in r["findings"]) == len(assets.unconfirmed(card))


@pytest.mark.parametrize("answer", [None, "待确认", ""])
def test_an_empty_answer_is_the_worst_answer(answer):
    low = {"max_data_level": "L2", "max_operation_level": "R0", "exposure": "internal", "affects_people_or_money": False, "in_business_process": False, "reasons": REASONS}
    assert assets.grade(low)[0] == "S1" and assets.grade({**low, "in_business_process": answer})[0] == "S2"
    assert assets.grade({**low, "affects_people_or_money": answer})[0] == assets.grade({**low, "exposure": answer})[0] == "S3"


# ---------- chapter 07 → K07: trust, base risk, tainted session, amount over the limit ----------

def test_the_gateway_follows_chapter_07_for_every_combination():
    text = next((HANDBOOK / "chapters").glob("07-*.md")).read_text("utf-8")
    word = {"放行": "allow", "记录后放行": "allow_log", "人工确认": "needs_approval", "拒绝": "deny"}
    want = [[word[c.replace("*", "").strip()] for c in m.split("|")] for m in re.findall(r"^\| \*\*T\d\*\* [^|]+\|(.+)\|$", text, re.M)]
    assert len(want) == 5
    for t in range(5):
        for r in range(4):
            for tainted in (False, True):
                for over in (False, True):
                    tools = {"x.do": gate.ToolPolicy(f"R{r}", **KNOWN, escalate=[{"arg": "amount", "gt": 200, "to": "R3"}]), "x.web": gate.ToolPolicy("R0", "T4")}
                    e = gate.Engine(gate.Policy("a", {"x": {}}, tools, f"T{t}"))
                    if tainted:
                        e.observe("x.web", False, [])
                    got = e.decide("x.do", {"amount": 300 if over else 1}).action
                    assert got == want[4 if tainted else t][3 if over else r], (t, r, tainted, over)


def test_a_used_up_budget_is_denied_and_never_asks():
    tools = {"x.pay": gate.ToolPolicy("R2", **KNOWN, daily_sum={"arg": "amount", "max": 100}), "x.see": gate.ToolPolicy("R0")}
    e = gate.Engine(gate.Policy("a", {"x": {}}, tools, "T1", calls_per_session=3))
    assert [e.decide("x.pay", {"amount": 80}).action for _ in range(2)] == ["allow_log", "deny"]
    assert [e.decide("x.see", {}).action for _ in range(2)] == ["allow", "deny"]
