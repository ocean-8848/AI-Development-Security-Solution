"""What one component hands to the next: the object of an alert, the approval of an asset, the identity of an agent, the facts of a level."""
import json

import pytest

from human_approval import reviewers
from incident_response import containment, event_detection
from inspection_runtime.state_store import emit
from tool_testing.people import seed


@pytest.fixture
def staff():
    for p, r in (("sec", "security"), ("biz", "business"), ("dev", "employee"), ("rev", "reviewer")):
        seed(p, p, r, f"010-{p}", "correct horse battery")


steps = lambda case: [json.loads(s["step"]) | {"n": s["n"], "status": s["status"]} for s in containment.show(case)["steps"]]


# ---------- K16 → K17: contained means that something was stopped ----------

def test_investigation_can_stay_open_after_containment(staff):
    emit("rag_search", "rag", user="ann", session="s", docs=[f"d{i}" for i in range(31)])
    aid = event_detection.run()[0]["id"]
    case = containment.respond(aid, "sec")
    containment.finish(case, next(s["n"] for s in steps(case) if s.get("containment")), "sec", "已停用")
    assert containment.show(case)["state"] == "contained" and any(s["status"] == "todo" for s in steps(case))
    assert event_detection.get(aid)["state"] != "handled"  # the alert waits for the investigation


@pytest.mark.parametrize("bad", ["[{do: snapshot}, {manual: 联系用户}]", "[{do: snapshot, containment: true}]", "[{do: no_such_action, containment: true}]", "[{manual: x, containment: yes please}]"])
def test_a_playbook_without_a_containment_step_is_refused(tmp_path, bad):
    (tmp_path / "p.yaml").write_text(f"x:\n  title: t\n  steps: {bad}\n")
    with pytest.raises(ValueError, match="剧本 x"):
        containment.load(tmp_path / "p.yaml")


def test_every_rule_names_a_playbook_that_exists():
    named = {p for r in event_detection.load() for p in [r.get("playbook"), *r.get("each", {}).values()] if p}
    assert named <= set(containment.load()) and named


# ---------- K04 → K16 → K17: every object ----------

def test_refused_servers_and_agents_of_one_task_are_separate_alerts(staff):
    for s in ("mail", "pay"):
        emit("server_refused", "gate", agent="a", server=s, reason="x")
    for a in ("maker", "sender"):
        emit("task_effect", "external", task="t-1", agent=a, authorized_risk="R1", effect_risk="R3")
    found = [event_detection.get(a["id"]) for a in event_detection.run()]
    assert sorted(containment.params_of(a)["component"] for a in found if a["rule"] == "UC-05") == ["mail", "pay"]
    task = [containment.plan(a["playbook"], containment.params_of(a)) for a in found if a["rule"] == "UC-18"]
    assert sorted(p[1]["with"]["agent"] for p in task) == ["maker", "sender"]
    assert all(any("t-1" in s.get("manual", "") and s.get("containment") for s in p) for p in task)
