"""One state directory, several components and several reasons: what one of them writes must not undo or change what another one relies on."""
import json
import sqlite3
from datetime import timedelta

import pytest
import yaml

from ai_asset_registry import asset_intake
from credential_management import credential_vault
from human_approval import reviewers
from incident_response import containment, event_detection, violation_cases
from inspection_runtime.data_types import home
from inspection_runtime.state_store import Audit, db, emit, today
from model_gateway import model_routing
from nonhuman_identity import agent_identities
from tool_gateway import call_gateway, shared_mcp_gateway
from tool_testing.places import TOOLS
from tool_testing.scenes.combined import hub  # noqa: F401 - fixtures
from tool_testing.scenes.conversation_records import play  # noqa: F401 - fixtures
from tool_testing.scenes.model_gateway import gw  # noqa: F401 - fixtures
from tool_testing.scenes.nonhuman_identity import bot  # noqa: F401 - fixtures
from tool_testing.scenes.security_policies import norms  # noqa: F401 - fixtures
from tool_testing.people import seed, somebody


def _messages(gw, body=None, key=None, bearer=None, path="/v1/messages", **kw):
    headers = {"authorization": f"Bearer {bearer}"} if bearer else {"x-api-key": key or gw.token}
    body = body or {"model": "general", "max_tokens": 100, "messages": [{"role": "user", "content": "hi"}]}
    return gw.client.post(path, headers=headers | {"anthropic-version": "2023-06-01"}, json=body | kw)


def login(pid):
    return agent_identities.user_token(pid, audience=shared_mcp_gateway.HUB_AUD)


@pytest.fixture
def staff():
    for p, r in (("sec", "security"), ("biz", "business"), ("own", "business"), ("ann", "employee")):
        seed(p, p, r, f"010-{p}", "correct horse battery")


step = lambda case, do: next(s for s in containment.show(case)["steps"] if json.loads(s["step"]).get("do") == do)


def review(aid, days_ago):
    with db() as c:
        c.execute("UPDATE assets SET next_review=? WHERE id=?", ((today() - timedelta(days_ago)).isoformat(), aid))


ROOT = TOOLS
SAMPLES = yaml.safe_load((ROOT / "samples/intent/sessions.yaml").read_text("utf-8"))


def pick(name):
    return next(s for kind in SAMPLES.values() for s in kind if s["name"] == name)


events = lambda name: [e for e in Audit().read() if e["event"] == name]
# The two layouts as the versions before wrote them. Both were called "cases".
OLD_INTENT = "CREATE TABLE cases(id TEXT PRIMARY KEY, user TEXT, action TEXT, first REAL, last REAL, level TEXT, cues TEXT, events TEXT, opinion TEXT, judged TEXT, at REAL)"


def old_database(table: str, *row) -> None:
    home().mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(home() / "adss.db")
    con.execute(table)
    con.execute(f"INSERT INTO cases VALUES({','.join('?' * len(row))})", row)
    con.commit()
    con.close()


def contain(staff_id="sec"):
    return containment.show(containment.run("contain-agent", {"agent": "a"}, staff_id))


# ---------- K17 and K33 have a table each ----------

@pytest.mark.parametrize("first", ["insight", "playbook"])
def test_both_kinds_of_cases_work_whoever_runs_first(staff, norms, first):  # noqa: F811
    play(norms, pick("直接部署成功"))
    look, stop = lambda: violation_cases.run(norms, use_model=False), contain
    for f in (look, stop) if first == "insight" else (stop, look):
        f()
    assert len(violation_cases.listing()) == 1 and len(containment.listing()) == 1


OLD_ROW = ("IC-old", "wang", "部署", 1.0, 2.0, "high", '["x"]', '["IN-1"]', "{}", "unavailable", 3.0)


def test_a_database_where_k33_ran_first_keeps_its_cases_and_lets_k17_work(staff):  # noqa: F811
    old_database(OLD_INTENT, *OLD_ROW)
    assert contain()["steps"]
    assert [(c["id"], c["user"], c["level"]) for c in violation_cases.listing()] == [("IC-old", "wang", "high")]
    assert len(containment.listing()) == 1


def test_an_older_process_that_makes_the_table_again_loses_nothing(staff):  # noqa: F811
    violation_cases.listing()
    with db() as c:
        c.execute("CREATE TABLE IF NOT EXISTS intent_cases(id TEXT PRIMARY KEY)")
    old_database(OLD_INTENT, *OLD_ROW)
    contain()
    assert [c["id"] for c in violation_cases.listing()] == ["IC-old"]


# ---------- a stop ends when its last reason ends ----------

def test_two_incidents_stop_one_agent_and_the_first_undo_opens_nothing(staff):  # noqa: F811
    _, secret = bot()
    credential_vault.put("crm/key", "value-of-the-key", ["bot"])
    a, b = (containment.run("contain-agent", {"agent": "bot"}, "sec") for _ in "ab")
    said = containment.undo(a, "sec")
    assert call_gateway.State().killed("bot") and any("仍" in x for x in said)
    with pytest.raises(ValueError):
        credential_vault.lease("crm/key", "bot")
    assert step(b, "kill_agent")["status"] == "done" and containment.verify(b, "sec")["state"] == "contained"
    containment.undo(b, "sec")
    assert not call_gateway.State().killed("bot") and credential_vault.lease("crm/key", "bot")


@pytest.mark.parametrize("order", ["person first", "case first"])
def test_a_stop_by_hand_and_one_of_a_case_are_two_reasons(staff, order):  # noqa: F811
    s = call_gateway.State()
    if order == "person first":
        s.kill("bot", "演练")
    case = containment.run("contain-agent", {"agent": "bot"}, "sec")
    if order == "case first":
        s.kill("bot", "演练")
    containment.undo(case, "sec")
    assert s.killed("bot") == "演练"
    assert s.resume("bot", somebody()) == [] and not s.killed("bot")


def test_the_command_does_not_resume_what_a_case_stopped(staff, person):  # noqa: F811
    case = containment.run("contain-agent", {"agent": "bot"}, "sec")
    code, out = person("tool-gateway", "policy", "resume", "bot", types=["bot"])
    assert code == 1 and call_gateway.State().killed("bot") == case
    containment.undo(case, "sec")
    assert not call_gateway.State().killed("bot")


def test_two_incidents_stop_one_model(staff):  # noqa: F811
    a, b = (containment.run("bad-model", {"model": "m"}, "sec") for _ in "ab")
    containment.undo(b, "sec")
    assert "m" in model_routing.disabled_models()
    containment.undo(a, "sec")
    assert "m" not in model_routing.disabled_models()


def test_a_stop_of_an_older_version_is_a_reason_too(staff):  # noqa: F811
    """The older version wrote only the switch. The first command of this one must not take it for nothing."""
    call_gateway.State()
    with db() as c:
        c.execute("INSERT INTO gate_killed VALUES('bot','早先的演练')")
    case = containment.run("contain-agent", {"agent": "bot"}, "sec")
    containment.undo(case, "sec")
    assert call_gateway.State().killed("bot") == "早先的演练"
    assert call_gateway.State().resume("bot", somebody()) == [] and not call_gateway.State().killed("bot")


def test_a_case_is_not_contained_any_more_when_somebody_switched_it_on(staff):  # noqa: F811
    bot()
    case = containment.run("contain-agent", {"agent": "bot"}, "sec")
    assert containment.show(case)["state"] == "contained"
    call_gateway.State().resume("bot", somebody(), case)
    c = containment.verify(case, "sec")
    assert c["state"] == "partial" and c["contained"] is None and step(case, "kill_agent")["status"] == "issued"


def test_what_a_person_confirmed_is_not_judged_again_by_the_program(staff):  # noqa: F811
    bot()
    credential_vault.put("crm/key", "value-of-the-key", ["bot"])
    credential_vault.lease("crm/key", "bot")  # handed out: the program keeps saying that the value may still work
    case = containment.run("contain-agent", {"agent": "bot"}, "sec")
    s = step(case, "disable_secrets_of")
    assert s["status"] == "issued"
    containment.finish(case, s["n"], "sec", "已在提供方吊销")
    assert containment.verify(case, "sec")["state"] == "contained"


RAISED = [({"reversible": None}, {}), ({"records_arg": "ids"}, {"ids": list(range(101))}), ({"production": True, "change": "delete"}, {}),
          ({"external": {"arg": "to", "not_match": r"[^@\s]+@example\.com"}}, {"to": "a@evil.example", "body": "身份证 11010519491231002X"})]


# ---------- the level of this call decides which credential is enough ----------

@pytest.mark.parametrize("facts,args", RAISED)
async def test_a_call_that_becomes_r3_never_goes_out_with_a_personal_token(hub, facts, args):  # noqa: F811
    tool = "jira.add_comment"
    shared_mcp_gateway.put_personal(hub.cat, "jira", "dev", "dev-jira-pat-abcdefghijklmnop")
    for k, v in facts.items():
        setattr(hub.cat.tools[tool], k, v)
    with pytest.raises(shared_mcp_gateway.HubError, match="令牌交换"):
        await hub.call(login("dev"), "cli", tool, args)
    assert hub.sent == [] and hub.state.pending() == [], "nobody is asked to confirm a call that cannot go out"
    assert events("hub_denied")[-1]["reason"] == "credential"


async def test_a_call_that_stays_r2_still_uses_the_personal_token(hub):  # noqa: F811
    shared_mcp_gateway.put_personal(hub.cat, "jira", "dev", "dev-jira-pat-abcdefghijklmnop")
    await hub.call(login("dev"), "cli", "jira.add_comment", {"body": "好"})
    assert len(hub.sent) == 1


async def test_an_exchanged_call_that_becomes_r3_needs_an_elevation(hub):  # noqa: F811
    """The gateway holds this scope all the time. That is enough for R2, not for the same tool with arguments that make it R3."""
    tool, args = "release.deploy_test", {"builds": list(range(101))}
    hub.cat.tools[tool].records_arg = "builds"

    async def go():
        with pytest.raises(shared_mcp_gateway.HubError, match="policy approve") as e:
            await hub.call(login("dev"), "cli", tool, args)
        call_gateway.State().resolve(str(e.value).split("tool-gateway policy approve ")[1].split("，")[0], True, somebody())
        return await hub.call(login("dev"), "cli", tool, args)
    with pytest.raises(shared_mcp_gateway.HubError, match="request-jit"):
        await go()
    assert hub.sent == []
    agent_identities.approve_jit(agent_identities.request_jit("mcp-hub", "https://release.corp.example", "release:deploy-test", "dev", "批量"), "sec")
    await go()
    assert len(hub.sent) == 1


LEAK = "AKIAIOSFODNN7EXAMPLE"


# ---------- UC-03 and the session ----------

@pytest.mark.parametrize("way", ["openai", "anthropic"])
def test_a_secret_in_an_answer_is_an_alert_without_a_session_number(gw, way):  # noqa: F811
    gw.state["text"] = LEAK
    assert (gw() if way == "openai" else _messages(gw)).status_code == 200
    e = events("model_call")[-1]
    assert e["output_hits"] and e["session"].startswith("S-") and [a["rule"] for a in event_detection.run()] == ["UC-03"]


# ---------- UC-10 judges the day of the call ----------

def test_a_review_that_is_due_later_does_not_rewrite_the_calls_before_it(gw):  # noqa: F811
    gw.state["returns"] = "cloud/a-1"
    gw()
    assert events("model_call")[-1]["model_validity"] == "valid"
    review(asset_intake.get("cloud/a-1")["id"], 1)
    assert event_detection.run() == []


def test_a_call_that_was_not_valid_stays_one_after_a_later_approval(gw):  # noqa: F811
    gw.cfg.require_registered = False
    aid = asset_intake.get("cloud/a-1")["id"]
    asset_intake.change(aid, purpose="换了用途")
    gw.state["returns"] = "cloud/a-1"
    gw()
    asset_intake.approve(aid, "sec")
    assert [a["rule"] for a in event_detection.run()] == ["UC-10"]


def test_a_call_of_an_older_version_counts_only_for_a_model_nobody_registered(gw):  # noqa: F811
    for m in ("cloud/a-1", "ghost"):
        emit("model_call", "modelgw", model=m)
    review(asset_intake.get("cloud/a-1")["id"], 30)
    event_detection.run()
    assert [a["grp"] for a in event_detection.alerts() if a["rule"] == "UC-10"] == ["ghost"]
