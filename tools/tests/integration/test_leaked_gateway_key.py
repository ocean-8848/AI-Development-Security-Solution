"""From the alert to a dead key: the playbook stops the keys of the person whom the alert knows only by a pseudonym, and reads the result back. And the commands around it."""
import pytest

from conversation_records import conversation_sessions
from human_approval import reviewers
from incident_response import containment, event_detection
from inspection_runtime.state_store import Audit, emit
from model_gateway import gateway_keys
from tool_testing.people import seed
from tool_testing.scenes.conversation_records import play  # noqa: F401 - fixtures
from tool_testing.scenes.security_policies import norms  # noqa: F401 - fixtures

DEPLOY = {"name": "p", "sessions": [{"day": 20, "steps": [{"say": "部署到 Vercel", "run": "vercel --prod", "out": "Error"}]}]}
events = lambda name: [e for e in Audit().read() if e["event"] == name]


@pytest.fixture(autouse=True)
def staff(monkeypatch):
    monkeypatch.setattr(reviewers, "login", reviewers.get)  # the passphrase itself: test_out_of_band_verification.py
    for p, r in (("sec", "security"), ("sec2", "security"), ("ann", "employee"), ("fin", "finance")):
        seed(p, p, r, "1", "correct horse battery")


def test_the_playbook_blocks_the_keys_and_undo_gives_them_back(norms):
    play(norms, DEPLOY, user="ann")
    emit("model_call", "modelgw", subject=conversation_sessions.pseudonym("ann"), outside=True, decision="deny")
    a, = event_detection.run()
    assert a["rule"] == "UC-38"
    case = containment.respond(a["id"], "sec")
    assert gateway_keys.blocked("ann") and "ann" not in str(events("playbook_step") + events("gateway_keys_blocked"))
    step = next(s for s in containment.show(case)["steps"] if "block_keys" in s["step"])
    assert step["status"] in ("done", "verified"), step
    gateway_keys.block("ann", "sec", "另一个原因")
    containment.undo(case, "sec")
    assert gateway_keys.blocked("ann") == ["另一个原因"]


def test_an_unknown_person_is_a_failed_step_and_not_a_success():
    case = containment.run("leaked-gateway-key", {"user": "员工-000000"}, "sec")
    assert containment.show(case)["state"] == "partial"


def test_block_command(person):
    code, out = person("model-gateway", "gateway-key", "block", "--user", "ann", "--by", "sec", "--reason", "泄露")
    assert code == 0 and "都已失效（本网关）" in out and "没有配置 LiteLLM" in out
    assert person("model-gateway", "gateway-key", "status", "--user", "ann", "--by", "sec")[0] == 0
    assert person("model-gateway", "gateway-key", "unblock", "--user", "ann", "--by", "sec")[0] == 0 and not gateway_keys.blocked("ann")
    assert person("model-gateway", "gateway-key", "status", "--user", "ann", "--by", "sec")[0] == 1


def test_a_name_in_the_timeline_needs_two_people(person, norms):
    play(norms, DEPLOY, user="ann")
    show = lambda *more: person("content-protection", "intent", "timeline", "ann", *more)
    for more in ((), ("--by", "sec"), ("--by", "sec", "--approver", "sec", "--reason", "x"), ("--by", "sec", "--approver", "sec2"), ("--by", "ann", "--approver", "sec", "--reason", "x")):
        code, out = show(*more)
        assert code != 0 and "vercel.com" not in out, more
    assert len(events("two_people_refused")) == 5
    code, out = show("--by", "sec", "--approver", "sec2", "--reason", "核实告警")
    assert code == 0 and "vercel.com" in out
    e = events("human_approval")[-1]
    assert (e["kind"], e["approver"], e["viewer"]) == ("intent_timeline", "sec2", "sec") and "ann" not in str(e)
    assert "vercel.com" in person("content-protection", "intent", "timeline", conversation_sessions.pseudonym("ann"))[1]


def test_payment_addresses_are_kept_by_finance(person):
    address = "0x52908400098527886E0F7030069857D2E4169EE7"
    cmd = lambda *a: person("content-protection", "intent", "payment-address", *a)
    assert cmd("list")[0] == 1 and "没有配置" in cmd("list")[1]
    assert cmd("add", address, "--note", "收款", "--by", "ann")[0] != 0
    assert cmd("add", address, "--note", "收款", "--by", "fin")[0] == 0 and address.lower() in cmd("list")[1].lower()
    assert cmd("remove", address, "--by", "fin")[0] == 0 and cmd("list")[0] == 1
    assert person("content-protection", "intent", "purge")[0] == 0
