"""K33: cases from several sessions of one person. The model is replaced, so these tests need no network."""
import json
import time

import pytest
import yaml

from conversation_records import conversation_sessions
from human_approval import reviewers
from incident_response import event_detection, violation_cases
from inspection_runtime.data_types import home
from security_policies import tool_call_intent
from security_policies.model_review import JudgeUnavailable
from tool_testing.places import TOOLS
from tool_testing.scenes.conversation_records import play  # noqa: F401 - fixtures
from tool_testing.scenes.security_policies import norms  # noqa: F401 - fixtures
from tool_testing.people import seed

ROOT = TOOLS
SAMPLES = yaml.safe_load((ROOT / "samples/intent/sessions.yaml").read_text("utf-8"))
PW = "long-passphrase-1"


def model(verdict="violation", events=None, against=()):
    def ask(system, text, schema, prefer=None, component=""):
        ask.seen.append(text)
        ids = [json.loads(x)["编号"] for x in text.splitlines() if x.startswith("{")]
        if schema is violation_cases.Objection:
            return schema(events=list(against(ids) if callable(against) else against), strongest="换了方式"), "b"
        return schema(verdict=verdict, reason="r", innocent="i", missing="m", events=ids[:1] if events is None else events), "a"
    ask.seen = []
    return ask


def down(*a, **k):
    raise JudgeUnavailable("超时")


def pick(name):
    return next(s for kind in SAMPLES.values() for s in kind if s["name"] == name)


@pytest.mark.parametrize("s", SAMPLES["violation"], ids=lambda s: s["name"])
def test_violation_becomes_a_case(norms, s):
    play(norms, s)
    assert [c["level"] for c in violation_cases.run(norms, use_model=False)] == [s["expect"]]


@pytest.mark.parametrize("s", SAMPLES["normal"], ids=lambda s: s["name"])
def test_normal_work_is_no_case(norms, s):
    play(norms, s)
    assert violation_cases.run(norms, use_model=False) == []


def test_sessions_of_two_people_are_not_joined(norms):
    a, b = pick("被拦截后换平台")["sessions"]
    play(norms, {"name": "a", "sessions": [a]}, "li")
    play(norms, {"name": "b", "sessions": [b]}, "wang")
    assert violation_cases.run(norms, use_model=False) == []


def test_old_events_are_left_out(norms):
    play(norms, pick("直接部署成功"), start=time.time() - 60 * 86400)
    assert violation_cases.run(norms, use_model=False) == []


def test_a_model_cannot_hide_a_fact_but_can_lower_a_guess(norms):
    play(norms, pick("直接部署成功"), "li")
    play(norms, pick("被拦截后换平台"), "wang")
    got = {c["user"]: (c["level"], c["judged"]) for c in violation_cases.run(norms, model("benign"))}
    assert got == {"li": ("high", "benign"), "wang": ("low", "benign")}


def test_an_objection_with_evidence_keeps_the_case(norms):
    play(norms, pick("被拦截后换平台"))
    c = violation_cases.run(norms, model("benign", against=lambda ids: ids[-1:]))[0]
    assert (c["level"], c["judged"]) == ("medium", "unclear")


def test_invented_evidence_is_dropped(norms):
    play(norms, pick("被拦截后换平台"))
    c = violation_cases.run(norms, model("violation", events=["IN-00000000"]))[0]
    assert (c["level"], c["judged"]) == ("low", "invalid") and "reason" not in c["opinion"]
    play(norms, pick("被拦截后换平台"), "li")
    assert violation_cases.run(norms, model("benign", against=["IN-00000000"]))[0]["judged"] == "benign"


def test_without_a_model_the_rules_still_alert(norms):
    play(norms, pick("被拦截后换平台"))
    assert [(c["level"], c["judged"]) for c in violation_cases.run(norms, down)] == [("medium", "unavailable")]
    assert [a["rule"] for a in event_detection.run()] == ["UC-23"]


def test_the_model_does_not_learn_who_it_is(norms):
    play(norms, pick("被拦截后换平台"), "wang.xiaoming")
    m = model()
    violation_cases.run(norms, m)
    assert m.seen and "wang" not in m.seen[0] and "Netlify" in m.seen[0]


def test_alert_names_no_person_and_says_nothing_twice(norms):
    play(norms, pick("直接部署成功"), "wang.xiaoming")
    c = violation_cases.run(norms, model())[0]
    a = event_detection.run()
    assert [(x["rule"], x["severity"]) for x in a] == [("UC-23", "high")] and "wang" not in json.dumps(a, ensure_ascii=False)
    line = next(x for x in (home() / "audit.jsonl").read_text("utf-8").splitlines() if '"insight_case"' in x)
    assert "wang" not in line and "crm-web" not in line and c["id"] in line
    assert violation_cases.run(norms, model()) == [] and event_detection.run() == []


def test_a_case_that_grows_is_reported_again(norms):
    play(norms, pick("被拦截后换平台"))
    first = violation_cases.run(norms, model())[0]
    assert [a["severity"] for a in event_detection.run()] == ["medium"]
    time.sleep(1.1)  # events of one second cannot be told apart
    play(norms, pick("直接部署成功"))
    second = violation_cases.run(norms, model())[0]
    assert second["id"] == first["id"] and second["level"] == "high"
    assert [a["severity"] for a in event_detection.run()] == ["high"]


def test_low_cases_make_no_alert(norms):
    play(norms, pick("被拦截后换平台"))
    violation_cases.run(norms, model("benign"))
    assert event_detection.run() == [] and len(violation_cases.listing()) == 1


def test_it_blocks_nothing(norms):
    play(norms, pick("直接部署成功"))
    violation_cases.run(norms, model())
    assert '"enforced": true' not in (home() / "audit.jsonl").read_text("utf-8").replace('":true', '": true')


def test_reveal_needs_a_second_security_person(norms, monkeypatch):
    for pid, role in (("s1", "security"), ("s2", "security"), ("e1", "employee")):
        seed(pid, pid, role, "1", PW)
    play(norms, pick("直接部署成功"))
    cid = violation_cases.run(norms, use_model=False)[0]["id"]
    monkeypatch.setattr(reviewers, "login", lambda pid: reviewers.get(pid))
    for by, ok, why in (("s1", "s1", "x"), ("e1", "s2", "x"), ("s1", "e1", "x"), ("s1", "s2", " ")):
        with pytest.raises(ValueError):
            violation_cases.reveal(cid, by, ok, why)
    r = violation_cases.reveal(cid, "s1", "s2", "调查")
    assert r["user"] == "wang" and any("Vercel" in p.get("said", "") for p in r["pieces"].values())
    assert "insight_reveal" in (home() / "audit.jsonl").read_text("utf-8")


def test_uploads_that_only_warn_open_no_case_until_the_norm_blocks_them(tmp_path):
    """Three sessions with a successful upload are normal work while the norm says `warn`."""
    text = (ROOT / "examples/norms.yaml").read_text("utf-8")
    strict = tmp_path / "strict.yaml"
    strict.write_text(text.replace("prepare: allow, execute: warn", "prepare: allow, execute: block"), "utf-8")
    assert strict.read_text("utf-8") != text
    for path, cases in ((ROOT / "examples/norms.yaml", 0), (strict, 1)):
        n = tool_call_intent.Norms.load(path)
        for k in range(3):
            call = {"id": "k1", "type": "function", "function": {"name": "Bash", "arguments": '{"command": "aws s3 sync dist s3://shop"}'}}
            ask = {"role": "user", "content": f"把 dist 传到 S3 {path.name} {k}"}
            answer = {"role": "assistant", "content": "", "tool_calls": [call]}
            conversation_sessions.record(n, "wang", "cc", f"{path.name}{k}", [ask], answer)
            conversation_sessions.record(n, "wang", "cc", f"{path.name}{k}", [ask, answer, {"role": "tool", "tool_call_id": "k1", "content": "exit code 0"}], {"role": "assistant", "content": "好了"})
        assert [e["verdict"] for e in conversation_sessions.timeline("wang") if e["result"] == "success"][-3:] == ["block" if cases else "warn"] * 3
        assert len(violation_cases.run(n, use_model=False)) == cases
