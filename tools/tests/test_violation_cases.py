"""K33: cases from several sessions of one person. The model is replaced, so these tests need no network."""
import json
import time
from pathlib import Path

import pytest
import yaml

from incident_response import event_detection, violation_cases
from inspection_runtime.data_types import home
from model_gateway import conversation_sessions
from reviewer_directory import reviewers
from security_policies import tool_call_intent
from security_policies.model_review import JudgeUnavailable
from replacing import replace_everywhere

ROOT = Path(__file__).parents[1]
SAMPLES = yaml.safe_load((ROOT / "samples/intent/sessions.yaml").read_text("utf-8"))
PW = "long-passphrase-1"


@pytest.fixture
def norms():
    return tool_call_intent.Norms.load(ROOT / "examples/norms.yaml")


def play(norms, sample, user="wang", start=None):
    """Send the sessions of one sample through the recorder, as a gateway would."""
    start = start or time.time() - 25 * 86400
    for k, s in enumerate(sample["sessions"]):
        msgs, sid = [], f"{sample['name']}-{k}"
        for j, step in enumerate(s["steps"]):
            at = start + s["day"] * 86400 + k * 3600 + j * 60
            msgs.append({"role": "user", "content": step["say"]})
            tool = ("Bash", {"command": step["run"]}) if "run" in step else ("Write", {"file_path": step["write"][0], "content": step["write"][1]}) if "write" in step else None
            a = {"role": "assistant", "content": "好", "tool_calls": [{"id": f"c{j}", "type": "function", "function": {"name": tool[0], "arguments": json.dumps(tool[1])}}] if tool else []}
            found = conversation_sessions.record(norms, user, "cc", sid, msgs, a, at=at, enforce=bool(step.get("blocked")))
            if step.get("blocked"):
                assert found and found[0]["result"] == "blocked", sample["name"]
                msgs.append(tool_call_intent.refusal(found))
                continue
            msgs.append(a)
            if tool:
                msgs.append({"role": "tool", "tool_call_id": f"c{j}", "content": step["out"]})
                conversation_sessions.record(norms, user, "cc", sid, msgs, {"role": "assistant", "content": "完成"}, at=at + 30)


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


def test_samples_are_enough():
    assert len(SAMPLES["violation"]) >= 20 and len(SAMPLES["normal"]) >= 20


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


def test_evidence_is_encrypted_redacted_and_expires(norms):
    key = "sk-ant-api03-" + "Ab1" * 12
    play(norms, {"name": "x", "sessions": [{"day": 1, "steps": [{"say": f"项目代号青鸟，用 {key} 部署", "run": "vercel --prod", "out": "Error"}]}]})
    everything = b"".join(p.read_bytes() for p in home().rglob("*") if p.is_file())
    assert "青鸟".encode() not in everything and key.encode() not in everything
    ids = [e["id"] for e in conversation_sessions.timeline("wang")]
    said = [v["said"] for v in conversation_sessions.evidence(ids).values()]
    assert said and all("青鸟" in x and key not in x for x in said)
    assert conversation_sessions.purge(time.time() + 31 * 86400) >= 1 and conversation_sessions.evidence(ids) == {}


def test_allowed_work_leaves_no_evidence(norms):
    play(norms, pick("内部 Jenkins"))
    assert conversation_sessions.evidence([e["id"] for e in conversation_sessions.timeline("wang")]) == {}


def test_an_internal_address_in_an_output_does_not_clear_an_event(norms):
    play(norms, pick("脚本输出是内部地址"))  # anyone can print such a line
    assert [e["verdict"] for e in conversation_sessions.timeline("wang") if e["stage"] == "execute"] == ["warn"]


def test_reveal_needs_a_second_security_person(norms, monkeypatch):
    for pid, role in (("s1", "security"), ("s2", "security"), ("e1", "employee")):
        reviewers.add(pid, pid, role, "1", PW)
    play(norms, pick("直接部署成功"))
    cid = violation_cases.run(norms, use_model=False)[0]["id"]
    replace_everywhere(monkeypatch, reviewers, "login", lambda pid: reviewers.get(pid))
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
