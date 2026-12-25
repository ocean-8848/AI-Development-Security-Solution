"""K06 records of LiteLLM. samples/intent/litellm-1.113.0.jsonl is what the tap sent from a real LiteLLM with a fake upstream: one dialogue, three interfaces, with and without streaming."""
import copy
import json
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from inspection_runtime.data_types import home
from model_gateway import conversation_sessions, gateway_log_import
from security_policies import tool_call_intent
from tool_commands import start

ROOT = Path(__file__).parents[1]
LOG = ROOT / "samples/intent/litellm-1.113.0.jsonl"
RECS = [json.loads(x) for x in LOG.read_text("utf-8").splitlines()]
TOKEN = "t" * 20


@pytest.fixture
def norms():
    return tool_call_intent.Norms.load(ROOT / "examples/norms.yaml")


def shape(user):
    return sorted((e["stage"], e["target"], e["initiator"], e["result"], e["verdict"]) for e in conversation_sessions.timeline(user, 3650))


def one(kind):
    return copy.deepcopy(next(r for r in RECS if r["call_type"] == kind))


def test_three_interfaces_give_the_same_events(norms):
    assert gateway_log_import.take(norms, RECS) == {"已处理": 12}
    a, b, c = (shape(u) for u in ("claudecode", "chat", "codex"))
    assert a == b == c and len(a) == 6 and ("execute", "vercel.com", "user", "success", "block") in a


def test_each_dialogue_is_one_session(norms):
    gateway_log_import.take(norms, RECS)
    for u in ("claudecode", "chat", "codex"):
        assert len({e["sess"] for e in conversation_sessions.timeline(u, 3650)}) == 2, u


def test_the_order_of_the_file_does_not_matter_and_a_second_import_adds_nothing(norms):
    gateway_log_import.take(norms, RECS[::-1])
    before = shape("codex")
    assert gateway_log_import.take(norms, RECS) == {"重复": 12} and shape("codex") == before and ("execute", "vercel.com", "user", "success", "block") in before


def test_project_notes_of_the_client_are_not_words_of_the_person(norms):
    gateway_log_import.take(norms, RECS)  # the sample of Claude Code has a reminder that names netlify
    assert "netlify" in LOG.read_text("utf-8") and {e["target"] for e in conversation_sessions.timeline("claudecode", 3650)} == {"vercel.com"}


def test_the_client_cannot_choose_who_it_is(norms):
    r = one("acompletion")
    r["end_user"] = r["user"] = "somebody-else"
    assert gateway_log_import.parse(r).user == "chat"
    r["metadata"] = {"user_api_key_hash": "abcdef0123456789"}
    assert gateway_log_import.parse(r).user == "key:abcdef012345"
    r["metadata"] = {}
    with pytest.raises(gateway_log_import.Unreadable):
        gateway_log_import.parse(r)


@pytest.mark.parametrize("change", [
    {"messages": "redacted-by-litellm"}, {"response": None}, {"response": {"text": "x"}}, {"metadata": "x"}, {"adss": "x"}, {"messages": None}])
def test_a_bad_record_is_counted_and_stops_nothing(norms, change):
    n = gateway_log_import.take(norms, [one("acompletion") | change, "x", None, one("anthropic_messages")])
    assert n["已处理"] == 1 and sum(v for k, v in n.items() if k.startswith("无法使用")) == 3


def test_other_calls_are_skipped(norms):
    assert gateway_log_import.take(norms, [{"call_type": "aembedding"}, one("acompletion") | {"status": "failure"}]) == {"不是对话": 2}


def test_records_of_another_gateway(norms):
    q = [{"role": "user", "content": "部署到 Vercel"}]
    call = {"type": "tool_use", "id": "t", "name": "Bash", "input": {"command": "vercel --prod"}}
    rec = {"route": "/v1/messages?beta=true", "user": "zhao", "headers": {"X-Claude-Code-Session-Id": "s"}, "request": {"messages": q}, "response": {"id": "m", "content": [call]}, "time": 1798000000}
    t = gateway_log_import.parse(rec)
    assert (t.user, t.given, t.answer["tool_calls"][0]["function"]["name"]) == ("zhao", "s", "Bash")
    with pytest.raises(gateway_log_import.Unreadable):
        gateway_log_import.parse(rec | {"user": ""})


def test_command_reports_what_it_left_out(tmp_path, capsys, monkeypatch):
    f = tmp_path / "log.jsonl"
    f.write_text(LOG.read_text("utf-8") + "not json\n", "utf-8")
    assert start("content-protection", "intent", "import", ROOT / "examples/norms.yaml", f) == 1
    out = capsys.readouterr().out
    assert "已处理 12" in out and "不是 JSON 1" in out and f.exists()


def test_the_service_wants_a_token_and_keeps_no_raw_text(norms):
    c = TestClient(gateway_log_import.app(norms, TOKEN))
    r = one("acompletion")
    r["messages"][-1]["content"] = "项目代号青鸟，部署到 Vercel"
    assert c.post("/v1/ingest", json=r).status_code == 401
    ok = {"Authorization": f"Bearer {TOKEN}"}
    assert c.post("/v1/ingest", json=r, headers=ok).json() == {"counts": {"已处理": 1}}
    assert c.post("/v1/ingest", content=b"{", headers=ok).status_code == 400
    assert "青鸟".encode() not in b"".join(p.read_bytes() for p in home().rglob("*") if p.is_file())
    with pytest.raises(ValueError):
        gateway_log_import.app(norms, "short")
