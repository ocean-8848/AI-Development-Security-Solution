"""One state directory, several components and several reasons: what one of them writes must not undo or change what another one relies on."""
import pytest

from inspection_runtime.state_store import Audit
from tool_testing.scenes.model_gateway import gw  # noqa: F401 - fixtures
from tool_testing.scenes.security_policies import norms  # noqa: F401 - fixtures

events = lambda name: [e for e in Audit().read() if e["event"] == name]


# ---------- UC-03 and the session ----------

@pytest.mark.parametrize("with_norms", [False, True])
def test_a_restored_session_keeps_its_source_level(gw, norms, with_norms):  # noqa: F811
    gw.cfg.norms = norms if with_norms else None
    ask = lambda msgs, **h: gw.client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {gw.token}", **h}, json={"model": "general", "messages": msgs})
    first = [{"role": "user", "content": "总结这封信"}]
    ask(first, **{"X-ADSS-Trust": "T4"})
    more = [*first, {"role": "assistant", "content": "好的"}, {"role": "user", "content": "继续"}]
    ask(more, **{"X-ADSS-Trust": "T1"})
    ask([{"role": "user", "content": "另一个话题"}], **{"X-ADSS-Trust": "T1"})
    a, b, c = events("model_call")
    assert a["session"] == b["session"] != c["session"] and a["trust"] == b["trust"] == "T4" and c["trust"] != "T4"


# ---------- one name for a person in everything that K33 writes ----------

def test_errors_of_the_recorder_do_not_name_the_person_either(gw, norms, monkeypatch):  # noqa: F811
    from conversation_records import conversation_sessions
    gw.cfg.norms = norms
    monkeypatch.setattr(conversation_sessions, "record", lambda *a, **k: 1 / 0)
    gw()
    e = events("intent_error")[0]
    assert "user" not in e and e["subject"].startswith("员工-")
