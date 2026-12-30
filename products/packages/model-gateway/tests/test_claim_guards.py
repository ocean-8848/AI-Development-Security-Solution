"""Guards for controls that a product page lists under 完全做到的控制. Each test breaks when one requirement of the control is taken out of the code.

tests/claims.json says which tests guard which control. handbook/site/checks/check.mjs compares it with the product pages."""
import json
import time

import pytest
from starlette.testclient import TestClient

from ai_asset_registry import asset_intake
from conversation_records import conversation_sessions
from inspection_runtime.state_store import Audit, db
from model_gateway import model_routing
from nonhuman_identity import agent_identities
from tool_testing.scenes.model_gateway import gw  # noqa: F401 - fixtures
from tool_testing.people import somebody

LOGGED = {"model", "model_returned", "version_check", "agent", "user", "tokens_in", "tokens_out", "fallbacks", "output_hits", "decision", "latency_ms"}


# ---------- K06 ----------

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
    assert (e["agent"], e["user"], e["tokens_in"], e["tokens_out"], e["fallbacks"], e["decision"]) == ("web", conversation_sessions.pseudonym("biz"), 5, 5, [], "allow")


def test_mdl15_a_fallback_logs_the_model_that_answered(gw):
    gw.state["fail"] = {"cloud/a-1"}
    assert gw().status_code == 200
    e = [x for x in Audit().read() if x["event"] == "model_call"][-1]
    assert (e["model"], e["fallbacks"]) == ("cloud/b-1", ["500"])


def test_every_model_disabled_after_the_choice(gw, monkeypatch):
    """Somebody stops the models between the choice and the call. That is a refusal, and not an error of the gateway."""
    targets = gw.cfg.models["general"]
    answers = [set()]
    monkeypatch.setattr(model_routing, "disabled_models", lambda: answers.pop() if answers else {t.id for t in targets})
    r = gw()
    assert r.status_code == 502 and "已停用" in r.text
    e = [x for x in Audit().read() if x["event"] == "model_call"][-1]
    assert (e["decision"], e["model"]) == ("deny", "")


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

def test_mdl18_a_model_is_stopped_and_started_again(gw):
    used = lambda: (gw().status_code, gw.calls[-1][0]["model"])
    assert used() == (200, "cloud/a-1")
    model_routing.disable_model("cloud/a-1", "incident")
    assert used() == (200, "cloud/b-1")
    model_routing.enable_model("cloud/a-1", somebody())
    assert used() == (200, "cloud/a-1")
