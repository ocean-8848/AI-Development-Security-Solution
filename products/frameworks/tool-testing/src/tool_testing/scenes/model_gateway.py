"""What the tests of several files start with."""

import httpx2
import pytest
from starlette.testclient import TestClient

from ai_asset_registry import asset_intake
from credential_management import credential_vault
from human_approval import reviewers
from model_gateway import model_routing
from nonhuman_identity import agent_identities
from tool_testing.answers import REASONS
from tool_testing.people import seed

CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}


def judgements(gw, aid):
    """What the three components say about one model asset."""
    try:
        agent_identities.create(f"id-{len(agent_identities.listing())}", aid, "dev", {"crm": ["read"]})
        ident = True
    except agent_identities.IdentityError:
        ident = False
    r = gw(model="only")
    assert r.status_code in (200, 503)
    return asset_intake.validity(aid).reason, ident, r.status_code == 200


@pytest.fixture
def model(gw):
    """An S2 model asset that was approved with an accepted gap (AGT-07)."""
    aid = asset_intake.add({**CARD, "name": "cloud/gap-1", "type": "model", "max_data_level": "L3", "policy_gateway": False, "owners": {"business": "own", "technical": "ann"}})
    rid = asset_intake.accept_risk(aid, "AGT-07", "试点", "人工复核", "biz", 30)
    asset_intake.sign_risk(rid, "sec")
    assert asset_intake.approve(aid, "sec") == "approved" and asset_intake.get(aid)["level"] == "S2"
    gw.cfg.models["only"] = [model_routing.Target("cloud/gap-1", "http://up", "L3")]
    gw.cfg.callers["qa"]["models"].append("only")
    return aid


PW = "correct horse battery"


@pytest.fixture
def gw(monkeypatch):
    for pid, role in (("sec", "security"), ("biz", "business"), ("dev", "employee")):
        seed(pid, pid, role, "1", PW)
    base = {"owners": {"business": "x", "technical": "y"}, "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "max_operation_level": "R0"}
    asset_intake.approve(asset_intake.add({**base, "type": "app", "name": "qa", "max_data_level": "L3", "reads_t4": False, "kill_switch": "x"}), "sec")
    for m in ("cloud/a-1", "cloud/b-1", "local/c-1"):
        asset_intake.approve(asset_intake.add({**base, "type": "model", "name": m, "max_data_level": "L3"}), "sec")
    secret = agent_identities.create("qa", "qa", "dev", {model_routing.AUDIENCE: ["model:invoke"], "other": ["model:invoke"]}, "service")
    credential_vault.put("cloud", "provider-key-value", ["adss-model-gateway"])
    cfg = model_routing.Config({"general": [model_routing.Target("cloud/a-1", "http://up", "L2", "vault://cloud"), model_routing.Target("cloud/b-1", "http://up", "L2"),
                                      model_routing.Target("local/c-1", "http://up", "L3")]},
                         {"qa": {"models": ["general"], "rpm": 5, "daily_tokens": 20000, "max_output": 500}})
    calls, state = [], {"fail": set(), "text": "好的"}

    def post(url, json, headers, timeout):
        calls.append((json, headers))
        if json["model"] in state["fail"]:
            return httpx2.Response(500)
        msg = {"role": "assistant", "content": state["text"], **({"tool_calls": state["tools"]} if state.get("tools") else {}), **state.get("more", {})}
        returned = {"model": state["returns"]} if "returns" in state else {}
        return httpx2.Response(200, json={**returned, "choices": [{"message": msg, "finish_reason": "stop", "logprobs": {}}],
                                          "usage": {"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10}})
    monkeypatch.setattr(httpx2, "post", post)
    token = agent_identities.issue("qa", secret, model_routing.AUDIENCE, ["model:invoke"])
    c = TestClient(model_routing.app(cfg))
    ask = lambda text="hi", tok=token, role="user", **kw: c.post("/v1/chat/completions", headers={"Authorization": f"Bearer {tok}"},
                                                                json={"model": "general", "messages": [{"role": role, "content": text}], **kw})
    ask.calls, ask.state, ask.secret, ask.cfg, ask.client, ask.token = calls, state, secret, cfg, c, token
    return ask
