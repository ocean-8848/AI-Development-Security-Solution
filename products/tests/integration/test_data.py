import pytest

from ai_asset_registry import asset_intake
from endpoint_inventory import service_discovery
from human_approval import reviewers
from incident_response import event_detection
from inspection_runtime.state_store import Audit
from tool_gateway import call_gateway
from tool_testing.answers import REASONS
from tool_testing.scenes.model_gateway import gw  # noqa: F401 - fixtures
from tool_testing.people import seed

PW = "correct horse battery"


# ---------- shadow ----------

def test_shadow(tmp_path):
    seed("sec", "s", "security", "1", PW)
    card = {"type": "saas", "name": "Claude", "owners": {"business": "a", "technical": "b"}, "max_data_level": "L2", "max_operation_level": "R0", "public": False, "reasons": REASONS,
            "affects_people_or_money": False, "in_business_process": False, "domains": ["claude.ai"]}
    squid = ("1796663651.123 90 10.0.0.5 TCP_TUNNEL/200 52000 CONNECT chat.deepseek.com:443 alice HIER_DIRECT/1.2.3.4 -\n"
             "1796663652.123 90 10.0.0.6 TCP_TUNNEL/200 100 CONNECT claude.ai:443 - HIER_DIRECT/1.2.3.4 -\n"
             "1796663653.123 90 10.0.0.6 TCP_TUNNEL/200 100 CONNECT notdeepseek.com:443 - HIER_DIRECT/1.2.3.4 -\n")
    r = service_discovery.report(service_discovery.parse(squid))
    assert {a["app"]: a["approved"] for a in r["apps"]} == {"DeepSeek": False, "Claude": False} and r["apps"][0]["users"] == ["alice"]
    asset_intake.approve(asset_intake.add(card), "sec")
    assert {a["app"]: a["approved"] for a in service_discovery.report(service_discovery.parse(squid))["apps"]}["Claude"]
    assert "claude.ai" not in service_discovery.blocklist() and "chatgpt.com" in service_discovery.blocklist()
    assert service_discovery.parse("Dec 1 dnsmasq[1]: query[A] chatgpt.com from 10.0.0.9\n") == [("10.0.0.9", "chatgpt.com", 0)]
    r = service_discovery.report(service_discovery.parse("user,url,bytes_up\nbob,https://magic-ai.example/x,9\n"))
    assert list(r["unknown"]) == ["magic-ai.example"]
    (tmp_path / ".cursor").mkdir()
    assert service_discovery.local_tools(tmp_path) == [{"tool": "Cursor", "path": str(tmp_path / ".cursor"), "approved": False}]


# ---------- model gateway ----------

@pytest.mark.parametrize("returned,verdict", [
    ("cloud/a-1", "match"), ("a-1", "match"), ("Cloud/A-1", "match"), ("router/cloud/a-1", "match"),
    ("a-2", "mismatch"), ("other/a-1", "mismatch"), ("cloud/b-1", "mismatch"), ("xa-1", "mismatch"), ("a-1-mini", "mismatch"),
    (None, "unverifiable"), ("", "unverifiable"), (" ", "unverifiable"), (7, "unverifiable"), (["cloud/a-1"], "unverifiable")])
def test_gateway_compares_the_version_that_the_provider_returns(gw, returned, verdict):
    gw.state["returns"] = returned
    assert gw().status_code == 200
    events = Audit().read()
    call, other = events[-1], [e for e in events if e["event"] == "model_version_mismatch"]
    assert (call["event"], call["model"], call["version_check"]) == ("model_call", "cloud/a-1", verdict)
    assert call["model_returned"] == (returned if verdict != "unverifiable" else "")
    assert [(e["model"], e["model_returned"], e["id"]) for e in other] == ([("cloud/a-1", returned, call["id"])] if verdict == "mismatch" else [])
    alerts = [a for a in event_detection.run() if a["rule"] == "UC-10"]  # cloud/b-1 is registered too, and it is still not what was asked for
    assert [a["group"] for a in alerts] == (["cloud/a-1"] if verdict == "mismatch" else [])


def _messages(gw, body=None, key=None, bearer=None, path="/v1/messages", **kw):
    headers = {"authorization": f"Bearer {bearer}"} if bearer else {"x-api-key": key or gw.token}
    body = body or {"model": "general", "max_tokens": 100, "messages": [{"role": "user", "content": "hi"}]}
    return gw.client.post(path, headers=headers | {"anthropic-version": "2023-06-01"}, json=body | kw)


def test_anthropic_refusals_are_logged(gw):
    img = {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "iVBOR"}}
    cases = [({"model": "general", "messages": [{"role": "user", "content": "hi"}]}, 400),                      # no max_tokens
             ({"model": "general", "max_tokens": 9, "messages": [{"role": "user", "content": [img]}]}, 400),     # images not allowed
             ({"model": "general", "max_tokens": 9, "messages": [{"role": "user", "content": [{"type": "document", "source": {}}, {"type": "text", "text": "总结"}]}]}, 400),
             ({"model": "general", "max_tokens": 9, "messages": [{"role": "user", "content": [
                 {"type": "tool_result", "tool_use_id": "t", "content": [img]}]}]}, 400),                         # image hidden in a tool result
             ({"model": "cloud/a-1", "max_tokens": 9, "messages": [{"role": "user", "content": "hi"}]}, 403)]
    n = len(gw.calls)
    for body, status in cases:
        r = _messages(gw, body)
        assert r.status_code == status and r.json()["error"]["type"] == {400: "invalid_request_error", 403: "permission_error"}[status], body
    assert len(gw.calls) == n
    denied = [e for e in Audit().read() if e["event"] == "model_call" and e["decision"] == "deny"]
    assert len(denied) == len(cases) and all(e["agent"] == "qa" and e["protocol"] == "anthropic" for e in denied)
    gw.cfg.callers["qa"]["images"] = True
    assert _messages(gw, {"model": "general", "max_tokens": 9, "messages": [{"role": "user", "content": [img]}]}).status_code == 200
    assert gw.calls[-1][0]["messages"][0]["content"][0]["image_url"]["url"].startswith("data:image/png;base64,")
    call_gateway.State().kill("qa", "incident")
    assert _messages(gw).json()["error"]["type"] == "permission_error"


def test_gateway_fallback_kill_registration(gw):
    gw.state["fail"] = {"cloud/a-1"}
    assert gw().status_code == 200 and gw.calls[-1][0]["model"] == "cloud/b-1"
    asset_intake.change("cloud/b-1", version="2")  # a changed model needs a new review
    assert gw().status_code == 200 and gw.calls[-1][0]["model"] == "local/c-1"
    call_gateway.State().kill("qa", "incident")
    assert gw().status_code == 403
