"""K08 guard service: it needs a token and a local host name. Each attack here used to work. The normal use beside it must still pass."""

import pytest
from starlette.testclient import TestClient

from content_protection import content_guard
from inspection_runtime.state_store import Audit


TOKEN = "g" * 24


# ---------- K08 guard: HTML5 comments, srcdoc, unclosed quotes, CSS; the HTTP service ----------

def test_guard_service_needs_a_token_and_a_local_host():
    with pytest.raises(ValueError):
        content_guard.app("short")
    c = TestClient(content_guard.app(TOKEN, port=8790), base_url="http://127.0.0.1:8790")
    assert c.post("/v1/check", json={"text": "hi"}).status_code == 401
    assert c.post("/v1/check", json={"text": "hi"}, headers={"Authorization": "Bearer " + "x" * 24}).status_code == 401
    assert c.post("/v1/check", json={"text": "hi"}, headers={"Authorization": "Bearer " + TOKEN, "Host": "evil.example:8790"}).status_code == 421
    ok = c.post("/v1/check", json={"text": "hi"}, headers={"Authorization": "Bearer " + TOKEN})
    assert ok.status_code == 200 and ok.json()["action"] == "allow"
    assert any(e["event"] == "guard_auth_failed" for e in Audit().read())


def test_guard_service_token_from_environment(monkeypatch):
    monkeypatch.setenv("ADSS_GUARD_TOKEN", TOKEN)
    assert content_guard.service_token("ADSS_GUARD_TOKEN") == TOKEN
    monkeypatch.setenv("ADSS_GUARD_TOKEN", "short")
    with pytest.raises(ValueError):
        content_guard.service_token("ADSS_GUARD_TOKEN")
