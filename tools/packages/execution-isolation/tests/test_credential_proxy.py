"""K15 credential proxy without the tools around it: the rules, the limits, the mask of the secret, and the watch of the configuration."""
import asyncio
import base64
import contextlib
import json
import signal
import sqlite3
import subprocess
import sys

import pytest
import yaml

from execution_isolation import credential_proxy
from execution_isolation.credential_proxy import Limits, Refused, charge
from tool_testing.https_service import SECRET
from tool_testing.places import TOOLS


# ---------- the secret in answers ----------

@pytest.mark.parametrize("cut", range(1, 40, 3))
@pytest.mark.parametrize("encode", [lambda b: b, base64.b64encode, lambda b: base64.b64encode(b"ab" + b + b"cd"), lambda b: b.hex().encode(),
                                    lambda b: json.dumps(b.decode()).replace("/", "\\/").encode(), lambda b: b.replace(b"/", b"%2f").replace(b"+", b"%2b")])
def test_mask_finds_the_usual_encodings_at_any_cut(cut, encode):
    m, data = credential_proxy.Mask(SECRET, "Bearer " + SECRET), b"--" + encode(SECRET.encode()) + b"--"
    out = m.feed(data[:cut]) + m.feed(data[cut:]) + m.feed(b"", end=True)
    assert m.hits and len(out) == len(data) and out.count(b"*") >= len(SECRET) - 2 and out.startswith(b"--") and out.endswith(b"--")


def test_the_delay_of_an_answer_does_not_confirm_a_guess():
    right, wrong = (credential_proxy.Mask(SECRET, SECRET).feed(b"." * 500 + guess) for guess in (SECRET[:6].encode(), b"wrong!"))
    assert len(right) == len(wrong)


# ---------- configuration ----------

GOOD = {"upstream": "https://api.example.com", "secret": "vault://a/b", "agents": {"coder": [{"methods": ["GET"], "path": "/x"}]}}


@pytest.mark.parametrize("change", [
    {"upstream": "http://api.example.com"}, {"upstream": "https://10.0.0.1"}, {"upstream": "https://api.example.com/v1"}, {"upstream": "https://u:p@api.example.com"}, {"upstream": "https://localhost"},
    {"secret": SECRET}, {"secret": ""}, {"extra": 1}, {"agents": {}}, {"agents": {"coder": []}}, {"private": "yes"}, {"timeout": 0}, {"max_up_mb": True},
    {"auth": {"type": "query"}}, {"auth": {"type": "basic", "user": "a:b"}}, {"auth": {"type": "header", "name": "Host"}}, {"auth": {"type": "header", "name": "X\r\nY"}},
    {"auth": {"type": "header", "name": "X-Key", "prefix": "a\r\nb"}}, {"auth": {"type": "bearer", "name": "x"}},
    *({"forward_headers": [h]} for h in ("Authorization", "Cookie", "Host", "X-Forwarded-For", "X-HTTP-Method-Override", "Transfer-Encoding", "Range", "a b")),
    *({"agents": {"coder": [r]}} for r in ({"methods": ["GET"]}, {"path": "/x"}, {"methods": "GET", "path": "/x"}, {"methods": ["CONNECT"], "path": "/x"}, {"methods": ["get"], "path": "/x"},
                                           {"methods": ["GET"], "path": "/**"}, {"methods": ["GET"], "path": "/*"}, {"methods": ["GET"], "path": "/x*"}, {"methods": ["GET"], "path": "/a/**/b"}, {"methods": ["GET"], "path": "/a/../b"},
                                           {"methods": ["GET"], "path": "x"}, {"methods": ["GET"], "path": "/a//b"}, {"methods": ["GET"], "path": "/a%2fb"}, {"methods": ["GET"], "path": "/x", "query": ["a"]},
                                           {"git": "/acme/*"}, {"git": "/acme/shop.git", "access": "admin"}, {"git": "/a.git", "methods": ["GET"]}, "GET /x"))])
def test_a_bad_configuration_is_refused(tmp_path, change):
    f = tmp_path / "c.yaml"
    f.write_text(yaml.safe_dump({"services": {"api": GOOD}}))
    assert credential_proxy.load(f)["api"].netloc == "api.example.com"
    f.write_text(yaml.safe_dump({"services": {"api": GOOD | change}}))
    with pytest.raises((ValueError, OSError)):
        credential_proxy.load(f)


def test_the_example_loads():
    assert set(credential_proxy.load(TOOLS / "examples/credential-proxy.yaml")) == {"github-git", "github-api"}


# ---------- limits ----------

def test_no_minute_holds_more_than_the_limit(monkeypatch):
    """Wherever the 60 seconds begin: also when an agent waits for the change of a minute."""
    clock, sent = [1_800_000_055.0], []
    monkeypatch.setattr(credential_proxy.time, "time", lambda: clock[0])
    for _ in range(3000):
        try:
            charge("a", "s", 1, 0, Limits(per_minute=10))
            sent.append(clock[0])
        except Refused:
            pass
        clock[0] += 0.1
    assert max(sum(t <= x < t + 60 for x in sent) for t in sent) == 10 and len(sent) >= 40


def test_processes_share_one_count():
    code = """
from execution_isolation.credential_proxy import charge, Limits, Refused
n = 0
for _ in range(60):
    try: charge('a', 's', 1, 1000, Limits(100, 0.05)); n += 1
    except Refused as e: assert e.status == 429
print(n)"""
    ps = [subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True) for _ in range(4)]
    assert sum(int(p.communicate(timeout=60)[0]) for p in ps) == 50  # the upload limit comes first


def test_a_count_that_cannot_be_written_refuses(monkeypatch):
    @contextlib.contextmanager
    def broken(*a, **k):
        raise sqlite3.OperationalError("x")
        yield
    monkeypatch.setattr(credential_proxy, "db", broken)
    with pytest.raises(Refused) as e:
        charge("a", "s", 1, 0, Limits())
    assert e.value.status == 503


@pytest.mark.parametrize("change", [{"limits": 5}, {"limits": {"per_minute": 0}}, {"limits": {"per_minute": 1.5}}, {"limits": {"per_minute": True}}, {"limits": {"up_mb_hour": -1}}, {"limits": {"up_mb_hour": float("nan")}},
                                    {"limits": {"x": 1}}, {"limits": {"agents": {"stranger": {"per_minute": 1}}}}, {"limits": {"agents": {"coder": {"agents": {}}}}}, {"limits": {"agents": [1]}},
                                    {"via": "https://p:1"}, {"via": "http://p"}, {"via": "http://u:p@p:1"}, {"via": "http://p:1/x"}, {"via": "p:1"}, {"via": 1}, {"via": "http://p:1?x"}, {"via": "http://p:1\r\nX: 1"},
                                    {"via": "http://p:99999"}])
def test_a_bad_limit_or_company_proxy_is_refused(tmp_path, change):
    f = tmp_path / "c.yaml"
    f.write_text(yaml.safe_dump({"services": {"api": GOOD | {"via": "http://proxy.corp:3128", "limits": {"per_minute": 5, "agents": {"coder": {"up_mb_hour": 1}}}}}}))
    s = credential_proxy.load(f)["api"]
    assert s.via == "http://proxy.corp:3128" and s.agent_limits["coder"] == Limits(5, 1)
    f.write_text(yaml.safe_dump({"services": {"api": GOOD | change}}))
    with pytest.raises(ValueError):
        credential_proxy.load(f)
    f.write_text("services: {a: [\n")
    with pytest.raises(ValueError, match="YAML"):
        credential_proxy.load(f)


def test_an_error_under_the_reload_does_not_end_the_watch(monkeypatch, tmp_path):
    """Otherwise an agent that is removed later would keep its access."""
    monkeypatch.setattr(credential_proxy, "RELOAD_POLL", 0.02)
    calls = []

    class Broken:
        services = {}

        async def reload(self, path):
            calls.append(1)
            raise OSError("disk full")

    async def go():
        f = tmp_path / "x"
        task = asyncio.create_task(credential_proxy.follow(Broken(), f, credential_proxy._stamp(f)))
        for i in range(2):
            f.write_text("x" * (i + 1))
            await asyncio.sleep(0.3)
        task.cancel()
    old = signal.getsignal(signal.SIGHUP)
    asyncio.run(go())
    signal.signal(signal.SIGHUP, old)
    assert len(calls) == 2


def test_via_for_all_services_and_direct_for_one(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text(yaml.safe_dump({"via": "http://proxy.corp:3128", "services": {"a": GOOD, "b": GOOD | {"via": ""}}}))
    s = credential_proxy.load(f)
    assert (s["a"].via, s["b"].via) == ("http://proxy.corp:3128", "")


def test_a_missing_certificate_file_is_named(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text(yaml.safe_dump({"services": {"api": GOOD | {"ca_file": "gone.pem"}}}))
    with pytest.raises(ValueError, match="gone.pem"):
        credential_proxy.load(f)


def test_a_file_that_others_can_change_is_not_used_to_serve(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text(yaml.safe_dump({"services": {"api": GOOD}}))
    f.chmod(0o644)
    assert set(credential_proxy.read(f)) == {"api"}
    f.chmod(0o664)
    with pytest.raises(ValueError, match="chmod go-w"):
        credential_proxy.read(f)


@pytest.mark.parametrize("missing", ["credential_management", "nonhuman_identity"])
def test_a_missing_tool_is_named_at_the_start_and_not_to_the_first_agent(tmp_path, monkeypatch, missing):
    from inspection_runtime.tool_links import MissingTool
    (tmp_path / "c.yaml").write_text(yaml.safe_dump({"services": {"api": GOOD}}))
    real = __import__

    def without(name, *a, **k):
        if name == missing:
            raise ModuleNotFoundError(f"No module named {name!r}", name=name)
        if name in ("credential_management", "nonhuman_identity"):  # this test also runs where neither is installed
            return type("tool", (), {"api": None})
        return real(name, *a, **k)
    monkeypatch.setattr("builtins.__import__", without)
    with pytest.raises(MissingTool, match=missing.replace("_", "-")):
        credential_proxy.App(credential_proxy.load(tmp_path / "c.yaml"))
