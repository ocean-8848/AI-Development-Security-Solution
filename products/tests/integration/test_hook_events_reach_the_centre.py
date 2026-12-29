"""What the hook sees on the computer of a developer is a detection at the centre: the hook hands its events to the result outlet, a receiver keeps them, and the centre imports the file.
The receiver runs on this computer. No real system was connected."""
import hmac
import io
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import yaml

from coding_agent_hooks import client_events
from incident_response import event_detection
from inspection_runtime import result_outlet
from inspection_runtime.state_store import Audit, db
from tool_testing.commands import start

SECRET = "a-secret-of-the-test"


@pytest.fixture
def receiver():
    got = type("Got", (), {"bodies": [], "answer": 200})()

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            body, h = self.rfile.read(int(self.headers["content-length"])), self.headers
            assert hmac.compare_digest(h["webhook-signature"], result_outlet.signature(SECRET, h["webhook-id"], h["webhook-timestamp"], body))
            if got.answer == 200:
                got.bodies.append(body.decode())
            self.send_response(got.answer), self.send_header("content-length", "0"), self.end_headers()

        def log_message(self, *a):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    got.port = server.server_port
    yield got
    server.shutdown(), server.server_close()


@pytest.fixture
def laptop(tmp_path, monkeypatch, receiver):
    """The computer of a developer with the outlet that the managed settings name."""
    (cfg := tmp_path / "outlet.yaml").write_text(yaml.safe_dump({"webhook": {"url": f"http://127.0.0.1:{receiver.port}/hook", "secret_env": "RESULT_OUTLET_SECRET"}, "internal_hosts": ["127.0.0.1"]}))
    monkeypatch.setenv("RESULT_OUTLET", str(cfg)), monkeypatch.setenv("RESULT_OUTLET_SECRET", SECRET), monkeypatch.setenv("ADSS_HOME", str(tmp_path / "laptop"))
    (tmp_path / "work").mkdir()
    return tmp_path / "work"


def hook(monkeypatch, capsys, name="PreToolUse", command="", cwd="/tmp"):
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"hook_event_name": name, "tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(cwd), "session_id": "s1"})))
    code = client_events.main("claude", "off")
    return code, capsys.readouterr()


def centre(monkeypatch, tmp_path, bodies):
    monkeypatch.setenv("ADSS_HOME", str(tmp_path / "centre")), monkeypatch.delenv("RESULT_OUTLET")
    (f := tmp_path / "received.jsonl").write_text("\n".join(bodies) + "\n")
    return f


def number():
    return next(e["id"] for e in Audit().read() if e["event"] == "hook_decision")


def names(receiver):
    return [e["event"] for b in receiver.bodies for e in json.loads(b)["events"]]


def test_a_dispute_on_a_laptop_is_an_alert_at_the_centre(monkeypatch, capsys, tmp_path, laptop, receiver):
    hook(monkeypatch, capsys, command="echo x >> .gitlab-ci.yml", cwd=laptop)
    assert start("coding-agent-hooks", "--dispute", number(), "--note", "只加了缓存 password=hunter2hunter2") == 0
    assert "已经送到公司的系统" in capsys.readouterr().out
    assert names(receiver) == ["hook_decision", "hook_disputed"] and "hunter2" not in "".join(receiver.bodies)
    f = centre(monkeypatch, tmp_path, receiver.bodies)
    assert start("incident-response", "detection", "ingest", str(f)) == 0
    assert "导入 1 条" in (out := capsys.readouterr().out) and "没有规则读取的事件 1 条" in out, "the decision is read by no rule, and that is said"
    (e,) = [e for e in Audit().read() if e["event"] == "hook_disputed"]
    assert e["component"] == "external" and "只加了缓存" in e["note"] and e["device"]
    assert [a["rule"] for a in event_detection.run()] == ["UC-42"]
    # The receiver got it twice, or somebody imports the file again
    assert start("incident-response", "detection", "ingest", str(f)) == 0 and "导入 0 条" in (out := capsys.readouterr().out) and "已经导入过 1 条" in out
    assert len([e for e in Audit().read() if e["event"] == "hook_disputed"]) == 1 and event_detection.run() == []


def test_actions_without_a_target_reach_the_centre_too(monkeypatch, capsys, tmp_path, laptop, receiver):
    for i in range(3):
        hook(monkeypatch, capsys, command=f'git push "$REMOTE{i}" main', cwd=laptop)
    hook(monkeypatch, capsys, "Stop", cwd=laptop)
    assert names(receiver).count("tool_action") == 3
    f = centre(monkeypatch, tmp_path, receiver.bodies)
    start("incident-response", "detection", "ingest", str(f))
    assert [a["rule"] for a in event_detection.run()] == ["UC-41"]


def test_a_decision_does_not_wait_for_the_receiver(monkeypatch, capsys, laptop, receiver):
    """A client that gives up on a slow hook goes on without it."""
    monkeypatch.setattr(result_outlet, "send", lambda *a: pytest.fail("sent while the client waits"))
    code, out = hook(monkeypatch, capsys, command="rm -rf ~/.adss", cwd=laptop)
    assert code == 0 and json.loads(out.out)["hookSpecificOutput"]["permissionDecision"] == "deny" and not receiver.bodies


def test_a_fault_is_handed_over_and_a_receiver_that_is_away_changes_nothing(monkeypatch, capsys, laptop, receiver):
    receiver.answer = 503
    monkeypatch.setattr(client_events, "decide", lambda *a: (_ for _ in ()).throw(RuntimeError("no such table")))
    assert hook(monkeypatch, capsys, command="ls", cwd=laptop)[0] == 2
    assert hook(monkeypatch, capsys, "Stop", cwd=laptop)[0] == 0 and not receiver.bodies
    assert start("coding-agent-hooks", "--status") == 0 and "等待\t1" in capsys.readouterr().out
    receiver.answer = 200
    with db() as c:
        c.execute("UPDATE result_outbox SET due=0")
    hook(monkeypatch, capsys, "Stop", cwd=laptop)
    assert names(receiver) == ["hook_fault"]


def test_without_an_outlet_the_tool_says_that_nobody_sees_it(monkeypatch, capsys, tmp_path):
    monkeypatch.delenv("RESULT_OUTLET", raising=False)
    hook(monkeypatch, capsys, command="echo x >> .gitlab-ci.yml", cwd=tmp_path)
    assert start("coding-agent-hooks", "--dispute", number(), "--note", "x") == 0
    assert "只在本机" in (out := capsys.readouterr().out) and "安全团队看不到" in out
    assert start("coding-agent-hooks", "--status") == 1 and "这些事件只在本机" in (out := capsys.readouterr().out) and "result_outlet" in out


def test_an_event_of_our_own_tools_comes_only_in_an_envelope_and_only_for_its_rule(tmp_path):
    line = {"event": "hook_disputed", "id": "HK-1", "about": "x"}
    with pytest.raises(ValueError, match="不能导入"):
        event_detection.ingest(json.dumps(line))
    env = lambda *e, id="E-1": json.dumps(result_outlet.envelope(id, "coding-agent-hooks", "x", "review", [], events=list(e)))
    forged = [{"event": x, "component": "gate", "agent": "a"} for x in ("human_approval", "decision", "egress", "alert_closed", "canary_used")]
    assert event_detection.ingest(env(*forged)) == 0 and not [e for e in Audit().read() if e["component"] != "outlet"]
    assert event_detection.ingest(env({**line, "component": "hook", "time": "2020-01-01T00:00:00+00:00"}, id="E-2")) == 1
    (e,) = [e for e in Audit().read() if e["event"] == "hook_disputed"]
    assert e["component"] == "external" and e["time"] > "2026"
    for bad in ({"id": 1, "events": []}, {"id": "x", "events": "y"}, {"id": "x", "events": [1]}):
        with pytest.raises(ValueError, match="第 1 行"):
            event_detection.ingest(json.dumps({"envelope_version": 1, **bad}))
