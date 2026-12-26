"""An alert leaves this computer through the outlet: once, also after the receiver was away, without a name, and it is closed there when it is closed here."""
import json
import sys
import time
import types
from argparse import ArgumentParser

import pytest
import yaml

from incident_response import event_detection
from inspection_runtime import result_outlet
from inspection_runtime.state_store import db

RULES = [{"id": "UC-06", "title": "测试告警", "severity": "high", "type": "match", "where": {"event": "x"}, "group": ["user"]}]


@pytest.fixture
def broker(monkeypatch):
    """A stand-in for Kafka that can be away. No real Kafka was used."""
    b = types.SimpleNamespace(up=True, got=[], now=time.time())

    class Producer:
        def __init__(self, config):
            self.waiting = []

        def produce(self, topic, value, key, on_delivery):
            self.waiting.append((key, value, on_delivery))

        def flush(self, timeout):
            if not b.up:
                return len(self.waiting)
            for key, value, done in self.waiting:
                b.got.append((key.decode(), json.loads(value)))
                done(None, None)
            return 0
    monkeypatch.setitem(sys.modules, "confluent_kafka", types.SimpleNamespace(Producer=Producer))
    monkeypatch.setattr(result_outlet, "_resolved", lambda *a: ["203.0.113.1"])
    monkeypatch.setattr(result_outlet.time, "time", lambda: b.now)
    return b


@pytest.fixture
def outlet(tmp_path, monkeypatch, broker):
    p = tmp_path / "outlet.yaml"
    p.write_text(yaml.safe_dump({"kafka": {"topic": "t", "config": {"bootstrap.servers": "kafka.example.com:9093"}}}))
    monkeypatch.setenv("RESULT_OUTLET", str(p))
    return p


@pytest.fixture
def detect(tmp_path, capsys):
    r = tmp_path / "rules.yaml"
    r.write_text(yaml.safe_dump(RULES, allow_unicode=True))

    p = ArgumentParser()
    event_detection.arguments(p)
    a = p.parse_args(["run", "--rules", str(r)])

    def run():
        code = a.fn(a)
        capsys.readouterr()
        return code
    return run


def happened(user):
    event_detection.emit("x", "test", user=user, note="what the person wrote")


def test_an_alert_is_sent_once_and_without_the_person(outlet, broker, detect):
    happened("zhangsan")
    assert detect() == 1 and detect() == 0
    (_, e), = broker.got
    f, = e["findings"]
    aid = event_detection.alerts()[0]["id"]
    assert (e["tool"], e["object"], f["rule"], f["severity"], f["file"]) == ("incident-response", "alerts", "UC-06", "HIGH", aid)
    assert not any(x in json.dumps(e, ensure_ascii=False) for x in ("zhangsan", "what the person wrote"))


def test_what_is_closed_here_is_closed_there(outlet, broker, detect):
    happened("a"), happened("b")
    detect()
    first = broker.got[0][1]["findings"]
    event_detection.auto_close(event_detection.alerts()[0]["id"], "无害")
    detect(), detect()
    assert len(broker.got) == 2 and len(broker.got[1][1]["findings"]) == 1
    assert broker.got[1][1]["closed"] == [x["id"] for x in first if x not in broker.got[1][1]["findings"]]


def test_ten_minutes_without_kafka_lose_nothing_and_repeat_nothing(outlet, broker, detect):
    broker.up = False
    for i in range(10):
        happened(f"p{i}")
        detect()
        broker.now += 60
    assert broker.got == []
    broker.up = True
    broker.now += 3600
    result_outlet.catch_up()
    keys = [k for k, _ in broker.got]
    seen = [f["id"] for _, e in broker.got for f in e["findings"]]
    assert len(keys) == len(set(keys)) == 10 and len(set(seen)) == 10
    result_outlet.catch_up()
    assert len(broker.got) == 10


def test_a_broken_outlet_is_made_up_for_later(outlet, broker, detect):
    good = outlet.read_text()
    outlet.write_text("nothing: 1\n")
    happened("a")
    assert detect() == 1 and broker.got == []
    outlet.write_text(good)
    assert detect() == 0 and len(broker.got) == 1


def test_without_an_outlet_nothing_is_kept(monkeypatch, detect):
    monkeypatch.delenv("RESULT_OUTLET", raising=False)
    happened("a")
    detect()
    with db(result_outlet.SCHEMA) as c:
        assert c.execute("SELECT count(*) FROM result_outbox").fetchone()[0] == 0
