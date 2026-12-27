"""K34 from the files of the decoy to the events: which contact counts how much, how many events there can be, and what a decoy that was taken over can not do."""
import http.server
import json
import os
import re
import threading
import time
from datetime import timedelta

import pytest
import yaml

from inspection_runtime.data_types import home
from inspection_runtime.state_store import Audit, db, now_iso, today
from intrusion_decoys import contact_alerts, contact_events, decoy_credentials, decoy_probe, session_report
from tool_testing.commands import start
from tool_testing.people import somebody
from tool_testing.scenes.intrusion_decoys import Scene, config


@pytest.fixture
def make(tmp_path):
    """At noon of today: the hours and days of a test do not depend on when it runs."""
    noon = time.time() // 86400 * 86400 + 43200
    return lambda folder="s", **settings: Scene(tmp_path / folder, noon, **settings)


def placed(decoy="paper-room") -> dict:
    return decoy_credentials.issue("gateway-key", prefix="ppr_", host="gw.firm.test", where="wiki:运维", purpose="x", owner=somebody(), days=90, decoy=decoy)


short = lambda found: sorted((x["step"], x["level"], x["visitor"]) for x in found)
events = lambda: [e for e in Audit().read() if e["event"] == "decoy_contact"]


# ---------- what counts how much ----------

def test_the_steps_on_an_internal_decoy(make):
    r, s = placed(), make()
    s.ask(), s.ask(s.pages.notes), s.ask("/", key=s.key, source="10.1.2.4"), s.ask("/", key=r["value"], source="10.1.2.5")
    found, wrong = s.collect()
    assert not wrong and short(found) == [("followed", "high", "10.1.2.3"), ("inner", "high", "10.1.2.4"), ("placed", "critical", ""), *(("touched", "medium", f"10.1.2.{i}") for i in (3, 4, 5))]
    e = next(e for e in events() if e["step"] == "placed")
    assert (e["component"], e["decoy"], e["credential"], e["source"], e["source_reported_by"], e["where"], e["known"], e["count"], e["day"]) == ("decoys", "paper-room", r["id"], "10.1.2.5", "decoy", "wiki:运维", False, 1, today().isoformat())
    assert set(e) - {"time", "prev", "event", "component"} == {"event_id", "decoy", "credential", "step", "visitor", "day", "level", "source", "source_reported_by", "where", "known", "count", "first_seen", "last_seen"}


def test_the_steps_on_a_public_decoy(make):
    r, s = placed(), make(view="public")
    s.ask(), s.ask(s.pages.notes)
    assert s.collect()[0] == [], "only in the report"
    s.ask("/", key=s.key), s.ask("/", key=r["value"])
    assert short(s.collect()[0]) == [("inner", "medium", ""), ("placed", "critical", "")]


def test_a_flood_gives_a_bounded_number_of_alerts(make):
    s = make("public", view="public")
    for i in range(500):
        s.ask(s.pages.inner, key=s.key, source=f"10.2.{i // 250}.{i % 250}", pause=0.1)
    assert short(s.collect()[0]) == [("inner", "medium", "")]
    s = make("internal", name="other-room")
    for hour in range(2):
        for i in range(250):
            s.ask(source=f"10.{hour}.2.{i}", pause=0.1)
        found = s.collect()[0]
        assert len(found) == (0 if hour else 21) and (hour or [x["visitor"] for x in found].count("其他来源") == 1)
        s.now += 3600


def test_the_most_that_one_day_can_give(make):
    s = make()
    for i in range(1000):
        s.ask(s.pages.inner, key=s.key, source=f"10.2.{i // 250}.{i % 250}", pause=0.01)
    s.decoy.counts.write(s.now)
    d = s.state()
    (s.events / "state.json").write_text(json.dumps(d | {"extra": 1, "last_probe": 0}))
    found = contact_alerts.collect(s.site, s.events, s.now)[0]
    assert len(found) == 66 == len(contact_alerts.LEVELS) * 21 - 21 + 3


def test_a_known_scanner_ends_with_its_date(make):
    r = placed()
    s = make(known=[("10.20.3.0/28", 1)])
    s.ask(source="10.20.3.4"), s.ask(s.pages.notes, source="10.20.3.4")
    assert s.collect()[0] == [] and "已登记的来源 10.20.3.4（夜间扫描）" in session_report.of_day("paper-room", today().isoformat())
    s.ask("/", key=s.key, source="10.20.3.4"), s.ask("/", key=r["value"], source="10.20.3.4")
    found = s.collect()[0]
    assert short(found) == [("inner", "medium", "10.20.3.4"), ("placed", "critical", "")] and all(x["known"] for x in found)
    for _ in range(2):
        s.now += 86400
        s.ask(source="10.20.3.4")
        found = [x for x in s.collect()[0] if x["step"] == "touched"]
    assert short(found) == [("touched", "medium", "10.20.3.4")], "the day after its last day"


def test_twenty_known_scanners_do_not_hide_somebody_else(make):
    s = make(known=[("10.20.3.0/24", 9)])
    for i in range(20):
        s.ask("/", key=s.key, source=f"10.20.3.{i}")
    s.collect()
    s.now += 3600
    s.ask("/", key=s.key, source="10.20.3.99"), s.ask("/", key=s.key, source="10.9.9.9")
    (x,) = [x for x in s.collect()[0] if x["step"] == "inner"]
    assert (x["level"], x["visitor"], x["count"]) == ("high", "其他来源", 1), "the scanner is not counted there"


def test_a_full_decoy_still_reports_a_first_contact(make, monkeypatch):
    """Rate, bytes, sessions, details and delays are used up, and then somebody new uses a credential from elsewhere."""
    from intrusion_decoys import decoy_service
    monkeypatch.setattr(decoy_service, "DAY_BYTES", 5000), monkeypatch.setattr(decoy_service, "DETAIL_BYTES", 500), monkeypatch.setattr(decoy_service, "SESSIONS", 60)
    r, s = placed(), make()
    for i in range(300):
        s.ask(s.pages.list, key=s.key, source=f"10.5.{i // 250}.{i % 250}", pause=0.02)
    s.decoy.waiting = decoy_service.WAITING
    s.decoy.tick(everything=True)
    for i in range(300):
        s.ask(source=f"10.6.{i // 250}.{i % 250}", pause=0.02)
    s.decoy.counts.limit("connections", s.now)
    s.ask("/", key=r["value"], source="203.0.113.9", pause=0)
    found = s.collect()[0]
    x = next(x for x in found if x["step"] == "placed")
    assert x["level"] == "critical" and x["source"] in ("203.0.113.9", "") and x["count"] == 1
    assert [x["where"] for x in found if x["step"] == "limited"] == ["connections、detail、egress、rate、sessions"]


def test_a_clock_that_steps_back_hides_nobody(make):
    """A correction of some seconds, at noon, so that it is the same hour."""
    r, s = placed(), make()
    s.now += 60
    s.ask("/", key=r["value"])
    s.jump = -4
    s.ask("/", key=r["value"])
    for _ in range(4):
        s.ask(pause=0)
    s.decoy.tick(everything=True)
    s.jump = 0
    found, wrong = s.collect()
    assert not wrong and [x["level"] for x in found if x["step"] == "placed"] == ["critical"]


@pytest.mark.parametrize("step", [-4, -60])
def test_a_step_back_over_a_full_hour_or_a_day_hides_nobody(make, step):
    """What was counted lies some seconds ahead of the clock then, and is not old."""
    r, s = placed(), make()
    s.now += 43200
    s.ask("/", key=r["value"])
    for _ in range(4):
        s.ask(source="10.1.2.4", pause=0)
    s.decoy.tick()
    s.jump = step
    s.now += 1
    found, wrong = s.collect()
    assert not wrong and [x["level"] for x in found if x["step"] == "placed"] == ["critical"] and [x["where"] for x in found if x["step"] == "limited"] == ["rate"]


def test_a_limit_that_is_reached_again_after_a_step_back_is_valid(make):
    s = make()
    s.now += 60
    for jump in (0, -4):
        s.jump = jump
        for _ in range(4):
            s.ask(pause=0)
        s.now += 1
    s.jump = 0
    found, wrong = s.collect()
    assert not wrong and [x["where"] for x in found if x["step"] == "limited"] == ["rate"]


def test_an_hour_that_the_decoy_keeps_after_a_jump_is_not_invalid(make):
    """The clock jumps just before the hour would go, and then nothing is deleted for an hour."""
    s = make()
    s.ask()
    s.now += 48 * 3600 - 30
    s.collect()
    s.jump = 90
    s.collect()
    s.now += 3590
    found, wrong = s.collect()
    assert len(s.state()["hours"]) == 1 and not wrong


# ---------- does it still work ----------

def test_a_decoy_that_no_longer_counts_is_reported(make):
    """The process lives and writes its file, but no request arrives any more."""
    s = make()
    assert s.collect()[0] == []
    s.now += 899
    assert s.collect(probed=False)[0] == []
    s.now += 2
    (x,), _ = s.collect(probed=False)
    assert (x["step"], x["level"], x["where"]) == ("silent", "medium", "超过 15 分钟没有收到验证请求")
    s.now += 86400
    s.collect()
    assert contact_alerts.collect(s.site, s.events, s.now + 599)[0] == []
    (x,), _ = contact_alerts.collect(s.site, s.events, s.now + 601)
    assert "10 分钟没有更新" in x["where"]


def test_a_decoy_without_a_file_is_silent_and_a_folder_that_is_not_there_is_no_result(make, tmp_path, capsys):
    s = make()
    assert start("intrusion-decoys", "collect", s.file, s.events) == 1 and "没有 state.json" in capsys.readouterr().out
    assert start("intrusion-decoys", "collect", s.file, s.events) == 0
    assert start("intrusion-decoys", "collect", s.file, tmp_path / "gone") == 3


def test_a_probe_and_then_collect_is_no_silence(make):
    s = make()
    s.decoy.tick()
    s.ask(s.bundle["probe"]), s.decoy.tick()
    assert contact_alerts.collect(s.site, s.events, s.now) == ([], [])


def test_the_day_after_a_limit_is_a_new_event(make):
    s = make()
    for _ in range(3):
        for _ in range(4):
            s.ask(pause=0)
        s.collect()
        s.now += 86400
    assert [e["day"] for e in events() if e["step"] == "limited"] == [(today() + timedelta(days=i)).isoformat() for i in range(3)]


# ---------- once and only once ----------

def test_a_quiet_period_and_a_crash(make, monkeypatch, capsys):
    s = make()
    s.now = time.time()
    s.collect()
    assert start("intrusion-decoys", "collect", s.file, s.events) == 0 and events() == []
    s.ask(s.pages.notes, source="10.1.2.9"), s.decoy.tick()
    real = contact_events.emit

    def stops(*a, **k):
        real(*a, **k)
        raise KeyboardInterrupt
    monkeypatch.setattr(contact_events, "emit", stops)
    with pytest.raises(KeyboardInterrupt):
        contact_alerts.collect(s.site, s.events)
    monkeypatch.setattr(contact_events, "emit", real)
    assert len(events()) == 1
    with db(contact_events.SCHEMA) as c:
        assert not c.execute("SELECT 1 FROM decoy_contacts").fetchone()
    assert start("intrusion-decoys", "collect", s.file, s.events) == 1 and len(events()) == 2 == len({e["event_id"] for e in events()})
    assert start("intrusion-decoys", "collect", s.file, s.events) == 0 and len(events()) == 2 and "0 个新事件" in capsys.readouterr().out


# ---------- a decoy that was taken over ----------

MARK = "evil-mark"


def written(s) -> dict:
    s.ask()
    s.decoy.counts.write(s.now)
    s.ask(s.bundle["probe"], pause=0)
    s.decoy.counts.dirty = True
    s.decoy.counts.write(s.now)
    return s.state()


def hour(d) -> dict:
    return next(iter(d["hours"].values()))


def change(d, how):
    one = hour(d)["touched"]
    how(d, one, one["sources"]["10.1.2.3"])
    return d


HOSTILE = {
    "a field": lambda d, one, src: d.update({MARK: 1}), "a step": lambda d, one, src: hour(d).update({MARK: one}), "the step of the register": lambda d, one, src: hour(d).update({"used": one, "silent": one}),
    "a credential": lambda d, one, src: hour(d).update({"placed:DC-ffffffff": one}), "a level": lambda d, one, src: hour(d).update({"followed": one | {"level": "low"}}), "a source": lambda d, one, src: hour(d).update({"followed": one | {"sources": {MARK: src}}}),
    "a type": lambda d, one, src: hour(d).update({"followed": one | {"count": "7"}}), "a truth": lambda d, one, src: hour(d).update({"followed": one | {"count": True}}), "less than nothing": lambda d, one, src: hour(d).update({"followed": one | {"others": -1}}),
    "another hour": lambda d, one, src: d["hours"].update({"2020-01-01T00": {"touched": one}}), "no hour": lambda d, one, src: d["hours"].update({MARK: {"touched": one}}), "the future": lambda d, one, src: d["hours"].update({"2999-01-01T00": {"touched": one}}),
    "no steps": lambda d, one, src: d["hours"].update({now_iso(time.time() - 86400)[:13]: MARK}), "a limit": lambda d, one, src: d["limits"].update({MARK: src}), "limits": lambda d, one, src: d.update({"limits": [MARK]}),
    "too many": lambda d, one, src: hour(d).update({"followed": one | {"sources": {f"10.0.0.{i}": src for i in range(21)}}}), "backwards": lambda d, one, src: hour(d).update({"followed": one | {"sources": {"10.0.0.1": src | {"last": src["first"] - 1}}}}),
}


@pytest.mark.parametrize("name", HOSTILE)
def test_what_is_not_valid_is_left_out_and_the_rest_counts(make, name):
    s = make()
    (s.events / "state.json").write_text(json.dumps(change(written(s), HOSTILE[name])))
    found, wrong = contact_alerts.collect(s.site, s.events, s.now)
    assert [x["step"] for x in found] == ["touched", "unreadable"] and wrong and MARK not in str(found) + str(wrong) + (home() / "audit.jsonl").read_text("utf-8")


def test_one_source_that_is_not_valid_does_not_hide_a_critical_step(make):
    r, s = placed(), make()
    s.ask("/", key=r["value"], source="10.1.2.9"), s.ask("/", key=r["value"])
    d = written(s)
    step = hour(d)[f"placed:{r['id']}"]
    for wrong in ({"10.1.2.9": step["sources"]["10.1.2.9"]}, {}):
        step["sources"] = wrong | {MARK: {}}
        (s.events / "state.json").write_text(json.dumps(d))
        state = contact_alerts._state(d, "paper-room", {r["id"]: "x"}, s.now, set())
        x, = [x for x in contact_alerts._contacts(s.site, state, {r["id"]: "x"}) if x["step"] == "placed"]
        assert (x["level"], x["source"]) == ("critical", "10.1.2.9" if wrong else "")
    assert [x["step"] for x in contact_alerts.collect(s.site, s.events, s.now)[0]] == ["placed", "touched", "touched", "unreadable"]


def test_a_file_over_its_limit_is_not_read(make, monkeypatch):
    """Both are valid in everything else."""
    s = make()
    s.ask(), s.decoy.tick(everything=True)
    text = json.dumps(written(s))
    (s.events / "state.json").write_text(text + " " * 1_000_001)
    monkeypatch.setattr(contact_alerts, "SESSION_BYTES", 100)
    found, wrong = contact_alerts.collect(s.site, s.events, s.now)
    assert wrong == [f"sessions-{today(s.now)}.jsonl 太大", "state.json 太大"] and [x["step"] for x in found] == ["unreadable"]


WHOLE = {"no JSON": "{", "deep": "[" * 100_000, "a list": "[]", "another decoy": {"decoy": "other"}, "another version": {"version": 2}, "the future": {"written": 9 * 10**11}, "no time": {"written": "x"}, "too large": "{}" + " " * 1_000_001}


@pytest.mark.parametrize("name", WHOLE)
def test_a_file_that_cannot_be_used_is_one_alert(make, name):
    s = make()
    d = written(s)
    (s.events / "state.json").write_text(json.dumps(d | WHOLE[name]) if isinstance(WHOLE[name], dict) else WHOLE[name])
    assert [x["step"] for x in contact_alerts.collect(s.site, s.events, s.now)[0]] == ["unreadable"]
    assert contact_alerts.collect(s.site, s.events, s.now)[0] == []


@pytest.mark.parametrize("name", ["state.json", "sessions"])
@pytest.mark.parametrize("kind", ["link", "pipe", "folder"])
def test_a_hostile_directory(make, tmp_path, name, kind):
    """The real contact in the same fetch still counts. Nothing is read through a link, and nobody waits for a pipe."""
    s = make()
    text = json.dumps(written(s))
    (tmp_path / "secret").write_text(text)
    at = s.events / (name if name == "state.json" else f"sessions-{today(s.now)}.jsonl")
    at.unlink(missing_ok=True)
    {"link": lambda: at.symlink_to(tmp_path / "secret"), "pipe": lambda: os.mkfifo(at), "folder": at.mkdir}[kind]()
    os.mkfifo(s.events / "other"), (s.events / "sessions-x.jsonl").symlink_to("/etc/passwd")
    assert [x["step"] for x in contact_alerts.collect(s.site, s.events, s.now)[0]] == (["unreadable"] if name == "state.json" else ["touched", "unreadable"])


def test_only_valid_sessions_are_kept_and_not_without_end(make, monkeypatch):
    s = make()
    s.ask(), s.decoy.tick(everything=True)
    file = next(s.events.glob("sessions-*"))
    good = json.loads(file.read_text())
    bad = [good | x for x in ({"id": MARK}, {"extra": 1}, {"known_client": MARK}, {"steps": [MARK]}, {"source": MARK}, {"level": 4}, {"last": 1}, {"requests": 1.5}, {"steps": "touched"}, {"known_client": ["artex"]})]
    file.write_text("\n".join(json.dumps(x) for x in [*bad, good]) + "\n{\n")
    s.collect()
    with db() as c:
        assert [r["id"] for r in c.execute("SELECT id FROM decoy_sessions")] == [good["id"]]
        assert MARK not in str([tuple(r) for r in c.execute("SELECT * FROM decoy_sessions")])
    monkeypatch.setattr(contact_alerts, "SESSIONS_A_DAY", 10)
    for _ in range(3):
        file.write_text("\n".join(json.dumps(good | {"id": f"S-{os.urandom(4).hex()}"}) for _ in range(30)))
        s.collect()
    with db() as c:
        assert c.execute("SELECT count(*) FROM decoy_sessions").fetchone()[0] == 10


def test_what_is_older_than_180_days_goes(make):
    s = make()
    s.ask(), s.decoy.tick(everything=True), s.collect()
    count = lambda: [db_count(t) for t in ("decoy_sessions", "decoy_counts")]

    def db_count(table):
        with db() as c:
            return c.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
    assert all(count())
    (s.events / "state.json").unlink()
    contact_alerts.collect(s.site, s.events, s.now + 182 * 86400)
    assert count() == [0, 0]


# ---------- the report and the probe ----------

def test_the_report_says_what_is_estimated(make, capsys):
    s = make()
    p = s.pages
    s.ask(), s.ask(p.notes), s.ask(p.config), s.ask(p.inner, key=s.key)
    query = ""
    for _ in range(12):
        query = json.loads(s.ask(p.list + query, key=s.key).body)["next"].removeprefix(p.list)
    s.now += 100
    for _ in range(4):
        s.ask(pause=0)
    sent = s.decoy.sessions["10.1.2.3"].bytes_sent
    s.decoy.tick(everything=True), s.collect()
    with db() as c:
        sid = c.execute("SELECT id FROM decoy_sessions").fetchone()["id"]
    assert start("intrusion-decoys", "report", "paper-room", "--session", sid) == 0
    text = capsys.readouterr().out
    assert "touched → followed → inner" in text and "持续 1 分 55 秒，请求 20 次，列表 12 页，迷宫 0 步" in text and f"送出 {sent // 1000} KB，约 {sent // 4:,} 个令牌（估计：每 4 字节一个，只读一次" in text and "由诱饵报告" in text
    day = today(s.now).isoformat()
    assert start("intrusion-decoys", "report", "paper-room", "--day", day) == 0
    day_text = capsys.readouterr().out
    assert "碰到：20 次" in day_text and re.search(r"10\.1\.2\.3 +20 次请求", day_text) and "到达上限 rate：2 次" in day_text and sid in day_text
    assert not re.search(r"美元|元\b|\$|¥|费用", text + day_text)
    assert start("intrusion-decoys", "report", "gone") == 3 and start("intrusion-decoys", "report", "paper-room", "--session", "S-1") == 3 and start("intrusion-decoys", "report", "paper-room", "--day", "x") == 3


@pytest.mark.parametrize("status,body,code", [(404, b"Nothing here", 0), (404, b"other", 1), (200, b"Nothing here", 1), (302, b"", 1)])
def test_the_probe_wants_the_answer_of_the_decoy(make, tmp_path, status, body, code):
    asked = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append(self.path)
            self.send_response(status)
            self.send_header("Location", "/elsewhere")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        s = make(url=f"http://127.0.0.1:{server.server_port}")
        assert start("intrusion-decoys", "probe", s.file) == code and asked == [s.bundle["probe"]]
    finally:
        server.shutdown(), server.server_close()
    assert start("intrusion-decoys", "probe", s.file) == 1, "nobody listens"


def test_the_probe_needs_a_bundle(tmp_path, capsys):
    (tmp_path / "d.yaml").write_text(yaml.safe_dump(config()))
    assert start("intrusion-decoys", "probe", tmp_path / "d.yaml") == 3 and "bundle" in capsys.readouterr().err
    assert decoy_probe.SECONDS > 8, "longer than the longest delay"
