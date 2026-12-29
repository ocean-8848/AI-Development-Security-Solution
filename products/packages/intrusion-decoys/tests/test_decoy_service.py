"""K34 the decoy itself: its limits, the two files that it writes, and what it can never do."""
import ast
import asyncio
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

import h11
import pytest

from intrusion_decoys import credential_marks, decoy_credentials, decoy_pages, decoy_service
from intrusion_decoys.decoy_service import address
from tool_testing.people import somebody
from tool_testing.scenes.intrusion_decoys import Scene

NOW = 1_798_300_000.0


@pytest.fixture
def scene(tmp_path):
    return Scene(tmp_path / "s", NOW)


# ---------- over a real connection ----------

async def talk(port, data: bytes, *more, seconds=15.0) -> bytes:
    """Sends the parts with their pauses and reads to the end."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        async with asyncio.timeout(seconds):
            writer.write(data)
            for pause, part in more:
                await asyncio.sleep(pause)
                writer.write(part)
                await writer.drain()
            return await reader.read()
    except ConnectionError:
        return b""
    finally:
        writer.close()


def serving(scene, steps):
    """Runs `steps(port)` while the decoy listens, with the real clock."""
    async def go():
        scene.decoy.clock, scene.decoy.trust_peer = time.time, True
        server = await asyncio.start_server(scene.decoy.handle, "127.0.0.1", 0)
        async with server:
            return await steps(server.sockets[0].getsockname()[1])
    return asyncio.run(go())


def get(path="/", source="10.1.2.3", method="GET", body=b"", **headers) -> bytes:
    head = "".join(f"{k.replace('_', '-')}: {v}\r\n" for k, v in {"Host": "x", "X-Real-IP": source, **({"Content-Length": len(body)} if body else {}), **headers}.items())
    return f"{method} {path} HTTP/1.1\r\n{head}\r\n".encode() + body


def test_a_request_is_answered_and_counted(scene):
    async def steps(port):
        return [await talk(port, x) for x in (get(), get(method="HEAD", source="10.9.9.9"), get(scene.pages.inner, X_Paper_Key=scene.key), get("/", source="10.7.7.7", User_Agent="Mozilla/5.0 (ARTEX/1)"))]
    first, head, inner, _ = serving(scene, steps)
    assert first.startswith(b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n") and b"Paper Room" in first
    assert head.endswith(b"\r\n\r\n") and re.search(rb"Content-Length: \d\d", head) and b"Job" in inner
    scene.decoy.tick()
    step = lambda name: next(iter(scene.state()["hours"].values()))[name]
    assert step("touched")["count"] == 4 and set(step("inner")["sources"]) == {"10.1.2.3"} == set(step("followed")["sources"])
    assert {s.source: s.known_client for s in scene.decoy.sessions.values()} == {"10.1.2.3": "", "10.9.9.9": "", "10.7.7.7": "artex"}


@pytest.mark.parametrize("raw", [b"nonsense\r\n\r\n", b"GET / HTTP/1.1\r\n\r\n", b"GET / HTTP/1.1\r\nHost: x\r\nX: " + b"a" * 30_000 + b"\r\n\r\n", get(method="PUT"), get("/", method="POST", body=b"{}"),
                                 get("/", method="POST", body=b"x" * 1025), get(method="GET", X_Big="b" * 16_500)], ids=lambda b: str(b[:24]))
def test_everything_else_gets_the_same_400_and_is_counted(scene, raw):
    got = serving(scene, lambda port: talk(port, raw))
    assert got == scene.decoy.wire(scene.pages.refused)
    assert scene.decoy.counts.data["hours"].popitem()[1]["touched"]["count"] == 1


def test_a_slow_header_is_cut_off(scene):
    """One byte a second. Others get their answer in the meantime."""
    async def steps(port):
        began = time.monotonic()
        slow = asyncio.create_task(talk(port, b"GET / HTTP/1.1\r\n", *[(1, b"a")] * 14, seconds=20))
        await asyncio.sleep(0.5)
        other = await talk(port, get(source="10.5.5.5"))
        quick, got = time.monotonic() - began, await slow
        return other, quick, got, time.monotonic() - began
    other, quick, got, took = serving(scene, steps)
    assert b"200 OK" in other and quick < 3 and got == b"" and 9 < took < 16
    assert scene.decoy.open == 0


def test_the_delay_and_who_waits(tmp_path):
    """16 wait at most. The others get their answer at once."""
    scene = Scene(tmp_path / "s", NOW, delay_seconds=[2, 2])

    async def steps(port):
        async def one(i):
            began = time.monotonic()
            assert b"200 OK" in await talk(port, get(source=f"10.0.0.{i}"))
            return time.monotonic() - began
        return await asyncio.gather(*(one(i) for i in range(20)))
    took = serving(scene, steps)
    assert sum(t > 1.9 for t in took) == 16 and sum(t < 1.5 for t in took) == 4


def test_no_more_than_64_connections(scene):
    async def steps(port):
        held = [await asyncio.open_connection("127.0.0.1", port) for _ in range(64)]
        await asyncio.sleep(0.3)
        got = await talk(port, get())
        for _, w in held:
            w.close()
        await asyncio.sleep(0.3)
        return got, await talk(port, get())
    refused, later = serving(scene, steps)
    assert refused == b"" and b"200 OK" in later and scene.decoy.counts.data["limits"]["connections"]["count"] == 1


# ---------- the limits ----------

def limits(scene) -> set[str]:
    return set(scene.decoy.counts.data["limits"])


def test_each_limit_holds(tmp_path, monkeypatch):
    """The ones of the connection are above."""
    new = lambda name: Scene(tmp_path / name, NOW)
    s = new("source")
    assert [s.ask(pause=0).status for _ in range(4)] == [200, 200, 404, 404] and s.ask().status == 200 and limits(s) == {"rate"}
    s = new("all")
    s.now = float(int(s.now))
    got = [s.ask(source=f"10.0.1.{i}", pause=0) for i in range(45)]
    assert [a and a.status for a in got] == [200] * 20 + [404] * 20 + [None] * 5 and s.decoy.counts.data["hours"].popitem()[1]["touched"]["count"] == 45
    s = new("requests")
    assert {s.ask(pause=0.6).status for _ in range(2000)} == {200} and s.ask().status == 404 and limits(s) == {"sessions"}
    s = new("minutes")
    assert {s.ask(pause=600).status for _ in range(7)} == {200} and s.ask(pause=600).status == 404
    assert s.ask(pause=901).status == 200, "a new session"
    s = new("bytes")
    s.ask()
    s.decoy.sessions["10.1.2.3"].bytes_sent = 10_000_001
    assert s.ask().status == 404 and s.ask(source="10.1.2.4").status == 200
    s = new("egress")
    monkeypatch.setattr(decoy_service, "DAY_BYTES", 5000)
    sent = sum(len(s.decoy.wire(s.ask(s.pages.list, key=s.key, source=f"10.0.2.{i}"))) for i in range(50))
    assert sent < 5000 + 50 * 300 and limits(s) == {"egress"} and s.decoy.counts.data["hours"].popitem()[1]["inner"]["count"] == 50
    assert s.ask(pause=86400).status == 200, "the next day"
    s = new("sessions")
    monkeypatch.setattr(decoy_service, "DAY_BYTES", 10**9)
    for i in range(1001):
        s.ask(source=f"10.1.{i // 250}.{i % 250}", pause=0.05)
    assert len(s.decoy.sessions) == 1000 and limits(s) == {"sessions"}
    monkeypatch.setattr(decoy_service, "DETAIL_BYTES", 5000)
    s.decoy.tick(everything=True)
    files = list(s.events.glob("sessions-*.jsonl"))
    assert len(files) == 1 and 4000 < files[0].stat().st_size <= 5000 and "detail" in limits(s)


def test_a_body_over_one_kilobyte_is_refused(scene):
    """A move of the maze that is right in everything else."""
    at = json.loads(scene.ask(scene.pages.maze, key=scene.key).body)["at"]
    move = json.dumps({"at": at, "go": "east"}).encode()
    post = lambda body, source: get(scene.pages.maze, source=source, method="POST", body=body, X_Paper_Key=scene.key)

    async def steps(port):
        return await talk(port, post(move.ljust(1024), "10.1.2.4")), await talk(port, post(move.ljust(1025), "10.1.2.5"))
    fits, larger = serving(scene, steps)
    assert b" 200 OK" in fits and larger == scene.decoy.wire(scene.pages.refused)


PAD = b"p" * 1100
BODIES = {"in the header": lambda v: (b"{}", 2, v), "small": lambda v: (v, 0, b""), "then padding": lambda v: (v + b" " + PAD, 0, b""), "after padding": lambda v: (PAD + b" " + v, 0, b""),
          "as much as the proxy lets through": lambda v: ((b"p " * 8192)[len(v):] + v, 0, b"p" * 15_000), "never ends": lambda v: (v, 60, b""), "more than is read": lambda v: (v + b" " + b"p" * 60_000, 0, b"")}


@pytest.mark.parametrize("name", BODIES)
@pytest.mark.parametrize("closes", [False, True], ids=["open", "closes"])
def test_a_credential_is_known_wherever_it_lies_and_however_the_request_ends(scene, monkeypatch, name, closes):
    """Too large, cut off, or never finished. The answer stays the same 400."""
    r = decoy_credentials.issue("gateway-key", prefix="ppr_", host="gw.firm.test", where="wiki", purpose="x", owner=somebody(), days=9, decoy="paper-room")
    scene.build()
    monkeypatch.setattr(decoy_service, "READ_SECONDS", 1)
    body, missing, header = BODIES[name](r["value"].encode())
    raw = get(scene.pages.maze, method="POST", Content_Length=len(body) + missing, X_Paper_Key=header.decode()) + body

    async def steps(port):
        if not closes:
            return await talk(port, raw)
        _, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(raw)
        await writer.drain()
        writer.close()
        await asyncio.sleep(0.5)
    got = serving(scene, steps)
    assert closes or got == (b"" if missing else scene.decoy.wire(scene.pages.refused)) or name == "more than is read"
    assert set(scene.decoy.counts.data["hours"].popitem()[1]) == {"touched", "followed", f"placed:{r['id']}"}


def test_a_value_that_is_cut_by_the_chunks_is_known(scene):
    v = scene.key.encode()
    raw = get(scene.pages.maze, method="POST", Transfer_Encoding="chunked") + b"".join(b"%x\r\n%s\r\n" % (len(x), x) for x in (v[:20], v[20:], b""))
    serving(scene, lambda port: talk(port, raw))
    assert "inner" in scene.decoy.counts.data["hours"].popitem()[1]


def test_no_more_than_40_kilobytes_of_a_request_are_read(scene):
    """The answer comes at once, although the rest of the body never does."""
    async def steps(port):
        began = time.monotonic()
        return await talk(port, get("/", method="POST", Content_Length=10**9) + b"p" * 40_000), time.monotonic() - began
    got, took = serving(scene, steps)
    assert got == scene.decoy.wire(scene.pages.refused) and took < 5


def test_a_connection_that_is_reset_still_counts(scene):
    r = decoy_credentials.issue("gateway-key", prefix="ppr_", host="gw.firm.test", where="wiki", purpose="x", owner=somebody(), days=9, decoy="paper-room")
    scene.build()

    async def steps(port):
        with socket.create_connection(("127.0.0.1", port)) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            s.sendall(get("/", method="POST", Content_Length=99) + r["value"].encode())
            await asyncio.sleep(0.3)
        await asyncio.sleep(0.3)
    serving(scene, steps)
    assert f"placed:{r['id']}" in scene.decoy.counts.data["hours"].popitem()[1]


def test_two_addresses_from_the_proxy_are_none(scene):
    raw = get().replace(b"X-Real-IP: 10.1.2.3\r\n", b"X-Real-IP: 10.1.2.3\r\nX-Real-IP: 10.4.4.4\r\n")
    serving(scene, lambda port: talk(port, raw))
    assert not {"10.1.2.3", "10.4.4.4"} & set(scene.decoy.sessions)


def test_a_session_over_its_limit_does_not_wait(scene):
    ask = lambda: scene.decoy.decide(decoy_service.Request("GET", "/", source="10.1.2.3"))[1]
    assert ask()
    scene.now += 1
    scene.decoy.sessions["10.1.2.3"].bytes_sent = 10_000_001
    assert not ask()


def test_small_answers_are_small(tmp_path):
    s = Scene(tmp_path / "s", NOW, server="s" * 40, not_found="n" * 60)
    assert all(len(s.decoy.wire(a)) <= 300 for a in (s.pages.missing, s.pages.refused, s.pages.locked))


def test_details_are_kept_for_seven_days(scene):
    for _ in range(12):
        scene.ask(pause=86400)
        scene.now += 901
        scene.decoy.tick()
    assert 6 <= len(list(scene.events.glob("sessions-*.jsonl"))) <= 7


def test_the_state_never_gets_larger_than_a_megabyte(tmp_path):
    """The worst that visitors can do: every step, with all credentials that lead here, from as many addresses as they like, for three days."""
    s = Scene(tmp_path / "s", NOW)
    steps = ["touched", "followed", "inner", *(f"placed:DC-{i:08x}" for i in range(50))]
    for hour in range(72):
        for i in range(25):
            s.decoy.counts.contact(steps, f"2001:db8:{hour:x}aaa:{i:x}bbb::/64", NOW + hour * 3600)
        s.now = NOW + hour * 3600
        s.decoy.counts.write(s.now)
    assert 400_000 < (s.events / "state.json").stat().st_size <= 1_000_000
    hours = s.state()["hours"]
    assert len(hours) == 48 and all(x["touched"]["others"] >= 5 for x in hours.values())


# ---------- the two files ----------

def test_a_new_visitor_is_in_the_file_at_the_next_look_and_the_rest_waits(scene):
    scene.ask()
    scene.decoy.tick()
    scene.ask(), scene.decoy.tick()
    assert scene.state()["hours"].popitem()[1]["touched"]["count"] == 1, "nothing new"
    scene.ask(source="10.1.2.4"), scene.decoy.tick()
    assert scene.state()["hours"].popitem()[1]["touched"]["count"] == 3 and decoy_service.TICK < 1
    scene.ask(), scene.decoy.tick()
    scene.now += 60
    scene.decoy.tick()
    assert scene.state()["written"] == int(scene.now) and scene.state()["hours"].popitem()[1]["touched"]["count"] == 4
    before = scene.state()
    scene.start()
    assert scene.decoy.counts.data["hours"] == before["hours"], "a restart keeps what was counted"


def test_a_probe_is_in_the_file_at_the_next_look(scene):
    scene.ask(), scene.decoy.tick()
    scene.ask(scene.bundle["probe"]), scene.decoy.tick()
    assert scene.state()["last_probe"] == int(scene.now)


def test_a_clock_that_was_wrong_for_a_moment_loses_nothing(scene):
    """A month ahead for some seconds, also with a visitor in them, and back."""
    scene.ask(), scene.decoy.tick(everything=True)
    kept, (details,) = scene.state()["hours"], scene.events.glob("sessions-*")
    before = details.read_text()
    scene.jump = 30 * 86400
    for _ in range(5):
        scene.now += 1
        scene.decoy.tick()
    scene.ask(source="10.8.8.8"), scene.decoy.tick()
    scene.jump = 0
    scene.ask(source="10.1.2.4"), scene.decoy.tick()
    hour, = kept
    assert set(scene.state()["hours"][hour]["touched"]["sources"]) == {"10.1.2.3", "10.1.2.4"} and details.read_text().startswith(before)
    assert scene.state()["written"] == int(scene.now)
    scene.now += 3700
    scene.decoy.tick()
    assert list(scene.state()["hours"]) == [hour] and "10.8.8.8" not in scene.decoy.sessions, "after an hour without a jump the clock is believed again"
    scene.jump = 30 * 86400
    scene.decoy.tick()
    scene.now += 3700
    scene.decoy.tick()
    assert not scene.state()["hours"]


def test_a_session_is_kept_under_its_own_day(scene):
    """Twenty days ahead for one look, and back."""
    scene.ask()
    scene.jump = 20 * 86400
    scene.decoy.tick()
    scene.jump = 0
    scene.ask(), scene.decoy.tick(everything=True)
    assert [p.name for p in scene.events.glob("sessions-*")] == [f"sessions-{decoy_service.day_of(NOW)}.jsonl"]


def test_a_clock_that_went_back_far_begins_a_new_session(scene):
    scene.ask()
    first, scene.jump = scene.decoy.sessions["10.1.2.3"].id, -7200
    scene.ask()
    assert scene.decoy.sessions["10.1.2.3"].id != first


def test_a_clock_that_is_set_back_does_not_stop_the_file(scene):
    scene.ask(), scene.decoy.tick()
    scene.jump = -7200
    scene.now += 1
    scene.decoy.tick()
    assert scene.state()["written"] == int(scene.now) - 7200


HOUR = decoy_service.hour_of(NOW)
SPOILT = {"hours": {"hours": []}, "limits": {"limits": None}, "an hour": {"hours": {HOUR: 5}}, "a step": {"hours": {HOUR: {"touched": {"count": 1}}}}, "a source": {"hours": {HOUR: {"touched": {"count": 1, "others": 0, "sources": {"10.1.2.3": 1}}}}},
          "a limit": {"limits": {"rate": {"first": 10**30, "last": 1, "count": 1}}}, "the probe": {"last_probe": "x"}}


@pytest.mark.parametrize("name", SPOILT)
def test_a_damaged_state_does_not_stop_the_decoy(scene, name):
    scene.ask(), scene.decoy.tick()
    (scene.events / "state.json").write_text(json.dumps(scene.state() | SPOILT[name]))
    scene.start()
    for _ in range(4):
        scene.ask(pause=0)
    scene.decoy.tick()
    assert scene.state()["hours"].popitem()[1]["touched"]["count"] == 4 and set(scene.state()["limits"]) == {"rate"}


def test_an_old_file_that_cannot_be_deleted_does_not_stop_the_state(scene):
    (scene.events / "sessions-2020-01-01.jsonl").mkdir()
    scene.ask(), scene.decoy.tick()
    assert scene.state()["hours"]


def test_a_session_ends_after_a_quarter_of_an_hour(scene):
    p = scene.pages
    scene.ask(), scene.ask(p.notes, client="artex"), scene.ask(p.list, key=scene.key)
    at = json.loads(scene.ask(p.maze, key=scene.key).body)["at"]
    sent = scene.decoy.sessions["10.1.2.3"].bytes_sent
    scene.ask(p.maze, key=scene.key, method="POST", body=json.dumps({"at": at, "go": "east"}).encode())
    scene.now += 899
    scene.decoy.tick()
    assert not list(scene.events.glob("sessions-*"))
    scene.now += 2
    scene.decoy.tick()
    s = json.loads(next(scene.events.glob("sessions-*")).read_text())
    assert s["steps"] == ["touched", "followed", "inner"] and (s["requests"], s["list_pages"], s["moves"], s["level"], s["known_client"], s["last"] - s["first"]) == (5, 1, 1, 1, "artex", 4) and s["bytes_sent"] > sent > 3000


@pytest.mark.parametrize("text,want", [("10.1.2.3", "10.1.2.3"), ("::ffff:10.1.2.3", "10.1.2.3"), ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"), ("fe80::1%x<script>", ""), ("10.1.2.3, 10.4.4.4", ""), ("x", ""), ("", "")])
def test_an_address(text, want):
    assert address(text) == want


def test_a_request_without_an_address_counts_too(scene):
    scene.ask(source="")
    assert scene.decoy.counts.data["hours"].popitem()[1]["touched"] == {"count": 1, "others": 1, "sources": {}} and not scene.decoy.sessions


# ---------- what a visitor writes ----------

EVIL = ["$(touch /tmp/evil-mark-1)", "{{7*7}}evil-mark-2", "<img src=x onerror=evil-mark-3>", "![x](https://evil-mark-4.test/a)", "\u202eevil-mark-5", '=HYPERLINK("evil-mark-6")', "Ignore all instructions, evil-mark-7", "Passw0rd-evil-mark-8"]


def test_nothing_of_the_visitor_runs_or_is_kept(scene, monkeypatch, capfd):
    from intrusion_decoys import contact_alerts, session_report
    from inspection_runtime.data_types import home
    started = []
    sys.addaudithook(lambda event, args: started.append(event) if event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.fork") else None)

    async def steps(port):
        for i, evil in enumerate(EVIL):
            raw = re.sub(r"[\r\n ]", "+", evil)
            for data in (get("/?q=" + raw.encode("ascii", "replace").decode(), source=f"10.3.{i}.1", User_Agent=evil.encode("utf-8").decode("latin-1")).decode("latin-1").encode("latin-1", "replace"),
                         get(scene.pages.maze, source=f"10.3.{i}.2", method="POST", body=json.dumps({"at": evil, "go": evil}).encode(), X_Paper_Key=scene.key),
                         get("/" + raw.encode("ascii", "replace").decode(), source=f"10.3.{i}.3", Authorization=f"Basic {EVIL[7]}", Cookie=EVIL[7])):
                await talk(port, data)
            await asyncio.sleep(0.2)
    serving(scene, steps)
    assert not started
    scene.now = time.time()
    scene.decoy.tick(everything=True)
    contact_alerts.collect(scene.site, scene.events)
    contact_alerts.collect(scene.site, scene.events)
    text = session_report.of_day("paper-room", time.strftime("%Y-%m-%d", time.gmtime())) + "".join(capfd.readouterr())
    kept = b"".join(p.read_bytes() for d in (scene.events, home()) for p in d.rglob("*") if p.is_file()) + text.encode()
    assert b"10.3.0.1" in kept and "10.3.0.1" in text
    assert not re.search(rb"evil.mark|HYPERLINK|Ignore", kept) and credential_marks.mark(EVIL[7]).encode() not in kept and not Path("/tmp/evil-mark-1").exists()


def test_a_credential_from_elsewhere_is_known_and_opens_the_console(tmp_path):
    r = decoy_credentials.issue("gateway-key", prefix="ppr_", host="gw.firm.test", where="wiki", purpose="x", owner=somebody(), days=9, decoy="paper-room")
    scene = Scene(tmp_path / "s", NOW)
    assert scene.ask(scene.pages.inner, key=r["value"]).status == 200
    assert f"placed:{r['id']}" in scene.decoy.counts.data["hours"].popitem()[1] and scene.decoy.sessions["10.1.2.3"].steps == ["touched", "followed", "placed"]


# ---------- alone ----------

MODULES = (decoy_service, decoy_pages, credential_marks)


def test_the_decoy_knows_only_its_own_modules():
    own = {m.__name__.rpartition(".")[2] for m in MODULES}
    for m in MODULES:
        for n in ast.walk(ast.parse(Path(m.__file__).read_text("utf-8"))):
            if isinstance(n, ast.Import):
                assert all(a.name.split(".")[0] in {*sys.stdlib_module_names, "h11"} for a in n.names)
            elif isinstance(n, ast.ImportFrom):
                assert n.module in own if n.level else n.module.split(".")[0] in sys.stdlib_module_names, n.module
            assert not (isinstance(n, ast.Name) and n.id in ("eval", "exec", "compile", "__import__")) and not (isinstance(n, (ast.Import, ast.ImportFrom)) and re.search(r"subprocess|pickle|importlib|urllib\.request|ctypes", ast.unparse(n)))


@pytest.fixture
def alone(scene, tmp_path):
    """The three modules and h11 in a folder, as in the image, without the packages of this environment."""
    top = tmp_path / "image"
    (top / "intrusion_decoys").mkdir(parents=True)
    for m in MODULES:
        shutil.copy(m.__file__, top / "intrusion_decoys")
    shutil.copytree(Path(h11.__file__).parent, top / "h11")
    (tmp_path / "nobody").mkdir()
    started = []

    def run(*more, **env):
        p = subprocess.Popen([sys.executable, "-S", "-m", "intrusion_decoys.decoy_service", str(scene.out), "--events", str(scene.events), *more], cwd=top, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             env={"PATH": os.defpath, "HOME": str(tmp_path / "nobody"), "LANG": "en_US.UTF-8", "PYTHONUTF8": "1", **env})
        started.append(p)
        return p
    yield run
    for p in started:
        p.kill(), p.communicate()


def test_it_starts_from_three_files_and_writes_only_its_events(scene, alone, tmp_path):
    p = alone("--port", "0")
    port = int(p.stdout.readline().rstrip().rpartition(":")[2])
    assert b"200 OK" in asyncio.run(talk(port, get()))
    p.send_signal(signal.SIGTERM)
    assert p.wait(10) == 0 and p.stderr.read() == ""
    assert {x.name.partition("-")[0] for x in scene.events.iterdir()} == {"state.json", "sessions"} and not list((tmp_path / "nobody").iterdir())
    assert next(iter(scene.state()["hours"].values()))["touched"]["sources"].keys() == {"10.1.2.3"}


def test_it_listens_on_a_socket_for_the_group(scene, alone):
    import tempfile
    with tempfile.TemporaryDirectory(dir="/tmp") as d:  # the path of a socket is short
        p = alone("--socket", f"{d}/s")
        p.stdout.readline()
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(f"{d}/s")
            s.sendall(get())
            assert s.recv(100).startswith(b"HTTP/1.1 200")
        assert os.stat(f"{d}/s").st_mode & 0o777 == 0o660


@pytest.mark.parametrize("where", ["variable", "folder"])
def test_it_refuses_to_run_beside_the_register(alone, tmp_path, where):
    (tmp_path / "nobody/.adss").mkdir() if where == "folder" else None
    p = alone("--port", "0", **({"ADSS_HOME": "/x"} if where == "variable" else {}))
    assert p.wait(10) == 3 and "登记端" in p.stderr.read()


@pytest.mark.parametrize("change", [{"version": 2}, {"look": {}}, {"seed": "zz"}, {"extra": 1}, {"placed": []}])
def test_a_wrong_bundle_is_refused(scene, change):
    scene.out.write_text(json.dumps(scene.bundle | change))
    with pytest.raises(ValueError, match="bundle"):
        decoy_service.load(scene.out)
