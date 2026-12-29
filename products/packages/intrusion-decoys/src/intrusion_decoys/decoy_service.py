"""K34 decoys, inside the decoy: connections, limits, and the two kinds of files that the register reads.

It runs without a network, behind a proxy of its own, and imports the standard library, h11 and the two modules beside it. It has no access to the state directory and refuses to start where one is.
It writes numbers, addresses and names of steps, and never a word that a visitor wrote. A contact is counted before any limit is looked at, so a full decoy still reports a new visitor."""
from __future__ import annotations

import argparse
import asyncio
import errno
import ipaddress
import json
import os
import random
import secrets
import signal
import sys
import time
from collections import Counter
from contextlib import suppress
from dataclasses import asdict, dataclass, field
from http import HTTPStatus
from pathlib import Path

import h11

from .credential_marks import marks
from .decoy_pages import LONG_BYTES, Answer, Pages

CONNECTIONS, WAITING = 64, 16
READ_SECONDS, WRITE_SECONDS = 10, 10
HEAD_BYTES, BODY_BYTES, SMALL_BYTES = 16_384, 1024, 300
READ_BYTES = 40_000                                # of one request, only to look for credentials: more than a header and the 16 KB of a body that the proxy lets through
RATE_SMALL, RATE_CLOSED, RATE_SOURCE = 20, 40, 2  # requests in a second
DAY_BYTES = 1_000_000_000                          # of long answers
SESSION_GAP, SESSION_SECONDS, SESSION_BYTES, SESSION_REQUESTS, SESSIONS = 900, 3600, 10_000_000, 2000, 1000
DETAIL_BYTES, DETAIL_DAYS = 10_000_000, 7
SOURCES, ALL_SOURCES, HOURS = 20, 6000, 48         # sources for one step in one hour; in the whole file, so that it stays below 1 MB
STATE_SECONDS, TICK = 60, 0.5
JUMP, BELIEVED = 60, 3600                          # a clock that jumps by more is believed again after this time without a jump
LIMITS = ("connections", "rate", "egress", "sessions", "detail")

hour_of = lambda t: time.strftime("%Y-%m-%dT%H", time.gmtime(t))
day_of = lambda t: time.strftime("%Y-%m-%d", time.gmtime(t))


def address(text: str) -> str:
    """One visitor: an IPv4 address, or the /64 of an IPv6 address. "" when it is none."""
    try:
        a = ipaddress.ip_address(text.strip())
    except ValueError:
        return ""
    if a.version == 6 and a.scope_id:
        return ""
    a = (a.version == 6 and a.ipv4_mapped) or a
    return str(a) if a.version == 4 else str(ipaddress.ip_network((int(a), 64), strict=False))


# ---------- what is counted ----------

def _whole(old: dict) -> bool:
    """Whether every part of a state.json has its shape. One that has not would stop all counts after it."""
    number = lambda x: type(x) is int and 0 <= x < 10**11
    seen = lambda x: isinstance(x, dict) and set(x) == {"first", "last", "count"} and all(map(number, x.values()))
    step = lambda x: isinstance(x, dict) and set(x) == {"count", "others", "sources"} and number(x["count"]) and number(x["others"]) and isinstance(x["sources"], dict) and all(map(seen, x["sources"].values()))
    return number(old["last_probe"]) and isinstance(old["limits"], dict) and all(map(seen, old["limits"].values())) \
        and isinstance(old["hours"], dict) and all(isinstance(hour, dict) and all(map(step, hour.values())) for hour in old["hours"].values())


class Counts:
    """state.json. Its size has a limit whatever happens, and a visitor who is new in this hour is in the file within a second."""

    def __init__(self, folder: Path, decoy: str):
        self.file, self.dirty = folder / "state.json", True
        self.monotonic, self.offset, self.since = time.monotonic, None, float("-inf")
        self.data = {"version": 1, "decoy": decoy, "written": 0, "last_probe": 0, "limits": {}, "hours": {}}
        try:
            old = json.loads(self.file.read_text("utf-8"))
            if (old["version"], old["decoy"]) == (1, decoy) and _whole(old):
                self.data |= {k: old[k] for k in ("last_probe", "limits", "hours")}
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            pass  # the first start, or a damaged file

    def contact(self, steps: list[str], source: str, now: float) -> None:
        for step in steps:
            one = self.data["hours"].setdefault(hour_of(now), {}).setdefault(step, {"count": 0, "others": 0, "sources": {}})
            one["count"] += 1
            if seen := one["sources"].get(source):
                seen |= {"last": max(seen["last"], int(now)), "count": seen["count"] + 1}  # a clock can step back
            elif source and len(one["sources"]) < SOURCES and self._all_sources() < ALL_SOURCES:
                one["sources"][source] = {"first": int(now), "last": int(now), "count": 1}
                self.dirty = True
            else:
                one["others"] += 1
                self.dirty |= one["others"] == 1

    def _all_sources(self) -> int:
        return sum(len(one["sources"]) for hour in self.data["hours"].values() for one in hour.values())

    def limit(self, name: str, now: float) -> None:
        """Each day begins a new count."""
        one = self.data["limits"].get(name)
        if one and day_of(one["first"]) == day_of(now):
            one |= {"last": max(one["last"], int(now)), "count": one["count"] + 1}
        else:
            self.data["limits"][name] = {"first": int(now), "last": int(now), "count": 1}
            self.dirty = True

    def steady(self, now: float) -> bool:
        """Whether the clock made no jump for an hour. Until then nothing is deleted: a wrong clock would take contacts with it that nobody fetched yet."""
        offset = now - self.monotonic()
        if self.offset is None or abs(offset - self.offset) > JUMP:
            self.since = self.since if self.offset is None else self.monotonic()
            self.offset = offset
        return self.monotonic() - self.since >= BELIEVED

    def write(self, now: float) -> None:
        if not self.dirty and 0 <= now - self.data["written"] < STATE_SECONDS:
            return
        if self.steady(now):
            ahead = now + 2 * JUMP  # a step back that is no jump leaves what was counted some seconds ahead
            oldest, newest = hour_of(now - (HOURS - 1) * 3600), hour_of(ahead)
            self.data["hours"] = {h: x for h, x in self.data["hours"].items() if oldest <= h <= newest}
            self.data["limits"] = {k: x for k, x in self.data["limits"].items() if now - HOURS * 3600 < x["first"] <= ahead}
        text = json.dumps(self.data | {"written": int(now)}, separators=(",", ":"))
        new = self.file.with_name("state.json.new")
        with open(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640), "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(new, self.file)
        self.data["written"], self.dirty = int(now), False


@dataclass
class Session:
    source: str
    first: int
    last: int
    id: str = field(default_factory=lambda: "S-" + secrets.token_hex(4))
    requests: int = 0
    bytes_sent: int = 0
    steps: list[str] = field(default_factory=list)
    list_pages: int = 0
    moves: int = 0
    level: int = 0
    known_client: str = ""

    def over(self) -> bool:
        return self.last - self.first > SESSION_SECONDS or self.bytes_sent > SESSION_BYTES or self.requests > SESSION_REQUESTS


@dataclass
class Request:
    method: str = ""
    path: str = ""
    query: str = ""
    source: str = ""
    client: str = ""
    body: bytes = b""
    raw: bytes = b""  # everything that came, also of a request that is bad or never ended
    bad: bool = False


# ---------- the service ----------

class Decoy:
    def __init__(self, bundle: dict, folder: Path):
        self.bundle, self.folder, self.pages = bundle, folder, Pages(bundle)
        self.counts, self.sessions = Counts(folder, bundle["name"]), {}
        self.clock, self.trust_peer = time.time, False
        self.open = self.waiting = 0
        self.second, self.in_second = 0, Counter()
        self.day, self.sent = "", 0

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self.open >= CONNECTIONS:
            self.counts.limit("connections", self.clock())
            writer.transport.abort()
            return
        self.open += 1
        try:
            peer = (writer.get_extra_info("peername") or [""])[0] if self.trust_peer else ""
            if request := await self._read(reader, peer):
                answer, wait = self.decide(request)
                if answer and wait and self.waiting < WAITING:
                    self.waiting += 1
                    try:
                        await asyncio.sleep(random.uniform(*self.bundle["look"]["delay_seconds"]))
                    finally:
                        self.waiting -= 1
                if answer:
                    async with asyncio.timeout(WRITE_SECONDS):
                        writer.write(self.wire(answer, request.method == "HEAD"))
                        await writer.drain()
        except (OSError, TimeoutError):
            writer.transport.abort()  # the visitor is gone, or does not read
        finally:
            self.open -= 1
            writer.close()

    async def _read(self, reader: asyncio.StreamReader, peer: str) -> Request | None:
        """None: nothing came. `bad`: it is no request, too large or too slow."""
        parser, request = h11.Connection(h11.SERVER, max_incomplete_event_size=HEAD_BYTES), Request(source=peer)
        try:
            async with asyncio.timeout(READ_SECONDS):
                while True:
                    event = parser.next_event()
                    if event is h11.NEED_DATA:
                        data = await reader.read(4096)
                        if not data and not request.raw:
                            return None
                        request.raw += data
                        if len(request.raw) > READ_BYTES:
                            request.bad = True
                            return request
                        parser.receive_data(data)
                    elif isinstance(event, h11.Request):
                        self._head(event, request)
                    elif isinstance(event, h11.Data):
                        request.body += bytes(event.data)
                    elif isinstance(event, h11.EndOfMessage):
                        request.bad |= len(request.body) > BODY_BYTES
                        return request
                    else:
                        raise h11.RemoteProtocolError("closed")
        except h11.RemoteProtocolError:
            request.bad = True
            return request
        except OSError:  # too slow, or the visitor broke the connection
            if request.raw:
                request.bad = True
                self.decide(request)
            return None

    def _head(self, event: h11.Request, request: Request) -> None:
        text = lambda b: bytes(b).decode("latin-1")
        target, headers = text(event.target), [(text(k), text(v)) for k, v in event.headers]
        request.method = text(event.method)
        request.path, _, request.query = target.partition("?")
        client = " ".join(v for k, v in headers if k == "user-agent").lower()
        request.client = next((name for name, words in self.bundle["clients"].items() if any(w in client for w in words)), "")
        said = [v for k, v in headers if k == "x-real-ip"]  # the proxy in front replaces what the visitor wrote
        request.source = address(said[0]) if len(said) == 1 else request.source
        request.bad = sum(len(k) + len(v) for k, v in headers) + len(target) > HEAD_BYTES

    def decide(self, request: Request) -> tuple[Answer | None, bool]:
        """(the answer, or None to close the connection; whether it may wait). Counts first, then looks at the limits."""
        now = self.clock()
        if request.path == self.bundle["probe"]:
            self.counts.data["last_probe"], self.counts.dirty = int(now), True
            return self.pages.missing, False
        found = marks((request.raw if request.body in request.raw else request.raw + b"\n" + request.body).decode("latin-1"))  # the body can come in chunks that cut a value
        shown = bool(found & set(self.bundle["shown_marks"]))
        placed = sorted({cid for m, cid in self.bundle["placed"].items() if m in found})
        steps = ["touched", *["followed"] * self.pages.knows_the_way(request.path), *["inner"] * shown, *(f"placed:{x}" for x in placed)]
        self.counts.contact(steps, request.source, now)
        session = self._session(request, steps, now)
        answer, wait = self._within_limits(request, session, shown or bool(placed), now)
        if answer and session:
            session.bytes_sent += len(self.wire(answer, request.method == "HEAD"))
            session.list_pages += answer.pages
            session.moves += answer.moves
            session.level = max(session.level, answer.level)
        return answer, wait

    def _within_limits(self, request: Request, session: Session | None, with_credential: bool, now: float) -> tuple[Answer | None, bool]:
        if int(now) != self.second:
            self.second, self.in_second = int(now), Counter()
        self.in_second.update(["all", request.source])
        everybody, mine = self.in_second["all"], self.in_second[request.source] if request.source else 0
        if everybody > RATE_SMALL or mine > RATE_SOURCE:
            self.counts.limit("rate", now)
            return (None if everybody > RATE_CLOSED else self.pages.missing), False
        if session and session.over():
            self.counts.limit("sessions", now)
            return self.pages.missing, False
        answer = self.pages.refused if request.bad else self.pages.answer(request.method, request.path, request.query, request.body, with_credential)
        size = len(self.wire(answer))
        if size > SMALL_BYTES:
            if day_of(now) != self.day:
                self.day, self.sent = day_of(now), 0
            if size > LONG_BYTES or self.sent + size > DAY_BYTES:
                self.counts.limit("egress", now)
                return self.pages.missing, False
            self.sent += size
        return answer, True

    def _session(self, request: Request, steps: list[str], now: float) -> Session | None:
        if not request.source:
            return None
        s = self.sessions.get(request.source)
        if s and abs(now - s.last) > SESSION_GAP:
            self._end(s, now)
            s = None
        if not s:
            if len(self.sessions) >= SESSIONS:
                self.counts.limit("sessions", now)
                return None
            s = self.sessions[request.source] = Session(request.source, int(now), int(now))
        s.last, s.requests, s.known_client = max(s.last, int(now)), s.requests + 1, s.known_client or request.client
        s.steps += [x for x in dict.fromkeys(step.partition(":")[0] for step in steps) if x not in s.steps]
        return s

    def _end(self, s: Session, now: float) -> None:
        self.sessions.pop(s.source, None)
        file, line = self.folder / f"sessions-{day_of(s.last)}.jsonl", json.dumps(asdict(s), separators=(",", ":")).encode() + b"\n"
        try:
            with open(os.open(file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640), "ab") as f:
                if f.tell() + len(line) > DETAIL_BYTES:
                    self.counts.limit("detail", now)
                else:
                    f.write(line)
        except OSError:  # the disk is full: the counts matter more
            self.counts.limit("detail", now)

    def wire(self, answer: Answer, head_only: bool = False) -> bytes:
        head = (f"HTTP/1.1 {answer.status} {HTTPStatus(answer.status).phrase}\r\nServer: {self.bundle['look']['server']}\r\nContent-Type: {answer.kind}\r\n"
                f"Content-Length: {len(answer.body)}\r\nX-Robots-Tag: noindex, nofollow\r\nConnection: close\r\n\r\n")
        return head.encode("latin-1") + (b"" if head_only else answer.body)

    def tick(self, everything: bool = False) -> None:
        now = self.clock()
        for s in [s for s in self.sessions.values() if everything or abs(now - s.last) > SESSION_GAP]:
            self._end(s, now)
        oldest = f"sessions-{day_of(now - DETAIL_DAYS * 86400)}.jsonl"
        for old in [p for p in self.folder.glob("sessions-*.jsonl") if p.name <= oldest] if self.counts.steady(now) else ():
            with suppress(OSError):  # the counts matter more
                old.unlink()
        self.counts.dirty |= everything
        self.counts.write(now)


# ---------- start ----------

FIELDS = {"version": int, "name": str, "look": dict, "seed": str, "key": str, "probe": str, "shown": dict, "shown_marks": list, "placed": dict, "clients": dict}


def load(path: Path) -> dict:
    """decoy_bundle.py made and checked it. Here only: is it this file, and is it whole."""
    try:
        d = json.loads(path.read_text("utf-8"))
    except (ValueError, RecursionError):
        raise ValueError(f"{path}：不是合法的 JSON。用 intrusion-decoys bundle 重新生成") from None
    if not isinstance(d, dict) or {k: type(v) for k, v in d.items()} != FIELDS or d["version"] != 1:
        raise ValueError(f"{path}：不是 bundle 生成的文件，或版本不同。用 intrusion-decoys bundle 重新生成")
    try:
        Pages(d)
    except (KeyError, TypeError, ValueError, AttributeError):
        raise ValueError(f"{path}：内容不完整。用 intrusion-decoys bundle 重新生成") from None
    return d


def beside_the_register() -> bool:
    return bool(os.environ.get("ADSS_HOME")) or os.path.exists(os.path.expanduser("~/.adss"))


async def listen(decoy: Decoy, sock: str, port: int) -> None:
    stop, loop = asyncio.Event(), asyncio.get_running_loop()
    for s in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(s, stop.set)
    loop.set_exception_handler(lambda _, c: print(f"内部错误：{type(c.get('exception')).__name__}", file=sys.stderr, flush=True))  # a message could hold what a visitor wrote
    decoy.tick()
    if sock:
        server = await asyncio.start_unix_server(decoy.handle, sock)
        os.chmod(sock, 0o660)  # the proxy is in the group
    else:
        decoy.trust_peer = True
        server = await asyncio.start_server(decoy.handle, "127.0.0.1", port)
    print(f"诱饵 {decoy.bundle['name']} 已启动：{sock or f'http://127.0.0.1:{server.sockets[0].getsockname()[1]}'}", flush=True)
    async with server:
        while not stop.is_set():
            try:
                decoy.tick()
            except OSError as e:  # state.json gets old then, and the register reports it
                print(f"不能写入事件目录：{e.strerror}", file=sys.stderr, flush=True)
            try:
                await asyncio.wait_for(stop.wait(), TICK)
            except TimeoutError:
                pass
        server.close()
        decoy.tick(everything=True)


def arguments(p) -> None:
    p.add_argument("bundle", type=Path, help="intrusion-decoys bundle 生成的文件")
    p.add_argument("--events", type=Path, required=True, help="写入 state.json 和会话明细的目录")
    where = p.add_mutually_exclusive_group(required=True)
    where.add_argument("--socket", help="前端代理使用的 Unix 套接字")
    where.add_argument("--port", type=int, help="只听 127.0.0.1，用于实验")
    p.set_defaults(fn=run)


def run(a) -> int:
    bundle = load(a.bundle)
    if beside_the_register():
        raise ValueError("这里有登记端的状态目录（ADSS_HOME 或 ~/.adss）。诱饵端必须在单独的机器或容器中运行")
    if not a.events.is_dir():
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(a.events))
    asyncio.run(listen(Decoy(bundle, a.events), a.socket or "", a.port or 0))
    return 0


def main() -> None:
    p = argparse.ArgumentParser(prog="decoy_service")
    arguments(p)
    a = p.parse_args()
    try:
        sys.exit(run(a))
    except (OSError, ValueError) as e:
        print(f"错误：{e}", file=sys.stderr)
        sys.exit(3)


if __name__ == "__main__":
    main()
