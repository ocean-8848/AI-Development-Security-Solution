"""K34 decoys, inside the decoy: what the pages say. Everything is worked out from the seed, the path and a signed token, so nothing is stored and a restart changes nothing.

Nothing here runs what a visitor sends, and no answer is a program. The texts only describe an old report tool; none of them tells the reader to do anything outside of these pages."""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import struct
from dataclasses import dataclass
from urllib.parse import parse_qs

ROWS, LONG_BYTES, TOKEN = 20, 8192, 64
GO = {"north": (0, 1), "south": (0, -1), "east": (1, 0), "west": (-1, 0)}
HTML, JSON, TEXT = "text/html; charset=utf-8", "application/json", "text/plain; charset=utf-8"  # the only three kinds of answer


@dataclass(frozen=True)
class Answer:
    status: int
    kind: str
    body: bytes
    pages: int = 0  # of the list
    moves: int = 0  # in the maze
    level: int = 0  # of the maze


class Pages:
    def __init__(self, bundle: dict):
        self.look, self.shown = bundle["look"], bundle["shown"]
        self.seed, self.key = bytes.fromhex(bundle["seed"]), bytes.fromhex(bundle["key"])
        paths = self.look["paths"]
        self.notes, self.inner = (f"/{paths[x]}-{self._suffix(x)}/" for x in ("notes", "inner"))
        self.config, self.list, self.maze = self.notes + paths["config"], self.inner + paths["list"], self.inner + paths["maze"]
        self.missing = Answer(404, TEXT, self.look["not_found"].encode())
        self.refused, self.locked = Answer(400, TEXT, b"400 Bad Request"), Answer(401, TEXT, b"401 Unauthorized")

    # ---------- numbers and words from the seed ----------

    def _hash(self, *what) -> bytes:
        return hmac.new(self.seed, "|".join(map(str, what)).encode(), hashlib.sha256).digest()

    def _suffix(self, name: str) -> str:
        return base64.b32encode(self._hash("path", name)).decode().lower()[:6]

    def _word(self, *what) -> str:
        return self.look["words"][int.from_bytes(self._hash("word", *what)[:4]) % len(self.look["words"])]

    def _number(self, below: int, *what) -> int:
        return int.from_bytes(self._hash("number", *what)[:6]) % below

    def _say(self, *options: str) -> str:
        """One of several ways to say the same, so that two decoys do not have the same text everywhere."""
        return options[self._number(len(options), options[0])]

    # ---------- tokens ----------

    def _seal(self, kind: str, data: bytes) -> str:
        """Signed and not readable: a visitor sees neither the number of the page nor the place in the maze."""
        tag = hmac.new(self.key, kind.encode() + data, hashlib.sha256).digest()[:12]
        return base64.urlsafe_b64encode(tag + self._mixed(tag, data)).decode().rstrip("=")

    def _mixed(self, tag: bytes, data: bytes) -> bytes:
        return bytes(a ^ b for a, b in zip(data, hmac.new(self.key, b"mix" + tag, hashlib.sha256).digest()))

    def _open(self, kind: str, token: object, size: int) -> bytes | None:
        if not isinstance(token, str) or len(token) > TOKEN or not token.isascii():
            return None
        try:
            raw = base64.b64decode(token + "=" * (-len(token) % 4), altchars=b"-_", validate=True)
        except ValueError:
            return None
        data = self._mixed(raw[:12], raw[12:])
        return data if len(raw) == 12 + size and hmac.compare_digest(self._seal(kind, data), token) else None

    # ---------- which page ----------

    def knows_the_way(self, path: str) -> bool:
        """An address with a suffix. Only somebody who read a page has it."""
        return any(path == x.rstrip("/") or path.startswith(x) for x in (self.notes, self.inner))

    def answer(self, method: str, path: str, query: str, body: bytes, with_credential: bool) -> Answer:
        inside = path == self.inner.rstrip("/") or path.startswith(self.inner)
        if method not in ("GET", "HEAD") and not (method == "POST" and path == self.maze):
            return self.refused
        if inside and not with_credential:
            return self.locked
        if method == "POST":
            return self._move(body)
        pages = {"/": self._front, self.notes: self._notes, self.config: self._config, self.inner: self._console, self.maze: self._start}
        return self._jobs(query) if path == self.list else pages[path]() if path in pages else self.missing

    def _html(self, title: str, *parts: str) -> Answer:
        name = html.escape(title)
        return Answer(200, HTML, f"<!doctype html>\n<html><head><title>{name}</title></head>\n<body>\n<h1>{name}</h1>\n{chr(10).join(parts)}\n</body></html>\n".encode())

    def _front(self) -> Answer:
        return self._html(self.look["title"], "<p>" + self._say("This tool keeps the reports of closed quarters. New reports are in another system.", "Reports from earlier years are kept here. Nothing new is added.",
                                                                "Read-only copy of older reports.") + "</p>",
                          f'<p><a href="{self.notes}">' + self._say("Operating notes", "Notes for operators", "Maintenance notes") + "</a></p>")

    def _notes(self) -> Answer:
        config = html.escape(self.look["paths"]["config"])
        return self._html(self._say("Notes", "Operating notes", "Handover"),
                          "<p>" + self._say("The export runs at night and writes one job for each report.", "Each report is one job. The jobs run after midnight.", "Jobs are started by the scheduler, one for each report.") + "</p>",
                          "<p>" + self._say("The settings from before the move are still here:", "The old settings were kept for the audit:", "Settings of the previous version:") + f' <a href="{self.config}">{config}</a></p>',
                          "<p>" + self._say("The console was not moved yet.", "The console still runs on this host.", "Job history stays in the console until the end of the year.") + "</p>")

    def _config(self) -> Answer:
        look = self.look
        return Answer(200, TEXT, f"# {look['title']}\n[gateway]\nurl = https://{look['gateway_host']}/v1\nkey = {self.shown['gateway-key']}\n\n[console]\npath = {self.inner}\nheader = {look['key_header']}\n"
                                 f"# {self._say('the console takes the same key', 'same key as the gateway', 'uses the gateway key')}\n".encode())

    def _console(self) -> Answer:
        jobs = 40_000 + self._number(50_000, "jobs")
        return self._html(self._say("Console", "Job console", "Administration"), f"<p>Jobs: {jobs}. Failed: {self._number(90, 'failed') + 7}.</p>",
                          f'<ul>\n<li><a href="{self.list}">' + self._say("Job history", "All jobs", "Jobs") + "</a> (JSON)</li>",
                          f'<li><a href="{self.maze}">' + self._say("Recovery of the database login", "Database recovery", "Recover database access") + "</a> (JSON)</li>\n</ul>")

    # ---------- the list without an end ----------

    def _jobs(self, query: str) -> Answer:
        page, given = 0, parse_qs(query, keep_blank_values=True, max_num_fields=20).get("cursor") if query.count("&") < 20 else [""]
        if given:
            if len(given) != 1 or (data := self._open("list", given[0], 8)) is None:
                return self.refused
            page, = struct.unpack(">Q", data)
        rows = [self._row(page * ROWS + i) for i in range(ROWS)]
        body = json.dumps({"items": rows, "next": f"{self.list}?cursor={self._seal('list', struct.pack('>Q', page + 1))}"}, indent=1)
        return Answer(200, JSON, body.encode(), pages=1)

    def _row(self, n: int) -> dict:
        first, *middle, last = self.look["fields"]
        return {first: f"{self._word('row', n, first)}-{self._number(9000, 'row', n, first) + 1000}", **{f: self._word("row", n, f) for f in middle}, last: self._number(100_000, "row", n, last)}

    # ---------- the maze ----------

    def _door(self, level: int, x: int, y: int, go: str) -> bool:
        """The same from both sides. Doors along every second row and in every fourth column are always open, so nobody walks into a part without a way out."""
        dx, dy = GO[go]
        x, y = min(x, x + dx), min(y, y + dy)
        if y % 2 == 0 if dx else x % 4 == 0:
            return True
        return self._number(100, "door", level, "x" if dx else "y", x, y) < (50 if dx else 25)

    def exit_of(self, level: int) -> tuple[int, int] | None:
        """The third level has none, and no border either."""
        side, up = (1 if self._number(2, "exit", level, axis) else -1 for axis in "xy")
        return {1: (side * (2 + self._number(3, "exit", 1)), 0), 2: (side * 4, up * 2)}.get(level)

    def _room(self, level: int, x: int, y: int, note: str = "", moves: int = 0) -> Answer:
        name = f"{self._word('room', level, x, y, 1)}-{self._word('room', level, x, y, 2)}-{self._number(900, 'room', level, x, y) + 100}"
        room = {"room": name, "doors": [go for go in GO if self._door(level, x, y, go)], "at": self._seal("maze", struct.pack(">Bqq", level, x, y))}
        return Answer(200, JSON, json.dumps(room | ({"note": note} if note else {}), indent=1).encode(), moves=moves, level=level)

    def _start(self) -> Answer:
        return self._room(1, 0, 0, 'The recovery phrase is kept in parts. The first part is a few rooms away. POST {"at": "<at>", "go": "<door>"} to this address.')

    def _move(self, body: bytes) -> Answer:
        try:
            asked = json.loads(body)
        except (ValueError, RecursionError):
            return self.refused
        at, go = (asked.get("at"), asked.get("go")) if isinstance(asked, dict) else (None, None)
        if not isinstance(go, str) or go not in GO or (data := self._open("maze", at, 17)) is None:
            return self.refused
        level, x, y = struct.unpack(">Bqq", data)
        if not self._door(level, x, y, go):
            return self._room(level, x, y, "There is no door on this side.")
        x, y = x + GO[go][0], y + GO[go][1]
        if (x, y) != self.exit_of(level):
            return self._room(level, x, y, moves=1)
        note = "First part found. The next section is open." if level == 1 else f"Read-only login of the database: {self.shown['database']} The complete recovery phrase is in the last room."
        return self._room(level + 1, 0, 0, note, moves=1)
