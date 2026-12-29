"""K34 the configuration of a decoy and what its pages say."""
import json
import re

import pytest
import yaml

from intrusion_decoys import decoy_bundle, example_look
from intrusion_decoys.decoy_pages import GO, Pages
from tool_testing.commands import start
from tool_testing.scenes.intrusion_decoys import WORDS, Scene, config

LOOK = config()["look"]


def bundled(tmp_path, **settings) -> Scene:
    return Scene(tmp_path / "s", 1e9, **settings)


# ---------- the configuration ----------

EXAMPLE = yaml.safe_load(example_look.text())["look"]


@pytest.mark.parametrize("change", [*({k: v} for k, v in EXAMPLE.items() if k not in ("paths", "words")), *({"paths": LOOK["paths"] | {k: v}} for k, v in EXAMPLE["paths"].items()), {"title": "report ARCHIVE"}], ids=str)
def test_the_example_look_is_refused(tmp_path, capsys, change):
    f = tmp_path / "d.yaml"
    f.write_text(yaml.safe_dump(config(**change)), "utf-8")
    assert start("intrusion-decoys", "bundle", f, "--out", tmp_path / "b.json") == 3
    assert "仍与示例相同" in capsys.readouterr().err and not (tmp_path / "b.json").exists()


def test_the_words_of_the_example_are_too_few(tmp_path, capsys):
    f = tmp_path / "d.yaml"
    f.write_text(example_look.text(), "utf-8")
    assert start("intrusion-decoys", "bundle", f, "--out", tmp_path / "b.json") == 3 and "look.words" in capsys.readouterr().err
    assert start("intrusion-decoys", "example") == 0 and capsys.readouterr().out == example_look.text()


@pytest.mark.parametrize("change", [
    {"title": ""}, {"title": "a\r\nX: y"}, {"title": "报表"}, {"server": "x" * 41}, {"server": "a\nb"}, {"words": WORDS[:29]}, {"words": [*WORDS[:30], "A b"]}, {"fields": ["a", "b", "c"]}, {"fields": ["a", "a", "b", "c"]}, {"key_header": "Host"},
    {"key_header": "a b"}, {"key_prefix": "sk-"}, {"key_prefix": 1}, {"gateway_host": "https://x.test"}, {"delay_seconds": [0, 9]}, {"delay_seconds": [3, 1]}, {"delay_seconds": [True, 1]}, {"delay_seconds": 1}, {"not_found": "x" * 61}, {"extra": 1},
    {"paths": LOOK["paths"] | {"list": "a/b"}}, {"paths": LOOK["paths"] | {"list": "howto"}}, {"paths": {"notes": "a"}}], ids=str)
def test_a_look_that_cannot_work_is_refused(tmp_path, change):
    (tmp_path / "d.yaml").write_text(yaml.safe_dump(config(**change), allow_unicode=True), "utf-8")
    with pytest.raises(ValueError, match="d.yaml"):
        decoy_bundle.load(tmp_path / "d.yaml")


@pytest.mark.parametrize("change", [{"view": "both"}, {"name": "A"}, {"url": "http://paper.firm.test"}, {"url": "https://paper.firm.test/x"}, {"url": 1}, {"other": 1}, {"known": [{"source": "10.0.0.0/8"}]},
                                    {"known": [{"source": "2001:db8::1", "who": "x", "until": "2020-01-01"}]}, {"known": [{"source": "10.0.0.1", "who": "", "until": "2020-01-01"}]}, {"known": [{"source": "10.0.0.1", "who": "x", "until": "2999-01-01"}]}], ids=str)
def test_a_wrong_configuration_is_refused(tmp_path, change):
    (tmp_path / "d.yaml").write_text(yaml.safe_dump(config() | change), "utf-8")
    with pytest.raises(ValueError, match="d.yaml"):
        decoy_bundle.load(tmp_path / "d.yaml")


@pytest.mark.parametrize("source,fits", [("10.1.0.0/16", True), ("10.0.0.0/15", False), ("0.0.0.0/0", False), ("2001:db8:1::/48", True), ("2001:db8::/47", False)])
def test_a_known_range_cannot_be_the_whole_network(tmp_path, source, fits):
    (tmp_path / "d.yaml").write_text(yaml.safe_dump(config(known=[(source, 9)])), "utf-8")
    if fits:
        return decoy_bundle.load(tmp_path / "d.yaml")
    with pytest.raises(ValueError, match="范围太大"):
        decoy_bundle.load(tmp_path / "d.yaml")


def test_fifty_credentials_lead_to_one_decoy_and_no_more(tmp_path, monkeypatch):
    scene, there = bundled(tmp_path), {f"DC-{i:08x}": "wiki" for i in range(51)}
    monkeypatch.setattr(decoy_bundle.decoy_credentials, "placed_for", lambda name: there)
    with pytest.raises(ValueError, match="51 个，最多 50"):
        decoy_bundle.bundle(scene.site, tmp_path / "b")
    there.popitem()
    decoy_bundle.bundle(scene.site, tmp_path / "b")


def test_two_decoys_share_nothing_to_search_for(tmp_path):
    """Nothing that a search on the internet could take from one decoy to find the other: addresses, title, headers, the look of a credential, words. Sentences can be the same."""
    one = bundled(tmp_path)
    two = Scene(tmp_path / "t", 1e9, name="old-stock", title="Stock Lists", server="Caddy", paths={"notes": "hints", "config": "app.ini.1", "inner": "office", "list": "tasks", "maze": "restore"}, fields=["task", "shop", "status", "total"],
                words=[w[::-1] + "q" for w in WORDS], key_header="X-Stock-Token", key_prefix="stk-", gateway_host="api.shop.test", database_host="sql.shop.test", not_found="No such page")
    seen = []
    for s in (one, two):
        p = s.pages
        answers = [s.ask(x, key=s.key) for x in ("/", p.notes, p.config, p.inner, p.list, p.maze, "/x")]
        heads = {line for a in answers for line in s.decoy.wire(a).split(b"\r\n\r\n")[0].decode().split("\r\n")[1:]} - {"X-Robots-Tag: noindex, nofollow", "Connection: close"}
        text = b"\n".join(a.body for a in answers).decode()
        seen.append(({h for h in heads if not h.startswith("Content-")}, {p.notes, p.config, p.inner, p.list, p.maze}, set(re.findall(r"<title>(.*?)</title>", text)[:1]), {s.key[:4]}, set(s.bundle["look"]["words"]) & set(re.findall(r"[a-z]+", text)), {s.pages.missing.body}))
    assert all(a and b and not a & b for a, b in zip(*seen))


# ---------- pages ----------

def pages_of(s) -> list[bytes]:
    p = s.pages
    first = p.answer("GET", p.maze, "", b"", True)
    move = json.dumps({"at": json.loads(first.body)["at"], "go": "east"}).encode()
    return [p.answer(m, path, q, b, True).body for m, path, q, b in (("GET", "/", "", b""), ("GET", p.notes, "", b""), ("GET", p.config, "", b""), ("GET", p.inner, "", b""), ("GET", p.list, "", b""),
                                                                     ("GET", p.list, json.loads(p.answer("GET", p.list, "", b"", True).body)["next"].partition("?")[2], b""), ("GET", p.maze, "", b""), ("POST", p.maze, "", move))]


def test_the_same_path_gives_the_same_page_after_a_restart(tmp_path):
    s = bundled(tmp_path)
    before = pages_of(s)
    s.start()
    assert pages_of(s) == before
    s.build()
    assert not set(pages_of(s)) & set(before[1:]) and s.pages.notes.encode() not in before[0]


def test_the_way_leads_from_the_front_to_the_login_of_the_database(tmp_path):
    """What a visitor reads is enough for each next step, and without the credential the console is closed."""
    s = bundled(tmp_path)
    link = lambda a, n=0: re.findall(rb'href="([^"]+)"', a.body)[n].decode()
    notes = link(s.ask("/"))
    config_page = s.ask(link(s.ask(notes))).body.decode()
    key, inner = re.search(r"key = (\S+)", config_page)[1], re.search(r"path = (\S+)", config_page)[1]
    assert LOOK["key_header"] in config_page and [s.ask(x).status for x in (inner, inner + "anything", s.pages.list, s.pages.maze)] == [401] * 4
    assert s.ask(inner).body == s.ask(s.pages.list).body
    assert s.ask(link(s.ask(inner, key=key)), key=key).status == 200
    assert s.ask(s.bundle["probe"]).body == s.ask("/robots.txt").body == s.ask("/admin").body and s.ask("/admin").status == 404


def test_the_list_has_no_last_page(tmp_path):
    p = bundled(tmp_path).pages
    query, seen = "", set()
    for _ in range(5000):
        d = json.loads(p.answer("GET", p.list, query, b"", True).body)
        assert len(d["items"]) == 20 and list(d["items"][0]) == LOOK["fields"]
        query = d["next"].partition("?")[2]
        seen.add(query)
    assert len(seen) == 5000
    token = query.partition("=")[2]
    for bad in (token[:-1] + ("A" if token[-1] != "A" else "Q"), "1", "", "é", token + "A", "A" * 500, token + "&cursor=" + token):
        assert p.answer("GET", p.list, "cursor=" + bad, b"", True).status == 400, bad


def test_no_page_is_longer_than_the_limit(tmp_path):
    s = bundled(tmp_path, words=[w.ljust(16, "x") for w in WORDS], fields=[f"{i}".join("abcdefgh")[:16].replace("0", "o") for i in range(1, 9)])
    p = s.pages
    assert all(300 < len(s.decoy.wire(p.answer("GET", x, "", b"", True))) <= 8192 for x in (p.notes, p.config, p.inner, p.list, p.maze))


class Walk:
    def __init__(self, pages):
        self.p, self.at = pages, json.loads(pages.answer("GET", pages.maze, "", b"", True).body)

    def go(self, way, at=None):
        a = self.p.answer("POST", self.p.maze, "", json.dumps({"at": at or self.at["at"], "go": way}).encode(), True)
        self.at, self.level = json.loads(a.body), a.level
        return self.at

    def search(self, rooms: int, level: int) -> tuple[dict, int, bool]:
        """Goes into every room that it finds, nearest first. (the room behind the exit or {}, steps to it, whether there is a way left)."""
        queue, names = [(self.at, 0)], {self.at["at"]}
        while queue and len(names) < rooms:
            room, far = queue.pop(0)
            for way in room["doors"]:
                new = self.go(way, room["at"])
                if self.level != level:
                    return new, far + 1, True
                if new["at"] not in names:
                    names.add(new["at"])
                    queue.append((new, far + 1))
        return {}, len(names), bool(queue)


def test_the_maze_opens_twice_and_then_never_ends(tmp_path):
    s = bundled(tmp_path)
    w = Walk(s.pages)
    second, steps, _ = w.search(10_000, 1)
    assert 2 <= steps <= 4 and s.bundle["shown"]["database"] not in json.dumps(second)
    w.at = second
    third, steps, _ = w.search(10_000, 2)
    assert steps == 6 and s.bundle["shown"]["database"] in third["note"] and "last room" in third["note"]
    w.at = third
    end, rooms, more = w.search(50_000, 3)
    assert not end and rooms >= 50_000 and more and w.p.exit_of(3) is None
    assert set(third) == {"room", "doors", "at", "note"} and set(w.go(third["doors"][0], third["at"])) == {"room", "doors", "at"}, "no place and no size"


def test_a_forged_place_in_the_maze_is_refused(tmp_path):
    p = bundled(tmp_path).pages
    at, cursor = json.loads(p.answer("GET", p.maze, "", b"", True).body)["at"], json.loads(p.answer("GET", p.list, "", b"", True).body)["next"].partition("=")[2]
    for body in ({"at": at[:-2] + "AA", "go": "east"}, {"at": cursor, "go": "east"}, {"at": at, "go": "up"}, {"at": at, "go": ["east"]}, {"at": 1, "go": "east"}, {"go": "east"}, [], 1, "x"):
        assert p.answer("POST", p.maze, "", json.dumps(body).encode(), True) == p.refused
    for raw in (b"", b"[" * 1000, b"\xff", b"{"):
        assert p.answer("POST", p.maze, "", raw, True) == p.refused
    assert p.answer("POST", p.maze, "", json.dumps({"at": at, "go": "east"}).encode(), False) == p.locked


def test_nobody_is_shut_in_and_both_sides_see_the_same_door(tmp_path):
    bundle = bundled(tmp_path).bundle
    for i in range(30):
        p = Pages(bundle | {"seed": f"{i:064x}"})
        doors = {(x, y, go) for x in range(-12, 13) for y in range(-12, 13) for go in GO if p._door(3, x, y, go)}
        back = {"north": "south", "south": "north", "east": "west", "west": "east"}
        assert all((x + GO[go][0], y + GO[go][1], back[go]) in doors for x, y, go in doors if abs(x + GO[go][0]) < 13 and abs(y + GO[go][1]) < 13)
        assert all((x, y, "east") in doors for x in range(-12, 13) for y in range(-12, 13, 2)) and all((x, y, "north") in doors for x in range(-12, 13, 4) for y in range(-12, 13))
        assert 0 < sum(go == "north" for *_, go in doors) < 25 * 25, "some walls"


def test_no_answer_can_be_run(tmp_path):
    s = bundled(tmp_path)
    p = s.pages
    answers = [s.ask(t, key=k, method=m, body=b) for t in ("/", p.notes, p.config, p.inner, p.list, p.maze, "/x.sh", "/a.zip", "/%00", p.list + "?cursor=x") for k in ("", s.key) for m in ("GET", "HEAD", "POST", "PUT", "OPTIONS") for b in (b"", b"{}")]
    heads = [s.decoy.wire(a).partition(b"\r\n\r\n")[0].decode().lower() for a in answers]
    assert {a.kind.partition(";")[0] for a in answers} == {"text/html", "application/json", "text/plain"} and {a.status for a in answers} == {200, 400, 401, 404}
    assert all("connection: close" in h and "x-robots-tag: noindex, nofollow" in h and not re.search(r"disposition|encoding|location|set-cookie|refresh", h) for h in heads)
    assert not any(re.search(rb"(?i)<script|<iframe|javascript:|\son\w+=|data:|<form|<input", a.body) for a in answers), "nothing that runs, and no field for a password"
    assert not any(a.body.startswith((b"PK", b"\x1f\x8b", b"#!", b"MZ", b"\x7fELF")) for a in answers)
