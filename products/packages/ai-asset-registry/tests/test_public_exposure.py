"""What an outside scan found, beside the registry. The lines have the fields that nuclei v3 (-jsonl) and httpx v1 (-json) write."""
import json

import pytest

from ai_asset_registry import asset_intake

OWNERS = {"business": "biz", "technical": "dev"}


def nuclei(url="", **more):
    return {"template-id": "ollama-detect", "info": {"name": "Ollama"}, "type": "http", "url": url, "matched-at": url, "timestamp": "2026-12-01T00:00:00Z", "matcher-status": True, **more}


def httpx(url, **more):
    return {"timestamp": "2026-12-01T00:00:00Z", "url": url, "input": "x", "title": "Chat", "tech": ["Dify"], "words": 1, "lines": 1, "status_code": 200, "content_length": 5, "failed": False, **more}


def card(name, **more):
    return asset_intake.add({"type": "app", "name": name, "owners": OWNERS, **more})


@pytest.fixture
def scan(tmp_path, person):
    def run(*lines):
        f = tmp_path / "scan.jsonl"
        f.write_text("\n".join(x if isinstance(x, str) else json.dumps(x) for x in lines) + "\n")
        return person("ai-asset-registry", "public-services", f)
    return run


def buckets(*lines):
    from ai_asset_registry import public_exposure
    services, unclear, _ = public_exposure.read("\n".join(map(json.dumps, lines)))
    got = public_exposure.compare(services, [{**r, "valid": True} for r in asset_intake.listing()])
    return {k: v for k, v in {**got, "unclear": unclear}.items() if v}


def test_unregistered_and_internal_but_public(scan):
    card("internal", exposure="internal", endpoints=["https://bot.example.com"])
    card("older internal", public=False, endpoints=["llm.example.com:11434"])
    card("unanswered", endpoints=["https://q.example.com"])
    code, out = scan(httpx("https://bot.example.com"), nuclei("http://llm.example.com:11434", **{"matched-at": "http://llm.example.com:11434/api/tags"}), httpx("https://new.example.com"), httpx("https://q.example.com"))
    assert code == 1
    unregistered, internal, unanswered = (out.index(x) for x in ("没有登记的公网服务", "登记为内部", "没有回答是否公开"))
    assert unregistered < out.index("new.example.com") < internal < out.index("bot.example.com") and internal < out.index("llm.example.com:11434") < unanswered < out.index("q.example.com")


def test_registered_and_public_is_the_only_silent_case(scan, monkeypatch):
    aid = card("open", public=True, endpoints=["https://chat.example.com/"])
    code, out = scan(httpx("https://chat.example.com"))
    assert code == 1 and "批准现在无效" in out and aid in out
    monkeypatch.setattr(asset_intake, "validity", lambda *a: asset_intake.Validity(True, "valid", "有效"))
    assert scan(httpx("https://chat.example.com"))[0] == 0
    card("old card")
    code, out = scan(httpx("https://chat.example.com"))
    assert code == 1 and "没有写地址" in out and "old card" in out


@pytest.mark.parametrize("endpoint,found,same", [
    ("https://a.example.com", "https://A.example.com.:443/x", True), ("a.example.com", "http://a.example.com", True), ("a.example.com", "http://a.example.com:11434", False),
    ("https://a.example.com", "https://a.example.com.evil.test", False), ("https://例子.example", "https://xn--fsqu00a.example", True), ("https://[2001:db8:0::1]:8443", "https://[2001:db8::1]:8443", True),
    ("2001:db8::1", "https://[2001:db8::1]", True), ("https://a.example.com/chat", "https://a.example.com/chat/v1", True), ("https://a.example.com/.hidden", "https://a.example.com//.hidden/x", True)])
def test_addresses(endpoint, found, same):
    card("a", public=True, endpoints=[endpoint])
    assert ("unregistered" not in buckets(httpx(found))) is same


@pytest.mark.parametrize("path", ["", "/chatter", "/chat/../admin", "/chat/%2e%2e/admin"])
def test_another_path_on_a_registered_address_goes_to_a_person(path):
    card("a", public=True, endpoints=["https://a.example.com/chat"])
    got = buckets(httpx("https://a.example.com/chat"), httpx("https://a.example.com" + path))
    assert list(got) == ["other_path", "expected"] and "AI-APP-0001" in str(got["other_path"])


def test_a_service_on_another_port_names_the_neighbour():
    card("a", public=True, endpoints=["https://a.example.com"])
    assert "AI-APP-0001" in str(buckets(httpx("http://a.example.com:11434"))["unregistered"])


def test_nuclei_takes_the_port_that_answered_and_not_the_place_of_a_redirect():
    tcp = nuclei("", type="tcp", host="db.example.com", port="80", **{"matched-at": "db.example.com:6379"})
    moved = nuclei("https://a.example.com", **{"matched-at": "https://login.example.net/start"})
    ssl = nuclei("", type="ssl", host="s.example.com", port="8443", **{"matched-at": "s.example.com:8443"})
    assert [x["address"] for x in buckets(tcp, moved, ssl)["unregistered"]] == ["a.example.com:443", "db.example.com:6379", "s.example.com:8443"]


@pytest.mark.parametrize("line", ["not json", "[]", "7", '{"url": "https://a.example.com"}', json.dumps(nuclei("", type="dns", host="a.example.com")), json.dumps(httpx("https://")), json.dumps(httpx("https://a.example.com:99999")),
                                  json.dumps(httpx(7)), json.dumps(httpx("https://a.example.com", failed="no")),
                                  '{"url": "a.example.com", "port": 1e999, "status_code": 200, "failed": false}', json.dumps(httpx("a.example.com", port=443.7)), json.dumps(httpx("a.example.com", port=True)), json.dumps(httpx("https://a.example.com:0")),
                                  json.dumps(httpx("https://a\ud800.example.com")), '{"a":' * 100000])
def test_a_line_that_cannot_be_judged_is_reported(scan, line, monkeypatch):
    card("open", public=True, endpoints=["https://ok.example.com"])
    monkeypatch.setattr(asset_intake, "validity", lambda *a: asset_intake.Validity(True, "valid", "有效"))
    code, out = scan(httpx("https://ok.example.com"), line)
    assert code == 1 and "第 2 行" in out and "登记为公开，批准有效" in out


def test_no_hit_is_not_a_service_and_an_empty_scan_proves_nothing(scan):
    code, out = scan(httpx("https://a.example.com", failed=True, status_code=0), nuclei("https://b.example.com", **{"matcher-status": False}))
    assert code == 1 and "不能证明" in out and "没有登记的公网服务" not in out
    assert scan("")[0] == 3 and scan("[", "]")[0] == 3


def test_a_card_address_that_cannot_be_read_and_a_public_asset_that_was_not_seen(scan):
    card("odd", public=True, endpoints=["*.example.com"]), card("quiet", public=True, endpoints=["https://quiet.example.com"])
    code, out = scan(httpx("https://x.example.com"))
    assert code == 1 and "odd" in out[out.index("地址看不懂"):] and "quiet" in out[out.index("扫描没有发现"):]


def test_a_retired_asset_that_still_answers(scan):
    aid = card("gone", public=True, endpoints=["https://gone.example.com"])
    with asset_intake.db() as c:
        c.execute("UPDATE assets SET state='retired'")
    code, out = scan(httpx("https://gone.example.com"))
    assert code == 1 and aid in out[out.index("批准现在无效"):]


def test_text_from_outside_cannot_steer_the_terminal(scan):
    code, out = scan(httpx("https://u:secret@x.example.com/a?token=secret", title="\x1b[2Jhi"))
    assert "\x1b" not in out and "secret" not in out


@pytest.mark.parametrize("url", ["https://admin:hunter2#x@h.example.com/", "https://u:hunter2/ss@h.example.com", "https://u:2222/hunter2@h.example.com", "https://u:hunter2℀@h.example.com", "https://u:hunter2@[h.example.com", "https://u:hunter2@h.example.com:99999"])
def test_no_part_of_a_password_is_printed(scan, url):
    card("a", public=True, endpoints=[url]), card("b", public=True, endpoints=[{"url": url}])
    out = scan(httpx(url), httpx("https://ok.example.com"))[1]
    assert "第 1 行" in out and "地址看不懂" in out and "hunter2" not in out and "2222" not in out


@pytest.mark.parametrize("said", ["internal", "partner"])
def test_the_finer_answer_counts_as_internal_too(said):
    card("a", exposure=said, endpoints=["https://a.example.com"])
    assert list(buckets(httpx("https://a.example.com"))) == ["internal"]


def test_the_path_of_a_redirect_is_not_the_path_of_the_service():
    moved = nuclei("https://a.example.com/chat", **{"matched-at": "https://login.example.net:8443/start"})
    assert [(x["address"], x["paths"]) for x in buckets(moved)["unregistered"]] == [("a.example.com:443", ["/chat"])]


def test_a_card_address_that_is_a_login_without_a_host_is_not_printed(scan):
    card("a", public=True, endpoints=["bob:hunter2"])
    out = scan(httpx("https://ok.example.com"))[1]
    assert "地址看不懂" in out and "hunter2" not in out
