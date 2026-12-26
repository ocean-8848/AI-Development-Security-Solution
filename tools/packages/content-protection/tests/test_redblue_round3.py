"""Red-blue round 3: each attack the red team reproduced, and the normal use the fix must still let through."""
import io
import zipfile

import pytest
from starlette.testclient import TestClient

from content_protection import content_guard, data_classification
from inspection_runtime.state_store import Audit
from tool_testing.growth import assert_linear

TOKEN = "g" * 24


# ---------- 2. K08 guard: HTML5 comments, srcdoc, unclosed quotes, CSS; the HTTP service ----------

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


def _docx(xml: str | bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", xml)
    return buf.getvalue()


W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'


# ---------- 4. K10 DLP: Office XML, entities, exact match with spaces ----------

def test_entity_encoded_secret_in_docx_is_found(tmp_path):
    p = tmp_path / "a.docx"
    p.write_bytes(_docx(f"<w:document {W}><w:body><w:p><w:r><w:t>&#115;k-ant-api03-1234567890abcdefghijklmnop12345</w:t></w:r></w:p></w:body></w:document>"))
    text = data_classification.extract(p)
    assert "sk-ant-api03-1234567890" in text and data_classification.classify(text).level != "L1"


@pytest.mark.parametrize("xml", [
    '<?xml version="1.0"?><!DOCTYPE d [<!ENTITY a "aaaaaaaaaa">]><d>&a;</d>',
    '<d><!doctype x></d>',
    "<d><unclosed></d>",
    "<" * 1000,
])
def test_bad_office_xml_fails_closed(tmp_path, xml):
    p = tmp_path / "a.docx"
    p.write_bytes(_docx(xml))
    assert data_classification.extract(p) is None


def test_docx_with_many_lt_signs_is_linear(tmp_path):
    def run(n):
        p = tmp_path / f"{n}.docx"
        p.write_bytes(_docx("<" * n))
        assert len(p.read_bytes()) < 50_000 and data_classification.extract(p) is None
        return lambda: data_classification.extract(p)
    assert_linear(run, 10_000_000, stops_early=True)  # the parser ends at the second sign


def test_large_valid_docx_is_linear():
    def run(n):
        data = _docx(f"<w:document {W}><w:body>" + "<w:p><w:r><w:t>hello world</w:t></w:r></w:p>" * n + "</w:body></w:document>")
        assert data_classification.office_text(data).count("hello world") == n
        return lambda: data_classification.office_text(data)
    assert_linear(run, 200_000)


def test_office_text_keeps_the_reading_order():
    assert data_classification.office_text(_docx("<p>A<b>B<i>I</i>J</b>C</p><!-- c -->")) == "ABIJC\n"


def test_decompressed_size_is_capped(tmp_path):
    p = tmp_path / "a.docx"
    p.write_bytes(_docx(f"<w:document {W}>" + " " * 2_000_000 + "</w:document>"))
    with zipfile.ZipFile(p) as z:
        assert data_classification.office_text(p.read_bytes(), limit=1_000_000) is None and z.infolist()[0].file_size > 1_000_000


def test_normal_office_files_are_read(tmp_path):
    p = tmp_path / "a.docx"
    p.write_bytes(_docx(f"<w:document {W}><w:body><w:p><w:r><w:t>Q3 &amp; Q4 plan</w:t></w:r></w:p>"
                        f"<w:p><w:r><w:t>next line</w:t></w:r></w:p></w:body></w:document>"))
    assert data_classification.extract(p).split() == ["Q3", "&", "Q4", "plan", "next", "line"]


def test_exact_match_with_spaces():
    data_classification.register_table("customers", "name,phone\nJohn Smith,138 0013 8000\nAda Lovelace,139-0000-1111\n", "phone", ["name"], "L3")
    for text in ("Customer John Smith phone 138 0013 8000", "Ada  Lovelace (139) 0000 1111", "John Smith: 13800138000"):
        assert data_classification.match_rows(text), text
    assert not data_classification.match_rows("John Smith called about the 138 rooms on floor 0013")
    assert not data_classification.match_rows("Smith John 8000 0013 138")


def test_exact_match_is_linear():
    data_classification.register_table("customers", "name,phone\nJohn Smith,138 0013 8000\n", "phone", ["name"], "L3")
    def run(n):
        text = "ab " * n
        return lambda: data_classification.match_rows(text)
    assert_linear(run, 300_000)
