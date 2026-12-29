"""K10: secrets inside Office files, exact matches with spaces, and files that are built to be slow or huge. Each attack here used to work. The normal use beside it must still pass."""

import io
import zipfile

import pytest

from content_protection import data_classification
from tool_testing.growth import assert_linear


def _docx(xml: str | bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", xml)
    return buf.getvalue()


W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'


# ---------- K10 DLP: Office XML, entities, exact match with spaces ----------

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


BOMB = ('<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE d [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">'
        '<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;"><!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;">]><d>&d;</d>')


# ---------- K10 DLP: DTD in UTF-16, text in attributes, output size ----------

@pytest.mark.parametrize("xml", [
    BOMB.encode("utf-16"),
    BOMB.encode("utf-16-le"),
    BOMB.replace("UTF-16", "UTF-8").encode(),
    '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE d SYSTEM "http://evil.example/x.dtd"><d/>'.encode("utf-16"),
    '<?xml version="1.0"?><d>&undefined;</d>'.encode(),
    BOMB.encode("utf-32"),
])
def test_dtd_in_any_encoding_is_refused(xml):
    assert data_classification.office_text(_docx(xml)) is None


def test_secret_in_an_attribute_is_found():
    xml = b'<w:p xmlns:w="urn:w" xmlns:v="urn:v"><v:textpath string="sk-ant-api03-1234567890abcdefghijklmnop12345"/></w:p>'
    text = data_classification.office_text(_docx(xml))
    assert "sk-ant-api03-1234567890" in text and data_classification.classify(text).level != "L1"


def test_utf16_document_is_read_normally():
    xml = '<?xml version="1.0" encoding="UTF-16"?><w:document xmlns:w="urn:w"><w:p><w:t>你好 Q3 计划</w:t></w:p></w:document>'.encode("utf-16")
    assert data_classification.office_text(_docx(xml)).strip() == "你好 Q3 计划"


def test_text_size_is_capped():
    xml = b"<d>" + b"<p>" + b"x" * 2_000_000 + b"</p></d>"
    assert data_classification.office_text(_docx(xml), text_limit=1_000_000) is None
    assert len(data_classification.office_text(_docx(xml))) > 2_000_000


def test_attribute_reading_does_not_add_noise_to_normal_files():
    xml = (b'<w:document xmlns:w="urn:w"><w:p w:rsidR="00A1B2C3"><w:pPr><w:pStyle w:val="Heading1"/></w:pPr>'
           b'<w:r><w:t xml:space="preserve">Hello world</w:t></w:r></w:p></w:document>')
    text = data_classification.office_text(_docx(xml))
    assert "Hello world" in text and "00A1B2C3" not in text and data_classification.classify(text).level == "L1"


def test_many_lt_signs_and_large_files_stay_linear():
    def signs(n):
        data = _docx(b"<" * n)
        assert data_classification.office_text(data) is None
        return lambda: data_classification.office_text(data)

    def paragraphs(n):
        data = _docx(b'<w:document xmlns:w="urn:w"><w:body>' + b"<w:p><w:r><w:t>hello world</w:t></w:r></w:p>" * n + b"</w:body></w:document>")
        assert data_classification.office_text(data).count("hello world") == n
        return lambda: data_classification.office_text(data)
    assert_linear(signs, 10_000_000, stops_early=True)  # the parser ends at the second sign
    assert_linear(paragraphs, 200_000)


def test_classify_uses_both_readings():
    """One number is only visible in the raw text, the other only after invisible characters are removed."""
    r = data_classification.classify("7\u200b13800138000 and 139\u200b0013\u200b9000")
    assert "13800138000" not in r.clean and "13900139000" not in data_classification.normalise(r.clean) and r.level == "L3"
