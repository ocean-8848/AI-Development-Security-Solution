"""Red-blue round 5: each attack the red team reproduced, and the normal use the fix must still let through."""
import io
import zipfile

import pytest

from content_protection import data_classification
from tool_testing.growth import assert_linear


def _docx(xml: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", xml)
    return buf.getvalue()


BOMB = ('<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE d [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">'
        '<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;"><!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;">]><d>&d;</d>')


# ---------- 2. K10 DLP: DTD in UTF-16, text in attributes, output size ----------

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
