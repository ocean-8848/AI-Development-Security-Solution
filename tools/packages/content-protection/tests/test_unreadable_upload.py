"""A picture is not text: the check says that it cannot look, and does not call it public."""
from argparse import ArgumentParser

import pytest

from content_protection import data_classification


@pytest.mark.parametrize("name,data", [("a.png", b"\x89PNG\r\n\x1a\nIHDR"), ("photo", b"\xff\xd8\xff\xe0JFIF"), ("b.txt", b"GIF89a..."), ("c.webp", b"RIFF1234WEBPVP8 "),
                                       ("scan.pdf", b"%PDF-1.7\n1 0 obj"), ("d.heic", b"plain")])
def test_a_picture_needs_a_person(tmp_path, capsys, name, data):
    (tmp_path / name).write_bytes(data)
    p = ArgumentParser()
    data_classification.arguments(p)
    a = p.parse_args(["check", str(tmp_path / name)])
    assert a.fn(a) == 2 and "无法检查，转人工" in capsys.readouterr().out


def test_text_is_still_read(tmp_path):
    (tmp_path / "a.md").write_text("GIF 是图片格式。")
    assert data_classification.extract(tmp_path / "a.md") == "GIF 是图片格式。"
