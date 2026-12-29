"""K16 detection, K17 containment, K18 decisions, K19 labels, K21 phishing, console."""
import io

import pytest

from content_labeling import labels


# ---------- K19 ----------

@pytest.mark.parametrize("fmt,src", [("md", "# 标题\n正文\n"), ("html", "<html><head><title>x</title></head><body><p>正文</p></body></html>")])
def test_label_text(fmt, src):
    out = labels.mark_text(src, fmt, "corp")
    r = labels.read_text(out, fmt)
    assert r["visible"] and r["signature"] and r["meta"]["Label"] == "1"
    assert not labels.read_text(out.replace("正文", "改过"), fmt)["signature"]
    assert not labels.read_text(src, fmt)["visible"]
    with pytest.raises(labels.LabelError):
        labels.mark_text(out, fmt, "corp")


@pytest.mark.parametrize("fmt", ["PNG", "JPEG"])
def test_label_image(fmt):
    from PIL import Image
    try:
        labels._font(12)
    except labels.LabelError:
        pytest.skip("no CJK font")
    b = io.BytesIO()
    Image.new("RGB", (400, 300), "white").save(b, fmt)
    out = labels.mark_image(b.getvalue(), "公司")
    r = labels.read_image(out)
    assert r["signature"] and r["meta"]["ContentProducer"] == "公司"
    img = Image.open(io.BytesIO(out)).convert("RGB")
    assert img.getpixel((5, 5)) == (255, 255, 255) and sum(img.getpixel((398, 298))) < 400
    again = io.BytesIO()
    Image.open(io.BytesIO(out)).save(again, fmt)  # an ordinary re-save loses the metadata: the known limit of hidden labels
    assert labels.read_image(again.getvalue())["meta"] is None
    with pytest.raises(labels.LabelError):
        s = io.BytesIO()
        Image.new("RGB", (30, 30)).save(s, fmt)
        labels.mark_image(s.getvalue(), "x")
