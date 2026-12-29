"""K19 labels for AI-generated content: a visible label and an `AIGC` metadata entry, signed. Text, Markdown, HTML, PNG and JPEG.

The metadata fields follow public descriptions of GB 45438-2025. Check the standard itself before you claim compliance.
"""
from __future__ import annotations

import base64
import html
import io
import json
import os
import re
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from inspection_runtime import local_keys
from inspection_runtime.state_store import canonical, emit, new_id, sha

TEXT = "本内容由人工智能生成"
SHORT = "AI生成"
FONTS = ["/System/Library/Fonts/PingFang.ttc", "/System/Library/Fonts/STHeiti Medium.ttc", "/System/Library/Fonts/Hiragino Sans GB.ttc",
         "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
         "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc", "C:/Windows/Fonts/msyh.ttc"]
_MD = re.compile(r"\A---\n[\s\S]*?^AIGC: '(?P<j>.*)'\n[\s\S]*?^---\n", re.M)
_HTML = re.compile(r"<meta name=\"AIGC\" content=\"(?P<j>[^\"]*)\">\n?")


class LabelError(ValueError):
    pass


def _meta(body: bytes, producer: str, kind: str = "1") -> dict:
    """Label: 1 generated, 2 possibly generated, 3 suspected. ReservedCode1 carries our signature over the content and the fields."""
    m = {"Label": kind, "ContentProducer": producer, "ProduceID": new_id("GEN"), "ReservedCode1": "", "ContentPropagator": "", "PropagateID": "",
         "ReservedCode2": ""}
    m["ReservedCode1"] = base64.b64encode(local_keys.signing_key().sign(canonical([m, sha(body)]).encode())).decode()
    return m


def _valid(m: dict, body: bytes) -> bool:
    try:
        local_keys.public_key().verify(base64.b64decode(m.get("ReservedCode1", "")), canonical([{**m, "ReservedCode1": ""}, sha(body)]).encode())
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def mark_text(text: str, fmt: str, producer: str) -> str:
    """fmt: txt, md or html. The visible label is at the start."""
    if read_text(text, fmt)["visible"]:
        raise LabelError("内容已有标识")
    if fmt == "txt":
        return f"【{TEXT}】\n\n{text}"
    if fmt == "md":
        body = f"> {TEXT}\n\n{text}"
        m = canonical(_meta(body.encode(), producer)).replace("'", "\\u0027")  # valid JSON and valid in a quoted YAML string
        return f"---\nAIGC: '{m}'\n---\n{body}" if not text.startswith("---\n") else _raise("文件已有 front matter，请先移走")
    if fmt == "html":
        banner = f'<p role="note" class="aigc-label">{TEXT}</p>'
        if not (b := re.search(r"<body[^>]*>", text, re.I)) or not (h := re.search(r"<head[^>]*>", text, re.I)):
            raise LabelError("HTML 需要 head 和 body")
        body = text[:b.end()] + banner + text[b.end():]
        return body[:h.end()] + f'<meta name="AIGC" content="{html.escape(canonical(_meta(body.encode(), producer)))}">\n' + body[h.end():]
    raise LabelError(f"不支持的格式：{fmt}")


def _raise(msg: str):
    raise LabelError(msg)


def read_text(text: str, fmt: str) -> dict:
    visible = bool(re.search(r"(人工智能|AI)\s*(辅助)?(生成|合成)", text[:2000] + text[-500:]))
    rx = {"md": _MD, "html": _HTML}.get(fmt)
    if rx and (m := rx.search(text)):
        try:
            meta = json.loads(html.unescape(m["j"]) if fmt == "html" else m["j"])
        except ValueError:
            return {"visible": visible, "meta": None, "signature": False}
        body = text[m.end():] if fmt == "md" else text[:m.start()] + text[m.end():]
        return {"visible": visible, "meta": meta, "signature": _valid(meta, body.encode())}
    return {"visible": visible, "meta": None, "signature": False}


def _font(size: int):
    from PIL import ImageFont
    for f in [os.environ.get("ADSS_FONT", ""), *FONTS]:
        if f and Path(f).is_file():
            return ImageFont.truetype(f, size)
    raise LabelError("没有找到中文字体。用 ADSS_FONT 指定字体文件")


def mark_image(data: bytes, producer: str) -> bytes:
    """Text height at least 5% of the shorter side, on a dark strip, so the label is readable on any picture."""
    from PIL import Image, ImageDraw, PngImagePlugin
    img = Image.open(io.BytesIO(data))
    fmt = img.format
    if fmt not in ("PNG", "JPEG"):
        raise LabelError(f"不支持的图片格式：{fmt}")
    if min(img.size) < 64:
        raise LabelError("图片太小，放不下可读的标识")
    icc = img.info.get("icc_profile")
    img = img.convert("RGB" if fmt == "JPEG" else "RGBA")
    h = max(14, round(min(img.size) * 0.06))
    font, strip = _font(h), Image.new("RGBA", img.size, (0, 0, 0, 0))
    d = ImageDraw.Draw(strip)
    x0, y0, x1, y1 = d.textbbox((0, 0), SHORT, font=font)
    w, pad = x1 - x0, h // 3
    X, Y = img.width - w - 2 * pad, img.height - (y1 - y0) - 2 * pad
    d.rectangle((X, Y, img.width, img.height), fill=(0, 0, 0, 170))
    d.text((X + pad - x0, Y + pad - y0), SHORT, font=font, fill=(255, 255, 255, 255))
    img = Image.alpha_composite(img.convert("RGBA"), strip)
    buf, extra = io.BytesIO(), {"icc_profile": icc} if icc else {}
    if fmt == "PNG":
        info = PngImagePlugin.PngInfo()
        info.add_itxt("AIGC", canonical(_meta(_pixels(img), producer)))
        img.save(buf, "PNG", pnginfo=info, **extra)
        return buf.getvalue()
    img.convert("RGB").save(buf, "JPEG", quality=92, **extra)
    raw = buf.getvalue()
    meta = html.escape(canonical(_meta(_pixels(Image.open(io.BytesIO(raw))), producer)), quote=True)
    xmp = (f'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description xmlns:TC260="http://www.tc260.org.cn/ns/AIGC/1.0/" TC260:AIGC="{meta}"/></rdf:RDF></x:xmpmeta>').encode()
    seg = b"http://ns.adobe.com/xap/1.0/\x00" + xmp
    return raw[:2] + b"\xff\xe1" + (len(seg) + 2).to_bytes(2, "big") + seg + raw[2:]


def _pixels(img) -> bytes:
    i = img.convert("RGB")
    return f"{i.width}x{i.height}:".encode() + i.tobytes()


def read_image(data: bytes) -> dict:
    """The visible label cannot be read back without OCR, so only the metadata counts here."""
    from PIL import Image
    img = Image.open(io.BytesIO(data))
    img.load()
    raw = img.info.get("AIGC")
    if not raw and (m := re.search(rb'TC260:AIGC="([^"]*)"', data[:200_000])):
        raw = html.unescape(m[1].decode("utf-8", "replace"))
    try:
        meta = json.loads(raw) if raw else None
    except ValueError:
        meta = None
    return {"visible": None, "meta": meta, "signature": bool(meta) and _valid(meta, _pixels(img))}


def mark(src: Path, dst: Path, producer: str) -> None:
    ext = src.suffix.lower().lstrip(".")
    if ext in ("png", "jpg", "jpeg"):
        dst.write_bytes(mark_image(src.read_bytes(), producer))
    else:
        dst.write_text(mark_text(src.read_text("utf-8"), {"htm": "html", "markdown": "md"}.get(ext, ext), producer), "utf-8")
    emit("content_labelled", "label", file=dst.name, format=ext, producer=producer)


def read(p: Path) -> dict:
    ext = p.suffix.lower().lstrip(".")
    if ext in ("png", "jpg", "jpeg"):
        return read_image(p.read_bytes())
    return read_text(p.read_text("utf-8", "replace"), {"htm": "html", "markdown": "md"}.get(ext, ext))


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("mark")
    x.add_argument("src", type=Path), x.add_argument("dst", type=Path), x.add_argument("--producer", required=True)
    s.add_parser("check").add_argument("path", type=Path, nargs="+")

    def go(a) -> int:
        if a.action == "mark":
            mark(a.src, a.dst, a.producer)
            return 0
        bad = 0
        for f in a.path:
            r = read(f)
            ok = r["visible"] is not False and (r["signature"] or f.suffix == ".txt")
            bad += not ok
            visible = {None: "需要人工查看", True: "有", False: "没有"}[r["visible"]]
            print(f"{'✅' if ok else '⛔'} {f}  显式标识 {visible}  元数据 {'有' if r['meta'] else '没有'}  签名 {'有效' if r['signature'] else '无效或没有'}")
        return 2 if bad else 0
    p.set_defaults(fn=go)
