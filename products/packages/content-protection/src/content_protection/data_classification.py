"""K10 DLP beyond patterns: exact data match, document and code fingerprints, upload inspection, consistent masking.

Only keyed hashes of registered material are stored. The originals stay where they are.
"""
from __future__ import annotations

import csv
import hmac
import io
import json
import os
import re
import unicodedata
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from human_approval import reviewers
from inspection_runtime.data_types import SKIP_DIRS
from inspection_runtime.local_keys import derive
from inspection_runtime.state_store import db, emit
from security_policies.redaction import redact_sensitive
from security_policies.text_security import normalise

K, WINDOW = 18, 8            # characters per shingle; one of every WINDOW hashes is kept (winnowing)
MIN_HITS = 4                 # fingerprints that must match; one shared phrase is not a leak
SCHEMA = """CREATE TABLE IF NOT EXISTS fp_docs(id INTEGER PRIMARY KEY, name TEXT UNIQUE, level TEXT, kind TEXT, total INTEGER);
CREATE TABLE IF NOT EXISTS fp(hash INTEGER, doc INTEGER, PRIMARY KEY(hash, doc)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS edm(hash BLOB, dataset TEXT, field TEXT, row INTEGER, level TEXT, PRIMARY KEY(hash, dataset, field, row)) WITHOUT ROWID;"""
CODE = {".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".java", ".kt", ".rs", ".c", ".h", ".cpp", ".cs", ".rb", ".php", ".swift", ".sql", ".sh", ".vue", ".scala"}


class DlpError(ValueError):
    pass


# ---------- fingerprints ----------

def _squash(text: str) -> str:
    """Layout, case and punctuation do not matter; renamed spacing must not hide a copy."""
    return "".join(c for c in normalise(text).lower() if unicodedata.category(c)[0] in "LN")


def fingerprints(text: str) -> set[int]:
    s, key = _squash(text), derive("dlp-fp")
    if len(s) < K:
        return set()
    hashes = [int.from_bytes(hmac.digest(key, s[i:i + K].encode(), "sha256")[:7], "big") for i in range(len(s) - K + 1)]
    if len(hashes) <= WINDOW:
        return {min(hashes)}
    return {min(hashes[i:i + WINDOW]) for i in range(len(hashes) - WINDOW + 1)}


def _may_replace(what: str) -> str:
    """More fingerprints find more. To replace or lower what is there needs a person."""
    return reviewers.here(f"替换已登记的{what}", "security", "admin", "reviewer")


def register_text(name: str, text: str, level: str = "L3", kind: str = "document") -> int:
    if level not in ("L2", "L3", "L4"):
        raise DlpError("等级必须是 L2–L4")
    fps = fingerprints(text)
    if len(fps) < MIN_HITS:
        raise DlpError("内容太短，无法建立指纹")
    with db(SCHEMA) as c:
        if old := c.execute("SELECT id, level FROM fp_docs WHERE name=?", (name,)).fetchone():
            if level < old["level"] or {r[0] for r in c.execute("SELECT hash FROM fp WHERE doc=?", (old["id"],))} != fps:
                _may_replace("指纹")
            c.execute("DELETE FROM fp WHERE doc=?", (old[0],))
            c.execute("DELETE FROM fp_docs WHERE id=?", (old[0],))
        did = c.execute("INSERT INTO fp_docs(name,level,kind,total) VALUES(?,?,?,?)", (name, level, kind, len(fps))).lastrowid
        c.executemany("INSERT OR IGNORE INTO fp VALUES(?,?)", [(h, did) for h in fps])
    return len(fps)


def register_repo(root: Path, level: str = "L3") -> tuple[int, int]:
    """Fingerprint the source files of a repository. Returns (files, skipped because short)."""
    done = short = 0
    for cur, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS | {"dist", "build", "vendor", "third_party"}]
        for f in files:
            p = Path(cur) / f
            if p.suffix in CODE and not p.is_symlink() and p.stat().st_size < 500_000:
                try:
                    register_text(f"{root.resolve().name}/{p.relative_to(root)}", p.read_text("utf-8", "replace"), level, "code")
                    done += 1
                except DlpError:
                    short += 1
    emit("dlp_registered", "dlp", repo=root.resolve().name, files=done, level=level)
    return done, short


def match(text: str) -> list[dict]:
    fps = list(fingerprints(text))
    count: dict[int, int] = {}
    with db(SCHEMA) as c:
        for i in range(0, len(fps), 500):
            part = fps[i:i + 500]
            for r in c.execute(f"SELECT doc, count(*) n FROM fp WHERE hash IN ({','.join('?' * len(part))}) GROUP BY doc", part):
                count[r["doc"]] = count.get(r["doc"], 0) + r["n"]
        out = []
        for did, n in count.items():
            d = dict(c.execute("SELECT * FROM fp_docs WHERE id=?", (did,)).fetchone())
            if n >= MIN_HITS:
                out.append({"type": "fingerprint", "name": d["name"], "level": d["level"], "kind": d["kind"],
                            "of_document": round(n / d["total"], 2), "of_text": round(n / len(fps), 2)})
    return sorted(out, key=lambda h: -h["of_document"])


# ---------- exact data match ----------

def _cell(v: str) -> bytes | None:
    s = _squash(v)
    return hmac.digest(derive("dlp-edm"), s.encode(), "sha256")[:16] if len(s) >= 2 else None


def register_table(dataset: str, data: str, primary: str, support: list[str], level: str = "L3") -> int:
    """A customer table. A hit needs the primary field and one supporting field of the same row."""
    reader = csv.DictReader(io.StringIO(data))
    if missing := {primary, *support} - set(reader.fieldnames or []):
        raise DlpError(f"表中没有字段：{missing}")
    recs = [(h, dataset, f"{'*' if f == primary else ''}{f}", i, level)
            for i, row in enumerate(reader) for f in (primary, *support) if (h := _cell(row[f] or ""))]
    with db(SCHEMA) as c:
        old = {tuple(r) for r in c.execute("SELECT hash, field, level FROM edm WHERE dataset=?", (dataset,))}
        if old - {(h, f, level) for h, _, f, _, level in recs}:
            _may_replace("数据表")
        c.execute("DELETE FROM edm WHERE dataset=?", (dataset,))
        c.executemany("INSERT OR IGNORE INTO edm VALUES(?,?,?,?,?)", recs)
    emit("dlp_registered", "dlp", dataset=dataset, rows=len({r[3] for r in recs}), level=level)
    return len({r[3] for r in recs})


_GAP = re.compile(r"[ \t\-()/.]{1,3}")


def match_rows(text: str) -> list[dict]:
    norm = normalise(text)
    words = list(re.finditer(r"[A-Za-z0-9@._+-]{1,64}", norm))
    tokens = {m[0] for m in words if len(m[0]) >= 2}
    # A value written with spaces ("John Smith", "138 0013 8000") is one cell: join 2–4 neighbouring words that only a space,
    # hyphen or bracket separates. The cell was squashed the same way when it was registered.
    for i in range(len(words)):
        joined = words[i][0]
        for j in range(i + 1, min(i + 4, len(words))):
            if not _GAP.fullmatch(norm[words[j - 1].end():words[j].start()]):
                break
            joined += words[j][0]
            tokens.add(joined)
    for run in re.findall(r"[一-鿿]{2,}", norm):  # names have no separators in Chinese text
        tokens |= {run[i:i + n] for n in (2, 3, 4) for i in range(len(run) - n + 1)}
    hashes = list({h for t in tokens if (h := _cell(t))})
    found: dict[tuple, set] = {}
    with db(SCHEMA) as c:
        for i in range(0, len(hashes), 500):
            part = hashes[i:i + 500]
            for r in c.execute(f"SELECT dataset, field, row, level FROM edm WHERE hash IN ({','.join('?' * len(part))})", part):
                found.setdefault((r["dataset"], r["row"], r["level"]), set()).add(r["field"])
    hit: dict[tuple, int] = {}
    for (ds, _, lv), fields in found.items():
        if len(fields) >= 2 and any(f.startswith("*") for f in fields):
            hit[ds, lv] = hit.get((ds, lv), 0) + 1
    return [{"type": "exact_data", "name": ds, "level": lv, "records": n} for (ds, lv), n in hit.items()]


# ---------- one answer for other components ----------

@dataclass
class Classified:
    level: str                 # level of the text as it is
    clean: str                 # text after redaction
    clean_level: str           # level that remains after redaction
    hits: list[dict] = field(default_factory=list)


def classify(text: str) -> Classified:
    clean, hits = redact_sensitive(text)
    norm = normalise(clean)
    if norm != clean and (alt := redact_sensitive(norm))[1]:  # what only this reading shows, on top of what the first one found
        clean, hits = alt[0], hits + alt[1]
    rest = match(text) + match_rows(text)
    level = lambda hs: max((h["level"] for h in hs), default="L1")
    return Classified(level(hits + rest), clean, level(rest), hits + rest)


OFFICE_LIMIT = 100_000_000     # bytes of XML actually decompressed, not what the archive claims
_BREAKS = {"p", "row", "si", "c", "tr", "br", "tab"}  # elements that end a paragraph, a cell or a line


OFFICE_TEXT_LIMIT = 50_000_000  # characters of text taken out of one file
# Attributes that hold text a person reads or a program shows: WordArt, alternative text, comments, chart titles, field values.
_TEXT_ATTRS = {"string", "text", "val", "title", "descr", "alt", "name", "content", "value", "caption", "tooltip", "label", "prompt", "author"}


def office_text(data: bytes, limit: int = OFFICE_LIMIT, text_limit: int = OFFICE_TEXT_LIMIT) -> str | None:
    """Text of a .docx, .xlsx or .pptx, read the way Office reads it: an XML parser decodes &#115; and other references, in any
    encoding the file declares (UTF-8, UTF-16). Streaming, so time and memory grow with the size.

    None (not allowed) for a DTD or entity declaration in any encoding (the parser itself refuses them, before any expansion),
    broken XML, more than `limit` bytes unpacked, or more than `text_limit` characters of text."""
    import xml.parsers.expat as expat

    class Refused(Exception):
        pass

    out: list[str] = []
    size, total = 0, 0

    def add(t: str) -> None:
        nonlocal size
        size += len(t)
        if size > text_limit:
            raise Refused("text")
        out.append(t)

    def refuse(*_a) -> None:
        raise Refused("dtd")

    def start(name: str, attrs: dict) -> None:
        for k, v in attrs.items():
            if k.rpartition(" ")[2].lower() in _TEXT_ATTRS and v.strip():
                add(f" {v} ")

    def end(name: str) -> None:
        if name.rpartition(" ")[2] in _BREAKS:
            add("\n")

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            if len(z.infolist()) > 10_000:
                return None
            for info in [i for i in z.infolist() if i.filename.lower().endswith(".xml")]:
                p = expat.ParserCreate(namespace_separator=" ")
                p.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
                p.StartDoctypeDeclHandler = refuse   # Office files have no DTD; a DTD can define entities
                p.EntityDeclHandler = refuse
                p.ExternalEntityRefHandler = refuse
                p.StartElementHandler, p.EndElementHandler, p.CharacterDataHandler = start, end, add
                with z.open(info) as f:
                    while chunk := f.read(1 << 20):
                        total += len(chunk)
                        if total > limit:
                            return None
                        p.Parse(chunk, False)
                    p.Parse(b"", True)
    except (Refused, expat.ExpatError, zipfile.BadZipFile, RuntimeError, OSError, ValueError, NotImplementedError, EOFError, LookupError):
        return None
    return "".join(out)


# By the first bytes or by the name: a small picture has no zero byte, and then it looked like text without anything sensitive in it.
_PICTURE = re.compile(rb"\x89PNG|\xff\xd8\xff|GIF8[79]a|RIFF.{4}WEBP|II\*\x00|MM\x00\*|.{4}ftyp(?:heic|heix|mif1|avif)|%PDF-", re.S)
_PICTURE_NAMES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff", ".heic", ".heif", ".avif", ".ico", ".pdf"}


def extract(path: Path) -> str | None:
    """Text of an upload, or None when it cannot be read. The caller treats None as not allowed."""
    data = path.read_bytes()
    if len(data) > 20_000_000 or _PICTURE.match(data) or path.suffix.lower() in _PICTURE_NAMES:
        return None
    if path.suffix.lower() in (".docx", ".xlsx", ".pptx"):
        return office_text(data)
    if b"\0" in data[:8192]:
        return None
    for enc in ("utf-8", "gb18030"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return None


# ---------- masking for test data ----------

_SURNAMES, _GIVEN = "赵钱孙李周吴郑王冯陈褚卫蒋沈韩杨", "安宁平康乐文武明德学思远志新和"


def pseudonym(value: str, kind: str, project: str) -> str:
    """The same input gives the same fake value in one project, so joins still work. It cannot be reversed without the key."""
    n = int.from_bytes(hmac.digest(derive(f"mask:{project}:{kind}"), value.strip().encode(), "sha256")[:12], "big")
    if kind == "name":
        return _SURNAMES[n % 16] + _GIVEN[n // 16 % 15] + _GIVEN[n // 240 % 15]
    if kind == "phone":
        return f"1990000{n % 10000:04d}" if n % 2 else f"1990001{n % 10000:04d}"
    if kind == "email":
        return f"user{n % 10**10:010d}@example.com"
    if kind == "id":
        return f"MASK{n % 10**14:014d}"
    if kind == "amount":
        return f"{n % 1000000 / 100:.2f}"
    return f"masked-{n % 16**10:010x}"


def mask_csv(data: str, columns: dict[str, str], project: str) -> tuple[str, list[str]]:
    """columns: {column: name|phone|email|id|amount|text|keep}. A column without a rule stops the run."""
    reader = csv.DictReader(io.StringIO(data))
    if not reader.fieldnames:
        raise DlpError("CSV 是空文件，或第一行没有列名")
    if undecided := [f for f in reader.fieldnames if f not in columns]:
        raise DlpError(f"以下列没有规则，用 keep 明确保留：{'、'.join(undecided)}")
    out, warn = io.StringIO(), set()
    w = csv.DictWriter(out, reader.fieldnames, lineterminator="\n")
    w.writeheader()
    for row in reader:
        new = {k: v if columns[k] == "keep" or not v else pseudonym(v, columns[k], project) for k, v in row.items()}
        for k, v in new.items():
            if columns[k] == "keep" and v and redact_sensitive(v)[1]:
                warn.add(k)
        w.writerow(new)
    return out.getvalue(), sorted(warn)


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("register", help="登记机密文档或代码仓库的指纹")
    x.add_argument("path", type=Path)
    x.add_argument("--level", default="L3")
    reviewers.by_option(x)
    x = s.add_parser("register-table")
    x.add_argument("csv", type=Path)
    x.add_argument("--primary", required=True)
    x.add_argument("--support", required=True, help="逗号分隔")
    x.add_argument("--level", default="L3")
    reviewers.by_option(x)
    s.add_parser("check", help="检查准备上传的文件").add_argument("path", type=Path)
    x = s.add_parser("mask", help="生成测试数据")
    x.add_argument("csv", type=Path)
    x.add_argument("--project", required=True)
    x.add_argument("--columns", type=json.loads, required=True)

    def run(a) -> int:
        if a.action in ("register", "register-table"):
            reviewers.login_as(a.by)
        if a.action == "register":
            if a.path.is_dir():
                done, short = register_repo(a.path, a.level)
                if not done:
                    raise DlpError(f"没有登记任何指纹：{a.path} 中没有可用的代码文件（过短的 {short} 个）。核对路径")
                print(f"已登记 {done} 个代码文件，{short} 个过短")
            elif (t := extract(a.path)) is None:
                raise DlpError("无法读取文件内容")
            else:
                print(f"已登记 {register_text(a.path.name, t, a.level)} 个指纹")
        elif a.action == "register-table":
            print("已登记", register_table(a.csv.stem, a.csv.read_text("utf-8"), a.primary, a.support.split(","), a.level), "行")
        elif a.action == "check":
            t = extract(a.path)
            if t is None:
                print("⛔ 无法检查，转人工（图片、PDF、加密或过大的文件，工具读不到内容）。人工确认之前按不允许处理")
                return 2
            if not t.strip():
                raise DlpError(f"{a.path} 中没有文字，没有内容可检查，不能回答能不能上传。核对路径；确实是空文件时不需要上传")
            r = classify(t)
            print(json.dumps({"level": r.level, "after_redaction": r.clean_level, "hits": r.hits[:20]}, ensure_ascii=False, indent=2))
            return 2 if r.level >= "L3" else 0
        else:
            text, warn = mask_csv(a.csv.read_text("utf-8"), a.columns, a.project)
            import sys
            sys.stdout.write(text)
            if warn:
                print(f"⚠️ 保留的列中仍有敏感数据：{'、'.join(warn)}", file=sys.stderr)
                return 1
        return 0
    p.set_defaults(fn=run)
