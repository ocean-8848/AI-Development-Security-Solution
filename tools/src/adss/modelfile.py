"""K03 for model files: pickle by allowlist, strict safetensors, and formats that can carry code. Nothing is loaded or unpickled."""
from __future__ import annotations

import ast
import codecs
import io
import json
import pickletools
import re
import struct
import unicodedata
import zipfile
from pathlib import Path

from .checks import CRIT, HIGH, LOW, MED, Found, command, files

PICKLE_EXT = (".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib", ".dill", ".npy", ".npz")
# Names that a plain weight file needs. Everything else is refused: lists of bad names keep failing (see the CVEs of picklescan and fickling).
ALLOW = {("collections", "OrderedDict"), ("torch._utils", "_rebuild_tensor_v2"), ("torch._utils", "_rebuild_parameter"), ("torch", "Size"), ("torch", "device"),
         ("numpy", "dtype"), ("numpy", "ndarray"), ("numpy.core.multiarray", "_reconstruct"), ("numpy._core.multiarray", "_reconstruct"),
         ("numpy.core.multiarray", "scalar"), ("numpy._core.multiarray", "scalar"),
         ("_codecs", "encode"), ("torch.storage", "UntypedStorage"),
         *(("torch", f"{t}Storage") for t in ("Float", "Double", "Half", "BFloat16", "Long", "Int", "Short", "Char", "Byte", "Bool")),
         *(("torch", t) for t in ("float32", "float16", "bfloat16", "float64", "int64", "int32", "int16", "int8", "uint8", "bool"))}
DTYPES = {"F64": 8, "I64": 8, "U64": 8, "F32": 4, "I32": 4, "U32": 4, "F16": 2, "BF16": 2, "I16": 2, "U16": 2, "I8": 1, "U8": 1, "BOOL": 1,
          "F8_E4M3": 1, "F8_E5M2": 1, "C64": 8}


def pickle_globals(data: bytes) -> tuple[set[tuple[str, str]], bool]:
    """(imported names, complete). Follows strings on a small model of the stack; unknown gives ('?', '?')."""
    out: set[tuple[str, str]] = set()
    s = io.BytesIO(data)
    while s.tell() < len(data):
        strings, memo, n = [], {}, 0
        try:
            for op, arg, _ in pickletools.genops(s):
                n += 1
                if op.name in ("GLOBAL", "INST"):
                    out.add(tuple(str(arg).split(" ", 1)))  # type: ignore[arg-type]
                elif op.name == "STACK_GLOBAL":
                    pair = strings[-2:]
                    out.add((pair[0], pair[1]) if len(pair) == 2 and None not in pair else ("?", "?"))
                    strings.append(None)
                elif op.name in ("EXT1", "EXT2", "EXT4"):
                    out.add(("?", "copyreg"))
                elif op.name == "MEMOIZE":
                    memo[len(memo)] = strings[-1] if strings else None
                elif op.name in ("BINPUT", "LONG_BINPUT", "PUT"):
                    memo[arg] = strings[-1] if strings else None
                elif op.name in ("BINGET", "LONG_BINGET", "GET"):
                    strings.append(memo.get(arg))
                elif "UNICODE" in op.name or "STRING" in op.name:
                    strings.append(arg if isinstance(arg, str) else None)
                elif op.stack_after:
                    strings.append(None)
                elif op.name not in ("PROTO", "FRAME"):  # POP and friends: what lies on top is no longer known
                    strings = [None, None]
        except Exception:  # a broken stream still runs up to the error, so what came before counts
            return out, False
        if data[s.tell():s.tell() + 1] != b"\x80":  # raw arrays may follow a stream
            break
    return out, True


RUNS_CODE = re.compile(r"(os|posix|nt|subprocess|sys|builtins|__builtin__|runpy|socket|shutil|importlib|pty|commands|webbrowser|ctypes)\b")


def _pickle(f: Found, data: bytes, file: str) -> None:
    names, complete = pickle_globals(data)
    for m, n in sorted(names - ALLOW):
        f.add("L001", CRIT if RUNS_CODE.match(m) else HIGH, "pickle 引用了白名单之外的对象，加载时可能执行代码", file, f"{m}.{n}", "MDL-04")
    if not complete:
        f.add("L002", HIGH, "pickle 数据不完整或被破坏，不能确认是否安全", file, "", "MDL-04")


# ---------- formats whose text is decoded by the loader: check what the loader sees, not the raw bytes ----------

_JSON_PAIR = re.compile(r'"((?:[^"\\]|\\.){1,64})"\s*:\s*"((?:[^"\\]|\\.){0,512})"')
_KERAS_MODULES = ("keras", "keras_hub", "keras_nlp", "keras_cv", "tensorflow", "tf_keras", "builtins")  # Lambda is checked by name


def _fold(text: str) -> str:
    return unicodedata.normalize("NFKC", text).casefold()


def _json_strings(text: str):
    """(key, value) pairs of JSON string fields, escapes decoded. Works on a fragment, such as a config inside HDF5."""
    for m in _JSON_PAIR.finditer(text):
        try:
            yield json.loads(f'"{m[1]}"'), json.loads(f'"{m[2]}"')
        except ValueError:
            continue


def _walk_json(x):
    """Every (key, value) pair of a parsed JSON value, at any depth."""
    stack = [x]
    while stack:
        v = stack.pop()
        if isinstance(v, dict):
            for k, w in v.items():
                yield k, w
                stack.append(w)
        elif isinstance(v, list):
            stack.extend(v)


def _keras_issues(pairs) -> list[tuple[str, str]]:
    """(rule, evidence) for code a Keras config makes the loader run: Lambda layers, serialised functions, custom modules."""
    out = []
    for k, v in pairs:
        if not isinstance(k, str) or not isinstance(v, str):
            continue
        key, val = _fold(k), _fold(v)
        if key in ("class_name", "registered_name") and ("lambda" in val or val in ("function", "__function__")):
            out.append(("L006", v))
        elif key == "module" and val and not val.split(".")[0] in _KERAS_MODULES:
            out.append(("L006", f"module={v}"))
    return out


def keras_config(text: str) -> list[tuple[str, str]]:
    """Check a Keras config. A whole JSON document is parsed; anything else is searched field by field after decoding escapes."""
    try:
        doc = json.loads(text)
    except ValueError:
        doc = None
    pairs = list(_walk_json(doc)) if doc is not None else []
    return _keras_issues(pairs + list(_json_strings(text)))


_ESCAPE = re.compile(r"\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[0-7]{1,3}|N\{[^}]{1,60}\})")
_TEMPLATE_BAD = re.compile(r"__\w+__|\|\s*attr\b|\battr\s*\(|\b(?:lipsum|cycler|joiner|namespace|self)\s*\.|\bmro\b|\bos\.(?:popen|system)|"
                           r"\bsubprocess\b|\bimport\b|\bfrom_pyfile\b|\bgetattr\b|\beval\s*\(|\bexec\s*\(")


def template_issue(text: str) -> str | None:
    """A chat template that leaves the Jinja sandbox. Checked after decoding string escapes and joining split strings."""
    if len(text) > 2_000_000:
        return "模板过长"
    def unescape(m: re.Match) -> str:
        try:
            return codecs.decode(m[0], "unicode_escape")
        except UnicodeDecodeError:
            return m[0]
    decoded = _ESCAPE.sub(unescape, text)
    views = [text, decoded, _fold(decoded)]
    # '_' ~ '_' ~ 'class', '_'*2 and "__cla" "ss__": remove the glue between string pieces.
    glued = re.sub(r"""['"]\s*(?:~|\+)?\s*['"]|['"]\s*\*\s*2\s*(?:~|\+)\s*['"]""", "", decoded)
    glued = re.sub(r"""['"]_['"]\s*\*\s*2""", "__", glued)
    views += [glued, re.sub(r"""\s|['"~+]""", "", glued)]
    for v in views:
        if m := _TEMPLATE_BAD.search(v):
            return m[0]
    return None


def templates_in(text: str) -> list[str] | None:
    """Chat templates of a tokenizer_config.json or chat_template.json, or None when the file is not valid JSON."""
    try:
        doc = json.loads(text)
    except ValueError:
        return None
    out = []
    for k, v in _walk_json(doc):
        if isinstance(v, str) and (_fold(str(k)) in ("chat_template", "template") or "{%" in v or "{{" in v):
            out.append(v)
    return out


def npy_header(data: bytes) -> tuple[dict | None, int]:
    """(header, offset of the data) of a .npy file, or (None, 0) when the header cannot be read."""
    if data[:6] != b"\x93NUMPY" or len(data) < 10:
        return None, 0
    major = data[6]
    if major == 1:
        n, start = struct.unpack("<H", data[8:10])[0], 10
    elif major in (2, 3) and len(data) >= 12:
        n, start = struct.unpack("<I", data[8:12])[0], 12
    else:
        return None, 0
    if n > 1_000_000 or start + n > len(data):
        return None, 0
    try:
        head = ast.literal_eval(data[start:start + n].decode("latin-1" if major < 3 else "utf-8"))
    except (ValueError, SyntaxError, UnicodeDecodeError, MemoryError, RecursionError):
        return None, 0
    return (head, start + n) if isinstance(head, dict) and "descr" in head else (None, 0)


def _has_object(descr) -> bool:
    """True when a dtype description holds Python objects anywhere: '|O', 'O8', or a field of a structured type."""
    if isinstance(descr, str):
        return bool(re.fullmatch(r"[|<>=]?O\d*", descr.strip()))
    if isinstance(descr, (list, tuple)):
        return any(_has_object(d) for d in descr)
    return False


def _npy(f: Found, data: bytes, file: str) -> None:
    head, start = npy_header(data)
    if head is None:
        f.add("L002", HIGH, "NumPy 文件头无法解析，不能确认是否安全", file, "", "MDL-04")
        return
    if _has_object(head["descr"]):
        f.add("L001", HIGH, "NumPy 对象数组用 pickle 存储", file, "dtype=object", "MDL-04")
        _pickle(f, data[start:], file)


def _looks_like_pickle(d: bytes) -> bool:
    return len(d) > 2 and d[:1] == b"\x80" and 2 <= d[1] <= 5 and d.rstrip()[-1:] == b"."


def safetensors(data_head: bytes, size: int) -> list[str]:
    """Problems against the format rules: header size, no duplicate keys, no gaps, no overlaps, sizes that agree."""
    if size < 8:
        return ["文件过短"]
    n = struct.unpack("<Q", data_head[:8])[0]
    if n > 100_000_000 or n + 8 > size:
        return ["文件头长度无效"]
    raw = data_head[8:8 + n]

    def unique(pairs):
        if len({k for k, _ in pairs}) != len(pairs):
            raise ValueError("重复的键")
        return dict(pairs)
    try:
        if not raw.startswith(b"{"):
            raise ValueError("文件头不以 { 开始")
        head = json.loads(raw, object_pairs_hook=unique)
        spans = []
        for k, t in head.items():
            if k == "__metadata__":
                continue
            a, b = t["data_offsets"]
            count = 1
            for x in t["shape"]:
                if not isinstance(x, int) or x < 0:
                    raise ValueError(f"{k} 的形状无效")
                count *= x
            if t["dtype"] in DTYPES and count * DTYPES[t["dtype"]] != b - a:
                raise ValueError(f"{k} 的大小与形状不符")
            spans.append((a, b))
        pos = 0
        for a, b in sorted(spans):
            if a != pos or b < a:
                raise ValueError("张量之间有空隙或重叠")
            pos = b
        if pos != size - 8 - n:
            raise ValueError("文件末尾有多余数据")
    except (ValueError, KeyError, TypeError) as e:
        return [str(e)]
    return []


def scan(p: Path, rel: str) -> Found:
    f, ext = Found(), p.suffix.lower()
    size = p.stat().st_size
    with open(p, "rb") as h:
        head = h.read(16)
        if ext == ".safetensors":
            h.seek(0)
            n = struct.unpack("<Q", head[:8])[0] if len(head) >= 8 else 0
            for x in safetensors(h.read(min(n, 100_000_000) + 8), size):
                f.add("L003", HIGH, "safetensors 文件不符合格式", rel, x, "MDL-04")
        elif head[:4] == b"PK\x03\x04":
            f += archive(p, rel)
        elif ext in PICKLE_EXT or head[:1] == b"\x80":
            if head[:6] == b"\x93NUMPY":
                if size > 2_000_000_000:
                    f.add("L004", MED, "文件过大，没有检查", rel, size, "MDL-04")
                else:
                    _npy(f, head + h.read(), rel)
            elif size > 2_000_000_000:
                f.add("L004", MED, "文件过大，没有检查", rel, size, "MDL-04")
            else:
                _pickle(f, head + h.read(), rel)
                f.add("L005", MED, "使用 pickle 格式。应改用 safetensors", rel, ext, "MDL-04")
        elif ext in (".h5", ".hdf5", ".keras"):
            d = head + h.read(50_000_000)
            if size > len(d):
                f.add("L004", MED, "文件过大，只检查了前 50 MB", rel, size, "MDL-04")
            for rule, ev in keras_config(d.decode("latin-1")):
                f.add(rule, HIGH, "Keras 配置让加载器运行代码（Lambda 层、序列化函数或自定义模块）", rel, ev, "MDL-04")
        elif ext == ".gguf":
            d = head + h.read(50_000_000)
            if head[:4] != b"GGUF":
                f.add("L003", HIGH, "不是 GGUF 文件", rel, head[:4], "MDL-04")
            i = d.find(b"tokenizer.chat_template")
            if i >= 0 and (m := template_issue(d[i:i + 1_000_000].decode("utf-8", "replace"))):
                f.add("L007", HIGH, "聊天模板试图离开模板沙箱", rel, m, "MDL-04")
    return f


def archive(p: Path, rel: str) -> Found:
    f = Found()
    try:
        with zipfile.ZipFile(p) as z:
            for i in z.infolist():
                name, where = i.filename.lower(), f"{rel}!{i.filename}"  # loaders on case-insensitive systems ignore case
                if i.is_dir():
                    continue
                if i.file_size > 500_000_000:
                    if name.endswith((".pkl", ".pickle", ".npy", ".json")):
                        f.add("L004", MED, "内容过大，没有检查", where, i.file_size, "MDL-04")
                    continue
                d = z.read(i)
                if d[:6] == b"\x93NUMPY":
                    _npy(f, d, where)
                elif name.endswith((".pkl", ".pickle")):
                    _pickle(f, d, where)
                elif name.endswith(".npy"):
                    f.add("L002", HIGH, "NumPy 文件头无效，不能确认是否安全", where, "", "MDL-04")
                elif _looks_like_pickle(d):
                    # Found by content, not by name. Raw tensor data can start like this by chance, so only a stream that reads to the end counts.
                    names, complete = pickle_globals(d)
                    if complete:
                        _pickle(f, d, where)
                elif name.rsplit("/", 1)[-1] == "config.json":
                    for rule, ev in keras_config(d.decode("utf-8", "replace")):
                        f.add(rule, HIGH, "Keras 配置让加载器运行代码（Lambda 层、序列化函数或自定义模块）", where, ev, "MDL-04")
                elif name.endswith(".py") and "/code/" in name:
                    f.add("L008", MED, "TorchScript 文件带有代码", where, "", "MDL-04")
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError) as e:  # torch can load files that zipfile refuses
        f.add("L002", HIGH, "压缩结构异常，不能确认是否安全", rel, e, "MDL-04")
    return f


def check(path: Path, a=None) -> tuple[Found, list[str]]:
    f, n = Found(), 0
    root = path if path.is_dir() else path.parent
    for p in files(path, "*.safetensors", *[f"*{e}" for e in PICKLE_EXT], "*.h5", "*.hdf5", "*.keras", "*.gguf", "config.json",
                   "tokenizer_config.json", "chat_template.json", "chat_template.jinja", "*.py"):
        rel = str(p.relative_to(root))
        if p.name == "config.json":
            try:
                d = json.loads(p.read_text("utf-8", "replace") or "{}")
            except ValueError:
                f.add("L002", HIGH, "config.json 不是有效的 JSON，不能确认是否安全", rel, "", "MDL-04")
                d = None
            if isinstance(d, dict) and d.get("auto_map"):
                f.add("L009", MED, "模型需要 trust_remote_code：加载时运行仓库中的代码", rel, d["auto_map"], "MDL-04")
        elif p.name in ("tokenizer_config.json", "chat_template.json", "chat_template.jinja"):
            text = p.read_text("utf-8", "replace")
            found = [text] if p.suffix == ".jinja" else templates_in(text)
            if found is None:
                f.add("L002", HIGH, "配置不是有效的 JSON，不能确认聊天模板是否安全", rel, "", "MDL-04")
            for t in found or []:
                if m := template_issue(t):
                    f.add("L007", HIGH, "聊天模板试图离开模板沙箱", rel, m, "MDL-04")
                    break
        elif p.suffix == ".py":
            if path.is_dir():
                f.add("L010", LOW, "模型目录带有代码，加载前评审", rel, "", "MDL-04")
        else:
            f += scan(p, rel)
        n += 1
    if not n:
        raise ValueError("没有找到模型文件")
    return f, [f"检查了 {n} 个文件"]


def register(sub) -> None:
    command(sub, "model-scan", "K03 模型文件检查（pickle、safetensors、Keras、GGUF）", check, "modelfile")
