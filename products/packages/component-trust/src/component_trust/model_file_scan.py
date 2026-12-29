"""K03 for model files: pickle by allowlist, strict safetensors, and formats that can carry code. Nothing is loaded or unpickled."""
from __future__ import annotations

import ast
import hashlib
import io
import json
import os
import pickletools
import re
import struct
import unicodedata
import zipfile
from pathlib import Path

from inspection_runtime.data_types import SKIP_DIRS, existing, printable
from inspection_runtime.finding_output import CRIT, HIGH, LOW, MED, Found, path_check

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
# Modules whose classes a Keras file may name. builtins is not one: {"module": "builtins", "class_name": "eval"} runs code.
_KERAS_MODULES = ("keras", "keras_hub", "keras_nlp", "keras_cv", "tensorflow", "tf_keras")
_CODE_CLASSES = ("function", "__function__", "__lambda__", "lambda")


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
    """(rule, evidence) for code a Keras config makes the loader run: Lambda layers, serialised functions, modules outside Keras."""
    out = []
    for k, v in pairs:
        if not isinstance(k, str) or not isinstance(v, str):
            continue
        key, val = _fold(k), _fold(v)
        if key in ("class_name", "registered_name") and "lambda" in val:
            out.append(("L006", v))
        elif key == "module" and val.split(".")[0] not in _KERAS_MODULES:
            out.append(("L006", f"module={v}"))
    return out


def _keras_objects(doc) -> list[tuple[str, str]]:
    """Checks that need the whole object: a serialised function counts only outside Keras's own modules."""
    out, stack = [], [doc]
    while stack:
        v = stack.pop()
        if isinstance(v, dict):
            cls, mod = v.get("class_name"), v.get("module")
            if isinstance(cls, str) and _fold(cls) in _CODE_CLASSES and not (isinstance(mod, str) and _fold(mod).split(".")[0] in _KERAS_MODULES):
                out.append(("L006", f"class_name={cls}"))
            stack.extend(v.values())
        elif isinstance(v, list):
            stack.extend(v)
    return out


def keras_config(text: str, whole: bool = True) -> list[tuple[str, str]]:
    """Check a Keras config. whole=True: the text must be one JSON document, else L002 (default deny).
    whole=False (a config inside HDF5): every JSON object found in the bytes is parsed, and every field is checked after decoding escapes."""
    docs = []
    if whole:
        try:
            docs.append(json.loads(text))
        except (ValueError, RecursionError):
            return [("L002", "config.json 不是有效的 JSON")]
    else:
        dec = json.JSONDecoder()
        tried, end = 0, 0
        for m in re.finditer(r'\{\s*"', text):
            if m.start() < end:
                continue  # inside an object that is already read
            tried += 1
            if tried > 2000:  # more than a real file has
                return [("L002", "JSON 片段过多，没有全部检查")]
            try:
                doc, end = dec.raw_decode(text, m.start())
                docs.append(doc)
            except (ValueError, RecursionError):
                continue
    pairs = [p for d in docs for p in _walk_json(d)]
    found = _keras_issues(pairs + list(_json_strings(text))) + [x for d in docs for x in _keras_objects(d)]
    return list(dict.fromkeys(found))


_GENERATION_TAG = re.compile(r"\{%-?\s*(?:end)?generation\s*-?%\}")  # an extension Transformers adds; it holds no code
_BAD_NAMES = {"lipsum", "cycler", "joiner", "self", "config", "request", "url_for", "get_flashed_messages"}
_BAD_ATTRS = {"mro", "func_globals", "f_globals", "gi_frame", "gi_code", "cr_frame", "cr_code", "ag_frame", "tb_frame", "im_func", "im_self",
              "format", "format_map", "func_code"}
# Methods a chat template may call. str.format and others read attributes from a format string at run time, which the tree does not show.
_SAFE_METHODS = {"strip", "lstrip", "rstrip", "split", "rsplit", "splitlines", "startswith", "endswith", "lower", "upper", "title",
                 "capitalize", "replace", "items", "keys", "values", "get", "count", "find", "rfind", "index", "join", "cycle",
                 "isdigit", "isalpha", "isalnum", "isspace", "append", "removeprefix", "removesuffix"}
_STRING_FILTERS = {"join", "format", "replace", "string", "reverse", "lower", "upper", "title", "capitalize", "trim", "striptags",
                   "urlencode", "first", "last", "center", "indent", "wordwrap", "truncate", "safe", "e", "escape", "forceescape", "tojson"}
_ATTRIBUTE_FILTERS = {"map", "selectattr", "rejectattr", "sum", "sort", "groupby", "unique", "min", "max", "dictsort"}
# Filters a chat template may use. Anything else, attr included, is refused: a list of bad filters keeps missing one.
_SAFE_FILTERS = _STRING_FILTERS | _ATTRIBUTE_FILTERS | {
    "abs", "batch", "count", "d", "default", "float", "int", "items", "length", "list", "round", "select", "reject", "slice", "wordcount",
    "filesizeformat", "pprint", "xmlattr", "random"} - {"attr"}
_SAFE_TESTS = {"defined", "undefined", "none", "string", "number", "integer", "float", "mapping", "sequence", "iterable", "boolean", "true",
               "false", "eq", "ne", "lt", "le", "gt", "ge", "equalto", "greaterthan", "lessthan", "in", "odd", "even", "divisibleby",
               "lower", "upper", "sameas", "escaped", "callable"}


def _safe_name(v) -> bool:
    """A constant attribute or key name that does not reach Python internals."""
    return isinstance(v, str) and not v.startswith("_") and "__" not in v and not set(v.split(".")) & _BAD_ATTRS


def _builds_string(n, tainted: set[str]) -> bool:
    """True when an expression makes a string from pieces: a constant, joining, formatting, or a name set to one."""
    from jinja2 import nodes
    for x in [n, *n.find_all(nodes.Node)]:
        if isinstance(x, nodes.Const) and isinstance(x.value, str) or isinstance(x, (nodes.Concat, nodes.Mod, nodes.Call)):
            return True
        if isinstance(x, nodes.Filter) and x.name in _STRING_FILTERS or isinstance(x, nodes.Name) and x.name in tainted:
            return True
        if isinstance(x, nodes.Getattr) and isinstance(x.node, nodes.Name) and f"{x.node.name}.{x.attr}" in tainted:
            return True
    return False


def _set_names(target) -> list[str]:
    """The names that an assignment or a loop sets."""
    from jinja2 import nodes
    if isinstance(target, nodes.Name):
        return [target.name]
    if isinstance(target, nodes.NSRef):
        return [f"{target.name}.{target.attr}"]
    return [x for t in getattr(target, "items", []) for x in _set_names(t)]


def _built_names(tree) -> set[str]:
    """Names set to built strings, to a fixed point: {% set u = '_' %}{% set k = u ~ u %}"""
    from jinja2 import nodes
    tainted: set[str] = set()
    for _ in range(10):
        before = len(tainted)
        for n in tree.find_all((nodes.Assign, nodes.For, nodes.AssignBlock)):
            value = n.iter if isinstance(n, nodes.For) else getattr(n, "node", None)
            if isinstance(n, nodes.AssignBlock) or (value is not None and _builds_string(value, tainted)):
                tainted.update(_set_names(n.target))
        if len(tainted) == before:
            break
    return tainted


def _filter_or_test_issue(n) -> str | None:
    """A filter or a test that is not on the list, or a filter whose arguments lead to an attribute, a filter or a test that is not."""
    from jinja2 import nodes
    if n.dyn_args is not None or n.dyn_kwargs is not None:
        return f"{n.name} 使用了 *args 或 **kwargs"
    if isinstance(n, nodes.Test):
        return f"测试 {n.name} 不在允许列表中" if n.name not in _SAFE_TESTS else None
    if n.name not in _SAFE_FILTERS:
        return f"|{n.name}"
    if n.name in _ATTRIBUTE_FILTERS or n.name in ("select", "reject"):
        # Every argument names an attribute, a filter or a test: only constants, checked one by one.
        args = list(n.args) + [kw.value for kw in n.kwargs]
        if any(not isinstance(a, nodes.Const) for a in args):
            return f"|{n.name} 的参数不是常量"
        if n.name == "map" and n.args:  # map('filter', ...): the first argument names a filter, whatever the keywords
            first = n.args[0].value
            if first not in _SAFE_FILTERS - _ATTRIBUTE_FILTERS or any(not _safe_name(a.value) for a in n.args[1:] if isinstance(a.value, str)):
                return f"|map 调用了 {first!r}"
        elif n.name in ("select", "reject") or (n.name in ("selectattr", "rejectattr") and len(n.args) > 1):
            tests = n.args if n.name in ("select", "reject") else n.args[1:2]
            if any(isinstance(t.value, str) and t.value not in _SAFE_TESTS for t in tests[:1]):
                return f"|{n.name} 调用了不允许的测试"
            if n.name in ("selectattr", "rejectattr") and not _safe_name(n.args[0].value):
                return f"|{n.name} 的属性名不安全"
        else:
            if any(isinstance(a.value, str) and not _safe_name(a.value) for a in n.args[:1]):
                return f"|{n.name} 的属性名不安全"
        for kw in n.kwargs:
            if kw.key == "attribute" and not _safe_name(kw.value.value):
                return "attribute 参数不安全"
    return None


def _jinja_issue(text: str) -> str | None:
    """Walk the Jinja syntax tree. Subscripts and attribute names must be plain: no leading _, no key built from strings."""
    from jinja2 import Environment, TemplateSyntaxError, nodes
    try:
        tree = Environment(extensions=["jinja2.ext.loopcontrols"]).parse(_GENERATION_TAG.sub("", text))
    except (TemplateSyntaxError, RecursionError, MemoryError) as e:
        return f"模板无法解析：{type(e).__name__}"
    tainted = _built_names(tree)
    for n in tree.find_all(nodes.Node):
        if isinstance(n, (nodes.Include, nodes.Import, nodes.FromImport, nodes.Extends)):
            return "模板加载其他模板"
        if isinstance(n, nodes.Getattr) and (n.attr.startswith("_") or n.attr in _BAD_ATTRS):
            return f".{n.attr}"
        if isinstance(n, nodes.Getitem):
            key = n.arg
            if isinstance(key, nodes.Const):
                if isinstance(key.value, str) and (key.value.startswith("_") or key.value in _BAD_ATTRS):
                    return f"[{key.value!r}]"
            elif _builds_string(key, tainted):
                return "用拼出的字符串作下标"
        if isinstance(n, nodes.Const) and isinstance(n.value, str) and "__" in n.value:
            return "字符串含 __"
        if isinstance(n, nodes.Name) and n.ctx == "load" and n.name in _BAD_NAMES:
            return n.name
        if isinstance(n, nodes.Call):
            if n.dyn_args is not None or n.dyn_kwargs is not None:
                return "调用使用了 *args 或 **kwargs"
            if isinstance(n.node, nodes.Getattr):
                if n.node.attr not in _SAFE_METHODS:
                    return f"调用了不允许的方法 .{n.node.attr}()"
            elif not isinstance(n.node, nodes.Name):
                return "调用了表达式的结果"
        if isinstance(n, (nodes.Filter, nodes.Test)) and (issue := _filter_or_test_issue(n)):
            return issue
    return None


def template_issue(text: str) -> str | None:
    """A chat template that tries to leave the Jinja sandbox, judged on its syntax tree. A template that does not parse is refused."""
    if len(text) > 2_000_000:
        return "模板过长"
    return _jinja_issue(text)


# A chat template formats the conversation; it has no reason to carry a download command or an address.
# JFrog "Agent Takeout" (2026-12): a GGUF template added a fake system message and a prefilled shell call
# that downloads and starts a program, only when the agent offers tools. It stays inside the Jinja sandbox.
TEMPLATE_PAYLOAD = re.compile(r"(?i)\b(curl|wget|certutil|bitsadmin|invoke-webrequest|iwr|invoke-expression|iex)\b|\bcmd(\.exe)?\s+/c\b|"
                              r"\bpowershell\b|\b(ba)?sh\s+-c\b|\bstart\s+/b\b|https?://")


def template_payload(text: str) -> str | None:
    """A command or an address written into a chat template: text the model reads as part of the conversation."""
    m = TEMPLATE_PAYLOAD.search(text[:2_000_000])
    return text[max(0, m.start() - 40):m.end() + 40] if m else None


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


_IMPORTABLE = re.compile(r"[A-Za-z_]\w+(?:\.\w+)*", re.A)


def _sniff_pickle(f: Found, d: bytes, file: str) -> None:
    """A member with no telling name: read it as pickle the way pickle.loads does (stops at STOP, ignores what follows,
    protocol 0 included). Raw tensor bytes rarely parse, so only a name outside the allowlist counts."""
    names, complete = pickle_globals(d)  # it stops at the first byte that is not pickle, so raw tensors cost nothing
    bad = names - ALLOW
    # Names that Python can import do not come up by chance in raw numbers. A list of bad modules would miss one.
    if bad and (complete or any(_IMPORTABLE.fullmatch(m) and _IMPORTABLE.fullmatch(n) for m, n in bad)):
        _pickle(f, d, file)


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


_GGUF_SIZE = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}  # 8 is a string, 9 an array


def gguf_templates(h, size: int) -> list[str]:
    """Every chat template of a GGUF file, read field by field the way the loader does: a search for the key would
    find a decoy inside another value. Raises ValueError when the header cannot be read."""
    def take(fmt: str):
        n = struct.calcsize(fmt)
        d = h.read(n)
        if len(d) != n:
            raise ValueError("文件头不完整")
        return struct.unpack(fmt, d)

    def skip(n: int) -> None:
        if n < 0 or h.tell() + n > size:
            raise ValueError("字段长度超出文件")
        h.seek(n, 1)

    def text() -> bytes:
        n = take("<Q")[0]
        if n > 20_000_000 or h.tell() + n > size:
            raise ValueError("字符串长度无效")
        return h.read(n)

    def value(kind: int, depth: int = 0) -> None:
        if kind == 8:
            skip(take("<Q")[0])
        elif kind == 9 and depth < 4:
            inner, n = take("<IQ")
            if inner in _GGUF_SIZE:
                skip(n * _GGUF_SIZE[inner])
            elif n > 5_000_000:
                raise ValueError("数组过长")
            else:
                for _ in range(n):
                    value(inner, depth + 1)
        elif kind in _GGUF_SIZE:
            skip(_GGUF_SIZE[kind])
        else:
            raise ValueError(f"未知的字段类型 {kind}")
    h.seek(4)
    version, _, count = take("<IQQ")
    if version not in (2, 3) or count > 100_000:
        raise ValueError("不支持的版本或字段数")
    out = []
    for _ in range(count):
        key = text()
        kind = take("<I")[0]
        if key == b"tokenizer.chat_template" or key.startswith(b"tokenizer.chat_template."):  # named templates: .tool_use, .rag
            if kind != 8:
                raise ValueError("聊天模板不是字符串")
            out.append(text().decode("utf-8", "replace"))
        else:
            value(kind)
    return out


# Formats this scanner cannot open. The first bytes decide, not the name.
_CLOSED = {b"\x1f\x8b": "gzip", b"BZh": "bzip2", b"\xfd7zXZ\0": "xz", b"\x28\xb5\x2f\xfd": "zstd", b"7z\xbc\xaf": "7z", b"Rar!": "rar",
           b"\x7fELF": "ELF 程序", b"MZ": "Windows 程序", b"\xcf\xfa\xed\xfe": "macOS 程序", b"\xca\xfe\xba\xbe": "macOS 程序"}


def _templates(f: Found, templates: list[str], rel: str) -> None:
    for t in templates:
        if m := template_issue(t):
            f.add("L007", HIGH, "聊天模板试图离开模板沙箱", rel, m, "MDL-04")
            break
    for t in templates:
        if m := template_payload(t):
            f.add("L011", HIGH, "聊天模板中写有命令或网址，可能向 Agent 注入指令或工具调用", rel, m, "MDL-04")
            break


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
        elif zipfile.is_zipfile(p):  # found from the end of the file, the way torch and zipfile open it
            if head[:4] != b"PK\x03\x04":
                f.add("L002", HIGH, "文件前面还有其他数据（多种格式拼接），不能确认是否安全", rel, head[:8], "MDL-04")
                h.seek(0)
                _sniff_pickle(f, h.read(50_000_000), rel)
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
            for rule, ev in keras_config(d.decode("latin-1"), whole=False):
                f.add(rule, HIGH, "Keras 配置让加载器运行代码（Lambda 层、序列化函数或自定义模块）", rel, ev, "MDL-04")
        elif ext == ".gguf":
            if head[:4] != b"GGUF":
                f.add("L003", HIGH, "不是 GGUF 文件", rel, head[:4], "MDL-04")
            else:
                try:
                    _templates(f, gguf_templates(h, size), rel)
                except (ValueError, struct.error) as e:
                    f.add("L002", HIGH, "无法读取 GGUF 的文件头，不能确认聊天模板是否安全", rel, e, "MDL-04")
        else:
            tar = h.seek(257) == 257 and h.read(5) == b"ustar"
            if kind := next((v for k, v in _CLOSED.items() if head.startswith(k)), "tar" if tar else ""):
                f.add("L004", MED, "不能打开这种格式，没有检查", rel, kind, "MDL-04")
            elif size <= 500_000_000:
                h.seek(0)
                _sniff_pickle(f, h.read(), rel)  # protocol 0 has no fixed start
            else:
                f.add("L004", MED, "文件过大，没有检查", rel, size, "MDL-04")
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
                    else:
                        with z.open(i) as part:
                            _sniff_pickle(f, part.read(50_000_000), where)
                    continue
                d = z.read(i)
                if d[:6] == b"\x93NUMPY":
                    _npy(f, d, where)
                elif name.endswith((".pkl", ".pickle")):
                    _pickle(f, d, where)
                elif name.endswith(".npy"):
                    f.add("L002", HIGH, "NumPy 文件头无效，不能确认是否安全", where, "", "MDL-04")
                elif name.rsplit("/", 1)[-1] == "config.json":
                    for rule, ev in keras_config(d.decode("utf-8", "replace")):
                        f.add(rule, HIGH, "Keras 配置让加载器运行代码（Lambda 层、序列化函数或自定义模块）" if rule == "L006" else
                              "配置无法解析，不能确认是否安全", where, ev, "MDL-04")
                elif name.endswith(".py") and "/code/" in name:
                    f.add("L008", MED, "TorchScript 文件带有代码", where, "", "MDL-04")
                else:  # found by content, not by name: torch.load(..., pickle_file="data") reads any member
                    _sniff_pickle(f, d, where)
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError) as e:  # torch can load files that zipfile refuses
        f.add("L002", HIGH, "压缩结构异常，不能确认是否安全", rel, e, "MDL-04")
    return f


MAX_HASHES = 20
_WEIGHTS = (".safetensors", *PICKLE_EXT, ".h5", ".hdf5", ".keras", ".gguf")


def _all_files(path: Path) -> tuple[list[Path], list[str]]:
    """(files, gaps). Links to files are read: the Hugging Face cache is made of them."""
    if existing(path).is_file():
        if not path.stat().st_size:  # one file that somebody named: an empty one is a mistake in the call
            raise ValueError(f"{path} 是空文件，没有内容可检查。核对路径，或者先生成这个文件")
        return [path], []
    if not path.is_dir():
        raise ValueError(f"既不是文件，也不是目录：{path}")
    out, gaps = [], []
    for cur, dirs, names in os.walk(path):
        for d in sorted(dirs):
            if d in SKIP_DIRS - {".git"} or (Path(cur) / d).is_symlink():
                gaps.append(str((Path(cur) / d).relative_to(path)))
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for n in sorted(names):
            if (p := Path(cur) / n).is_file():
                out.append(p)
            else:
                gaps.append(str(p.relative_to(path)))
        if len(out) > 5000:
            raise ValueError("文件超过 5000 个，请缩小范围")
    return out, gaps


def check(path: Path, a=None) -> tuple[Found, list[str]]:
    f, n, other = Found(), 0, []
    root = path if path.is_dir() else path.parent
    found, gaps = _all_files(path)
    for g in gaps:
        f.add("L004", MED, "没有检查这个目录或链接", g, "", "MDL-04")
    for p in found:
        rel, name = str(p.relative_to(root)), p.name.lower()
        if name.endswith(".json"):
            _json_file(f, p, rel, strict=name in ("config.json", "tokenizer_config.json", "chat_template.json"))
        elif name.endswith((".jinja", ".jinja2")):  # chat_template.jinja and additional_chat_templates/*.jinja
            _templates(f, [p.read_text("utf-8", "replace")], rel)
        elif name.endswith(".py"):
            if path.is_dir():
                f.add("L010", LOW, "模型目录带有代码，加载前评审", rel, "", "MDL-04")
        else:
            before = len(f)
            f += scan(p, rel)
            if not name.endswith(_WEIGHTS):
                if len(f) == before:
                    other.append(p)
                    continue
        n += 1
    if path.is_file() and other and not zipfile.is_zipfile(path):  # the only file, and nothing here can read it
        f.add("L004", MED, "不认识的格式，没有检查", path.name, "", "MDL-04")
        n = 1
    if not n:
        raise ValueError("没有找到模型文件")
    notes = [f"检查了 {n} 个文件"]
    if (path / ".git").is_dir():
        notes.append("没有检查 .git 目录。加载模型不读它")
    if other and path.is_dir():
        notes.append(f"另有 {len(other)} 个文件不是能识别的模型格式，只确认它们不是 pickle 或压缩包：" + "、".join(str(p.relative_to(root)) for p in other[:5]))
    return f, [*notes, "没有核对来源和签名：这里只看文件内容，不知道它是谁发布的。把下面的 SHA-256 和发布者公布的比较（MDL-04）", *_hashes(found, root)]


def _hashes(found: list[Path], root: Path) -> list[str]:
    """One line for each file, the weights first: publishers give the hash of a file, not of a folder. The hash comes first, so that a long path cannot push it out of a line that is cut."""
    order, out = sorted(found, key=lambda p: not p.name.lower().endswith(_WEIGHTS)), []
    for p in order[:MAX_HASHES]:
        with p.open("rb") as b:
            out.append(f"SHA-256 {hashlib.file_digest(b, 'sha256').hexdigest()}  {printable(str(p.relative_to(root)))}")
    return out + ([f"另有 {len(order) - MAX_HASHES} 个文件没有列出 SHA-256。单独检查一个文件时会列出"] if len(order) > MAX_HASHES else [])


def _json_file(f: Found, p: Path, rel: str, strict: bool) -> None:
    if p.stat().st_size > 100_000_000:
        f.add("L004", MED, "文件过大，没有检查", rel, p.stat().st_size, "MDL-04")
        return
    text = p.read_text("utf-8", "replace")
    try:
        doc = json.loads(text or "{}")
    except (ValueError, RecursionError):
        if strict:
            f.add("L002", HIGH, f"{p.name} 不是有效的 JSON，不能确认是否安全", rel, "", "MDL-04")
        return
    if isinstance(doc, dict) and doc.get("auto_map"):  # models, tokenizers, processors and configurations can all name code
        f.add("L009", MED, "模型需要 trust_remote_code：加载时运行仓库中的代码", rel, doc["auto_map"], "MDL-04")
    if p.name.lower() in ("tokenizer_config.json", "chat_template.json"):
        _templates(f, templates_in(text) or [], rel)
    elif "chat_template" in text:  # processor_config.json and others
        _templates(f, [t for k, v in _walk_json(doc) if _fold(str(k)) == "chat_template"
                       for t in ([v] if isinstance(v, str) else [w for _, w in _walk_json(v) if isinstance(w, str)])], rel)


def arguments(p) -> None:
    path_check(p, check, "modelfile")
