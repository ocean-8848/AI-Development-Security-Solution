"""K03 for model files: pickle by allowlist, strict safetensors, and formats that can carry code. Nothing is loaded or unpickled."""
from __future__ import annotations

import io
import json
import pickletools
import re
import struct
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
                if b"'descr': '|O'" in head + h.read(200):
                    f.add("L001", HIGH, "NumPy 对象数组用 pickle 存储", rel, "dtype=object", "MDL-04")
            elif size > 2_000_000_000:
                f.add("L004", MED, "文件过大，没有检查", rel, size, "MDL-04")
            else:
                _pickle(f, head + h.read(), rel)
                f.add("L005", MED, "使用 pickle 格式。应改用 safetensors", rel, ext, "MDL-04")
        elif ext in (".h5", ".hdf5", ".keras"):
            if b'"class_name": "Lambda"' in (d := head + h.read(50_000_000)) or b'"Lambda"' in d:
                f.add("L006", HIGH, "Keras Lambda 层可以携带代码", rel, "Lambda", "MDL-04")
        elif ext == ".gguf":
            d = head + h.read(50_000_000)
            if head[:4] != b"GGUF":
                f.add("L003", HIGH, "不是 GGUF 文件", rel, head[:4], "MDL-04")
            i = d.find(b"tokenizer.chat_template")
            if i >= 0 and (m := re.search(rb"__(class|globals|builtins|subclasses|import|init)__|\bos\.(popen|system)", d[i:i + 100_000])):
                f.add("L007", HIGH, "聊天模板试图离开模板沙箱", rel, m[0].decode(), "MDL-04")
    return f


def archive(p: Path, rel: str) -> Found:
    f = Found()
    try:
        with zipfile.ZipFile(p) as z:
            for i in z.infolist():
                if i.filename.endswith((".pkl", ".pickle", ".npy")) or i.filename == "data.pkl":
                    if i.file_size > 500_000_000:
                        f.add("L004", MED, "内容过大，没有检查", f"{rel}!{i.filename}", i.file_size, "MDL-04")
                        continue
                    d = z.read(i)
                    if d[:6] != b"\x93NUMPY":
                        _pickle(f, d, f"{rel}!{i.filename}")
                    elif b"'descr': '|O'" in d[:300]:
                        f.add("L001", HIGH, "NumPy 对象数组用 pickle 存储", f"{rel}!{i.filename}", "dtype=object", "MDL-04")
                elif i.filename == "config.json" and b"Lambda" in z.read(i)[:50_000_000]:
                    f.add("L006", HIGH, "Keras Lambda 层可以携带代码", f"{rel}!{i.filename}", "Lambda", "MDL-04")
                elif i.filename.endswith(".py") and "/code/" in i.filename:
                    f.add("L008", MED, "TorchScript 文件带有代码", f"{rel}!{i.filename}", "", "MDL-04")
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError) as e:  # torch can load files that zipfile refuses
        f.add("L002", HIGH, "压缩结构异常，不能确认是否安全", rel, e, "MDL-04")
    return f


def check(path: Path, a=None) -> tuple[Found, list[str]]:
    f, n = Found(), 0
    root = path if path.is_dir() else path.parent
    for p in files(path, "*.safetensors", *[f"*{e}" for e in PICKLE_EXT], "*.h5", "*.hdf5", "*.keras", "*.gguf", "config.json",
                   "tokenizer_config.json", "*.py"):
        rel = str(p.relative_to(root))
        if p.name == "config.json":
            d = json.loads(p.read_text("utf-8", "replace") or "{}")
            if isinstance(d, dict) and d.get("auto_map"):
                f.add("L009", MED, "模型需要 trust_remote_code：加载时运行仓库中的代码", rel, d["auto_map"], "MDL-04")
        elif p.name == "tokenizer_config.json":
            if m := re.search(r"__(class|globals|builtins|subclasses|import|init)__", p.read_text("utf-8", "replace")):
                f.add("L007", HIGH, "聊天模板试图离开模板沙箱", rel, m[0], "MDL-04")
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
