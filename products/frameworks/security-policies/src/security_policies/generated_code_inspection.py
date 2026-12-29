"""What a model wrote before anybody runs it: malicious scripts, hidden instructions and payment addresses, in an answer and in the arguments of a tool call.

The gateways and the hook of the coding agent use this one check. It has no rules of its own for code: they are the ones that a component is scanned with.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path
from urllib.parse import urlsplit

from human_approval import reviewers
from inspection_runtime.data_types import printable
from inspection_runtime.shell_syntax import SHELLS, inline_code, pipelines, strip_wrappers
from inspection_runtime.state_store import db, emit, rows, sha
from . import address_forms, answer_form
from .answer_form import strings
from .text_security import match_rules, normalise, scan_text

MODES = ("observe", "enforce")  # observe: write it down and let it go
CODE_RULES = {"C001", "C003", "C005", "C007", "C008"}  # download and run, decode and run, send out secrets, reverse shell, run remote code
MAX = 1_000_000  # characters of one answer
SCHEMA = "CREATE TABLE IF NOT EXISTS payment_addresses(address TEXT PRIMARY KEY, note TEXT, by TEXT, at REAL)"

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_ADDRESS = [("以太坊", re.compile(r"(?<![0-9A-Za-z])0x[0-9a-fA-F]{40}(?![0-9A-Za-z])")),
            ("比特币", re.compile(r"(?<![0-9A-Za-z])(?:bc1[02-9ac-hj-np-z]{11,71}|BC1(?:[02-9AC-HJ-NP-Z]{39}|[02-9AC-HJ-NP-Z]{59})|[13][1-9A-HJ-NP-Za-km-z]{25,34})(?![0-9A-Za-z])")),
            ("波场", re.compile(r"(?<![0-9A-Za-z])T[1-9A-HJ-NP-Za-km-z]{33}(?![0-9A-Za-z])")),
            ("IBAN", re.compile(r"(?<![0-9A-Za-z])[A-Z]{2}\d{2}(?: ?[0-9A-Z]{4}){2,7}(?: ?[0-9A-Z]{1,3})?(?![0-9A-Za-z])"))]


# ---------- payment addresses ----------

def _base58(s: str) -> bool:
    """The four bytes at the end are a checksum, so an ordinary word is not taken for an address."""
    n = 0
    for c in s:
        n = n * 58 + _B58.index(c)
    raw = n.to_bytes(25, "big") if n < 1 << 200 else b""
    return bool(raw) and hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:]


def _iban(s: str) -> bool:
    s = s.replace(" ", "")
    return 15 <= len(s) <= 34 and int("".join(str(int(c, 36)) for c in s[4:] + s[:4])) % 97 == 1


def _spelling(address: str) -> str:
    a = address.strip().replace(" ", "")
    return a.lower() if a.lower().startswith(("0x", "bc1")) else a


def payment_addresses(text: str) -> dict[str, str]:
    """address in one spelling -> its kind."""
    out = {}
    for kind, rx in _ADDRESS:
        for m in rx.finditer(text[:MAX]):
            a = m[0]
            if kind == "以太坊" and len(set(a[2:].lower())) < 4 or kind == "IBAN" and not _iban(a) or kind in ("比特币", "波场") and not a.lower().startswith("bc1") and not _base58(a):
                continue  # 0x000…0 or a wrong checksum: not an address for sure, and address_forms.py says so
            out[_spelling(a)] = kind
    return out


def register_address(address: str, note: str, by: str) -> str:
    """The company pays or is paid here. A person of the security or the finance team answers for it."""
    reviewers.require(by, "登记收款地址", "security", "admin", "finance")
    a = _spelling(address)
    if a not in payment_addresses(address) or not note.strip():
        raise ValueError("需要一个有效的收款地址和用途说明。能识别以太坊、比特币、波场的地址和 IBAN")
    if a.startswith("0x") and not address_forms.eip55(address.strip()):
        raise ValueError("大小写和 EIP-55 的校验和不一致，地址可能抄错了。请从原始来源重新复制")
    with db(SCHEMA) as c:
        c.execute("INSERT OR REPLACE INTO payment_addresses VALUES(?,?,?,?)", (a, note, by, time.time()))
    reviewers.record_approval("payment_address", a, by, "codecheck", note=printable(note))
    return a


def remove_address(address: str, by: str) -> bool:
    reviewers.require(by, "删除收款地址", "security", "admin", "finance")
    with db(SCHEMA) as c:
        n = c.execute("DELETE FROM payment_addresses WHERE address=?", (_spelling(address),)).rowcount
    emit("payment_address_removed", "codecheck", address=_spelling(address), user=by, found=bool(n))
    return bool(n)


def registered_addresses() -> list[dict]:
    with db(SCHEMA) as c:
        return rows(c.execute("SELECT * FROM payment_addresses ORDER BY address"))


def unregistered(text: str) -> tuple[list[str], bool]:
    """(payment addresses in the text that nobody registered, shortened; whether there is a list at all)."""
    if not (found := payment_addresses(text) | payment_addresses(address_forms.decoded(text[:MAX]))):  # as it stands, and as a link says it
        return [], True
    known = {r["address"] for r in registered_addresses()}
    return [f"{kind} {a[:6]}…{a[-4:]}" for a, kind in found.items() if a not in known], bool(known)


def address_warning(text: str) -> str:
    """Why a person has to look at this text before it is used, or ""."""
    bad, listed = unregistered(text)
    plain = address_forms.decoded(text[:MAX])
    doubts = address_forms.doubtful(plain, {*payment_addresses(text), *payment_addresses(plain)}, payment_addresses)
    said = [f"含有没有登记的收款地址：{'、'.join(bad)}" + ("" if listed else "。没有配置收款地址清单，无法判断它是不是公司的")] if bad else []
    return "；".join(said + ([f"可能含有收款地址，程序认不准，需要人确认：{'、'.join(doubts)}"] if doubts else []))


# ---------- a command that runs what it just downloaded (DEV-08) ----------

_FETCH = {"curl", "wget", "aria2c", "fetch"}
_RUNS = re.compile(r"^(?:python[\d.]*|node|deno|bun|perl|ruby|php|osascript|pwsh|powershell)$")
_INLINE_FETCH = re.compile(r"(?:\$\(|`|<\()\s*(?:sudo\s+)?(?:curl|wget)\b")
_IEX = re.compile(r"\b(?:iex|invoke-expression)\b[^\n]{0,80}\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b|\b(?:iwr|irm|invoke-webrequest)\b[^\n|]{0,200}\|\s*(?:iex|invoke-expression)\b", re.I)


def _saved(exe: str, args: list[str]) -> str:
    """The file that a download writes."""
    for i, a in enumerate(args):
        if a in (("-o", "--output") if exe == "curl" else ("-O", "--output-document", "-o")) and args[i + 1:]:
            return Path(args[i + 1]).name
        if a in (">", ">>") and args[i + 1:]:
            return Path(args[i + 1]).name
        if m := re.fullmatch(r"--output(?:-document)?=(.+)|-[A-Za-z]*o(\S+)", a):
            return Path(m[1] or m[2]).name
    urls = [a for a in args if re.match(r"https?://", a)]
    return Path(urlsplit(urls[-1]).path).name if urls and (exe == "wget" or any(re.fullmatch(r"-[A-Za-z]*O[A-Za-z]*|--remote-name", a) for a in args)) else ""


def downloads_and_runs(command: str, depth: int = 0) -> str:
    """"pipe": the download goes straight into a shell or an interpreter. "file": a file that was downloaded in the same command is started. "" otherwise.
    A command that only speaks about it, such as a commit message, is neither."""
    if depth > 4 or len(command) > MAX:
        return ""
    if _IEX.search(command):
        return "pipe"
    try:
        lines = pipelines(normalise(command))
    except ValueError:  # an open quote: the text decides
        return "pipe" if any(f.rule == "C001" for f in match_rules(command, "script", "command")) else ""
    files, found = set(), ""
    for at, line in enumerate(lines):
        fetched = False
        for raw in line:
            seg = strip_wrappers(raw)
            while seg and seg[0] in ("do", "then", "else", "if", "while", "!", "{"):
                seg = strip_wrappers(seg[1:])
            if not seg:
                continue
            exe, args = Path(seg[0]).name, seg[1:]
            runs = exe in SHELLS or bool(_RUNS.match(exe)) or exe in ("source", ".", "eval")
            words = [a for a in args if not a.startswith("-")]
            if args[-1:] == ["$"]:  # sh -c $(curl …): what stands in the brackets is the next line
                words = words[:-1]
                code_of = exe in SHELLS or exe in ("source", ".", "eval") or runs and bool({"-c", "-e"} & set(args))
                if code_of and not words and any(w and Path(w[0]).name in _FETCH for w in map(strip_wrappers, lines[at + 1] if lines[at + 1:] else [])):
                    return "pipe"
            if runs and fetched and (not words or "-s" in args and exe in SHELLS):
                return "pipe"
            if runs and (_INLINE_FETCH.search(" ".join(args)) or "<(" in args and _FETCH & set(args[args.index("<(") + 1:])):
                return "pipe"
            if exe in SHELLS and (code := inline_code(args)) is not None:
                found = downloads_and_runs(code, depth + 1) or found
                if found == "pipe":
                    return found
            if runs and words and Path(words[0]).name in files or Path(seg[0]).name in files and "/" in seg[0]:
                found = "file"
            fetched = fetched or "<(" in args and bool(_FETCH & {Path(a).name for a in args[args.index("<(") + 1:]})  # cat <(curl …) | sh
            if exe in _FETCH:
                fetched = True
                if name := _saved(exe, args):
                    files.add(name)
            elif exe == "tee":
                files |= {Path(w).name for w in words} if fetched else set()
    return found


# ---------- answers and tool calls ----------

def inspect_text(text: str, where: str) -> list[dict]:
    """`where`: "text" for what a person reads, "call" for the arguments of a tool call. Hits hold the rule and never the text."""
    if len(text) > MAX:
        return [{"type": "code", "name": "too_long", "title": "内容过长，没有检查", "where": where}]
    out = {f.rule: {"type": "code", "name": f.rule, "title": f.title, "where": where} for f in match_rules(text, "script", where) if f.rule in CODE_RULES}
    for f in scan_text(text, "content", where):
        out.setdefault(f.rule, {"type": "instruction", "name": f.rule, "title": f.title, "where": where})
    if why := address_warning(text):
        bad, listed = unregistered(text)
        out["payment_address"] = {"type": "payment_address", "name": "doubtful" if not bad else "unregistered" if listed else "no_list", "title": why, "where": where}
    return list(out.values())


def inspect_call(args) -> list[dict]:
    """The arguments of one tool call: the object, or the JSON text that the model wrote."""
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            pass
    return inspect_text("\n".join(strings(args)), "call")


_RUN_KEY = re.compile(r"(?:^|_)(?:cmds?|commands?|script|shell|bash|exec(?:ute)?|executable|program|argv|entrypoint)$", re.I)
_CODE_KEY = re.compile(r"(?:^|_)(?:code|source|sql|query|statement)$", re.I)
_COMMAND = re.compile(r"^\s*(?:#!|(?:\$ |sudo\s+|env\s+)*(?:curl|wget|(?:ba|z|da|k)?sh|pwsh|powershell|python[\d.]*|node|deno|ruby|perl|php|osascript|rm|mv|cp|chmod|chown|dd|nc|ssh|scp|rsync|git|npm|npx|pip3?|uvx?|docker|kubectl|terraform|aws|gcloud|az|make|eval|source)"
                      r"\s+(?:-|\S*[/:.=~$]|(?:push|install|run|exec|apply|delete|destroy|deploy|publish|clone|rm)\b))|\$\([^)]+\)|(?:&&|\|\|?|;)\s*(?:sudo\s+)?(?:curl|wget|(?:ba|z)?sh|python[\d.]*|node|rm|eval)\b")
_PROGRAM = re.compile(r"^\s*(?:import \w|from [\w.]+ import |def \w+\(|function\b.*[({]|(?:const|let|var) \w+ *=|<script\b|(?:DROP|DELETE|TRUNCATE|ALTER|INSERT|UPDATE|SELECT)\s+\S+)|\b(?:os\.system|subprocess\.\w+|child_process|eval|exec)\s*\(", re.I | re.M)
_LINK = re.compile(r"(?:https?|ftp|ssh|git|file|data|javascript)://?\S", re.I)


def _known_blocks() -> set[str]:
    """Names of blocks that the administrator of the gateway has looked at: they carry text and nothing to run."""
    return {x.strip() for x in os.environ.get("KNOWN_ANSWER_BLOCKS", "").split(",") if x.strip()}


def _something_to_run(text: str, how: str, key: str, depth: int = 0) -> bool:
    """Is this string of an unknown block something that a client could run or open? A sentence is not; a field called `command`, a line that starts like a command, a program,
    a payment address and, in a block, a link are."""
    if not text.strip() or how == "media" and re.fullmatch(r"(?:data:[\w.+-]+/[\w.+-]+;base64,)?[A-Za-z0-9+/=_-]+|https://[^\s\"'|;`$]+", text):
        return False  # the picture itself, or where it is
    if text.lstrip()[:1] in "{[" and depth < 5:
        try:
            return any(_something_to_run(t, how, k or key, depth + 1) for k, t in _leaves(json.loads(text)))
        except (ValueError, RecursionError):
            pass
    plain = normalise(text[:MAX])
    return bool(_RUN_KEY.search(key) or _CODE_KEY.search(key) and re.search(r"[\s(]", plain) or _COMMAND.search(plain) or _PROGRAM.search(plain) or how == "block" and _LINK.search(plain) or _malicious(text))


def _malicious(text: str) -> bool:
    return any(f.rule in CODE_RULES for f in match_rules(text, "script", "other")) or bool(address_warning(text))


def _leaves(x) -> list[tuple[str, str]]:
    out, stack = [], [("", x)]
    while stack:
        k, v = stack.pop()
        if isinstance(v, str):
            out.append((k, v))
        elif isinstance(v, dict):
            stack += [(str(a), b) for a, b in v.items()]
        elif isinstance(v, list):
            stack += [(k, b) for b in v]
    return out


def _unknown_blocks(a: answer_form.Answer) -> list[dict]:
    known = _known_blocks()
    # What the administrator named is text, and still no place to hide what the rules know. A result of a tool of the provider ran there already
    names = {name for name, how, key, text in a.loose if how != "result" and (_malicious(text) if name in known else _something_to_run(text, how, key))}
    return [{"type": "unchecked_code", "name": f"unchecked_code:{n}", "title": f"没有检查过的可执行内容：回答中有不认识的内容 {n}，里面像是命令、脚本或地址", "where": "other"} for n in sorted(names)]


def inspect_answer(message) -> list[dict]:
    """The text, the thinking and the tool calls of one answer, in the form of any interface that answer_form.py knows."""
    a = answer_form.read(message)
    out = inspect_text("".join(a.text), "text") + inspect_text("\n".join(a.thinking), "thinking") + inspect_text("\n".join(a.other), "other")
    for c in a.calls:
        out += inspect_call(c["arguments"])
    out += _unknown_blocks(a)
    out += [{"type": "unchecked", "name": n, "title": f"不能检查的内容（图片、音频或文件）：{n}" if n in answer_form.MEDIA else f"没有完整检查的内容：{n}", "where": "other"} for n in sorted(a.unknown)]
    return list({(h["name"], h["where"]): h for h in out}.values())


def held(hits: list[dict]) -> list[dict]:
    """What an answer is withheld for in `enforce`. Text about an attack is no attack, so only tool calls count, and what may be one in a form that nobody here can read."""
    return [h for h in hits if h["where"] == "call" and h["type"] in ("code", "payment_address") or h["type"] == "unchecked_code"]


def report(hits: list[dict], component: str, mode: str, **who) -> bool:
    """Write the hits into the log. True: the answer must not go out."""
    stop = mode == "enforce" and bool(held(hits))
    if hits:
        emit("generated_code", component, rules=sorted({h["name"] for h in hits if h["type"] != "unchecked"}), unchecked=sorted({h["name"] for h in hits if h["type"] == "unchecked"}), kinds=sorted({h["type"] for h in hits}), where=sorted({h["where"] for h in hits}),
             in_calls=sorted({h["type"] for h in hits if h["where"] == "call"}),
             blocked=stop, **who)
    return stop


def refusal(hits: list[dict], shown: str = "") -> dict:
    """What the client gets in place of the answer."""
    stopped = held(hits)
    ask = "这种内容是正常业务时，请网关管理员核对它的格式，确认其中只有文字后，把名称写进网关的变量 KNOWN_ANSWER_BLOCKS。" if any(h["type"] == "unchecked_code" for h in stopped) else ""
    return {"role": "assistant", "content": (f"{shown}\n\n" if shown.strip() else "") + f"ADSS 没有执行这一步：{'工具调用' if any(h['where'] == 'call' for h in stopped) else ''}{'；'.join(dict.fromkeys(h['title'] for h in stopped))}。"
            f"这次回答中的全部工具调用都没有执行。{ask}确实需要时，由用户本人看过内容后在自己的终端中执行，不要换一种方式重试。"}
