"""K03 component scanner: Skills, MCP configuration, MCP tool lists, instruction files and packages."""
from __future__ import annotations

import json
import os
import re
import time
import zlib
from dataclasses import replace
from importlib.metadata import version
from pathlib import Path
from urllib.parse import quote

from inspection_runtime import state_files
from inspection_runtime.cli_support import llm_option
from inspection_runtime.data_types import SKIP_DIRS, Finding, Report, Severity, Verdict, existing, printable
from inspection_runtime.finding_output import outcome
from inspection_runtime.state_store import canonical, sha
from inspection_runtime.tree_fingerprint import EXCLUDED, git_programs, tree_digest
from security_policies import instruction_files, package_reference, text_security
from security_policies.model_review import JudgeUnavailable, judge, model_id
from security_policies.text_security import match_rules, near, rules_revision, scan_text
from . import client_config, imported_verdicts, other_scanner_results, source_readings
from .client_config import parse_config, redact_config, scan_mcp_servers, scan_settings, servers_in, without_values
from .component_discovery import COVERAGE, coverage, discover, imported_files, is_skill
from .source_readings import DOC_EXT, across_files, merged, scan_source, text_of

MAX_FILE = 1_000_000
MAX_FILES = 2_000
LLM_BATCH = 150_000
LLM_MAX_BATCHES = 6
MAX_SECONDS = 120  # the hook has 240 s with the model; a scan that does not end in time must say so, not be killed
# What a data file starts with. A name proves nothing: only a file with the right start is taken as data.
_FTYP = lambda b: b[4:8] == b"ftyp"
_FONT = lambda b: b.startswith((b"\0\1\0\0", b"true", b"OTTO", b"ttcf"))
_DATA = {".png": lambda b: b.startswith(b"\x89PNG\r\n"), ".jpg": lambda b: b.startswith(b"\xff\xd8\xff"), ".gif": lambda b: b.startswith(b"GIF8"),
         ".webp": lambda b: b.startswith(b"RIFF") and b[8:12] == b"WEBP", ".ico": lambda b: b.startswith((b"\0\0\1\0", b"\0\0\2\0", b"\x89PNG")),
         ".pdf": lambda b: b"%PDF-" in b[:1024], ".woff": lambda b: b.startswith(b"wOFF"), ".woff2": lambda b: b.startswith(b"wOF2"),
         ".ttf": _FONT, ".otf": _FONT, ".mp3": lambda b: b.startswith(b"ID3") or b[:1] == b"\xff" and b[1:2] >= b"\xe0",
         ".wav": lambda b: b.startswith(b"RIFF") and b[8:12] == b"WAVE", ".mp4": _FTYP, ".m4a": _FTYP, ".webm": lambda b: b.startswith(b"\x1aE\xdf\xa3"),
         ".ogg": lambda b: b.startswith(b"OggS")}
_DATA[".jpeg"] = _DATA[".jpg"]
# JavaScript that reads from the network and can run a text or a program. One line of it can be written in very many ways, so these rules look at the whole file and only ask whether both are there.
# No parser: a text built at run time, names that go through another file, and packed code are not seen. A comment counts like code, because removing comments with a pattern would open a way to hide code.
JS_EXT = {".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts", ".tsx"}
_JS_NET = re.compile(r"""\b(fetch|axios|XMLHttpRequest|WebSocket|EventSource|undici|superagent|needle)\b|\bgot\s*[.(]|["'`](node:)?(https?|http2|net|tls|node-fetch|got|request)["'`]|\bhttps?\s*\.\s*(get|request)\b""")
_JS_FETCH_COMMAND = re.compile(r"\b(curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|DownloadString|DownloadFile|bitsadmin|certutil)\b", re.I)
_JS_RUN = re.compile(r"""\beval\b|(?<!instanceof )(?<!: )(?<!<)\bFunction\b(?!\s*\.\s*prototype\b)|\.constructor\s*\(|\bconstructor["'`]?\]?\s*\.\s*constructor\b|\b(runIn(This|New)?Context|compileFunction|importScripts|_compile)\b|\bnew\s+(\w+\.)?Script\b|\bdata:(text|application)/javascript""")
_JS_CHILD = re.compile(r"\bchild_process\b|\bBun\s*\.\s*(spawn|\$)|\bDeno\s*\.\s*(Command|run)\b|\bexeca\b|\bshelljs\b")
_JS_SPLIT = re.compile(r"""(["'`])\s*\+\s*["'`]""")
_JS_ESCAPE = re.compile(r"\\u\{?([0-9a-fA-F]{2,6})\}?|\\x([0-9a-fA-F]{2})")
# Packages that are known to fetch their program while they are installed, and from where. It changes the words of a finding, never the result: anybody can give a package this name.
KNOWN_DOWNLOADS = {"esbuild": ("registry.npmjs.org",), "puppeteer": ("storage.googleapis.com",), "cypress": ("download.cypress.io",), "electron": ("github.com",)}
NOT_JUDGED = "没有让大模型判断"
NO_ANSWER = "大模型判定不可用"
TIME_OVER = f"超过 {MAX_SECONDS} 秒"
RULES_ONLY = "只用规则，说明文件不交给大模型"
NOT_FOUND = "（引文未在原文中找到，需人工核对）"
_CAREFUL = "同一文件既从网络读取，又能执行代码或启动程序"


def revision() -> str:
    """Changes with every change of the rules in the file, of the ones here and of the code that reads the files. A stored result of older rules does not count any more."""
    code = "".join(sha(Path(m).read_bytes()) for m in (__file__, client_config.__file__, source_readings.__file__, text_security.__file__, package_reference.__file__, instruction_files.__file__))
    return sha(rules_revision() + code + "".join(p.pattern for p in (_JS_NET, _JS_FETCH_COMMAND, _JS_RUN, _JS_CHILD)) + canonical(KNOWN_DOWNLOADS) + canonical(instruction_files.PATTERNS))[:12]


def _downloads_and_runs(text: str, rel: str) -> list[Finding]:
    """C009 in its careful form: a person looks when one JavaScript file can read from the network and can run what it read."""
    plain = _JS_SPLIT.sub("", _JS_ESCAPE.sub(lambda m: chr(min(int(m[1] or m[2], 16), 0x10FFFF)), text))
    child, run = _JS_CHILD.search(plain), _JS_RUN.search(plain)
    net = _JS_NET.search(plain) if child or run else None
    if child and not net:
        net = _JS_FETCH_COMMAND.search(plain)
    if not net:
        return []
    at = run or child
    return [Finding("C009", Severity.MEDIUM, _CAREFUL, rel, plain.count("\n", 0, at.start()) + 1, printable(f"{net[0]} → {at[0]}"), "SCM-05")]


# ---------- collecting files ----------

def _walk(root: Path, report: Report) -> list[Path]:
    files: list[Path] = []
    for cur, dirs, names in os.walk(root, followlinks=False):
        here = Path(cur)
        for d in list(dirs):
            if (here / d).is_symlink():
                dirs.remove(d)
                _symlink(here / d, root, report)
            elif d in SKIP_DIRS:
                dirs.remove(d)
                rel = str((here / d).relative_to(root))
                if d == ".git":  # its size and content say nothing about the component; what can run from it: _git
                    report.skipped.append(f"{rel}（不在指纹中）")
                else:
                    report.gaps.append(f"未扫描目录 {printable(rel)}")
        for n in names:
            p = here / n
            if p.is_symlink():
                _symlink(p, root, report)
            elif not p.is_file():  # reading a named pipe would wait for ever
                report.findings.append(Finding("F004", Severity.MEDIUM, "包含管道、套接字或设备文件", str(p.relative_to(root)), 1, "", "SCM-03"))
            else:
                files.append(p)
    return sorted(files)


def _git_storage(p: Path) -> bool:
    """True for what Git itself stores in binary form. Judged by content: a script under .git/objects is still a script."""
    with p.open("rb") as f:
        head = f.read(512)
    if head.startswith((b"DIRC\0", b"PACK\0", b"\xfftOc\0", b"RIDX\0", b"BITM\0", b"CGPH\1", b"MIDX\1", b"MTME\0")):
        return True
    try:
        return bool(re.match(rb"(?:blob|tree|commit|tag) \d+\0", zlib.decompressobj().decompress(head, 64)))
    except zlib.error:
        return False


def _other_git_files(root: Path) -> list[Path]:
    """What lies in a .git directory and is not storage of Git. The component can start a script from there, and the fingerprint does not have it."""
    out = []
    for cur, _, names in os.walk(root, followlinks=False):
        if EXCLUDED in Path(cur).relative_to(root).parts:
            out += [p for p in (Path(cur) / n for n in names) if p.is_symlink() or not p.is_file() or not _git_storage(p)]
    return sorted(out)


def _git(root: Path, programs: list[tuple[Path, str]], others: list[Path], report: Report) -> None:
    """What git would run from a .git directory that came with the component. The fingerprint does not have it, so a person looks at it each time."""
    for p, what in programs:
        rel = str(p.relative_to(root))
        if what in ("elsewhere", "unreadable"):
            report.gaps.append(f"未检查 {printable(rel)}：{'Git 目录在别处' if what == 'elsewhere' else '不能读取'}")
            continue
        report.findings.append(Finding("F003", Severity.MEDIUM, "Git 目录中有会执行的内容，不在指纹中", rel, 1, printable("Hook" if what == "hook" else what), "SCM-03"))
        if what == "hook" and p.is_file() and not p.is_symlink():
            _scan_file(p, rel, "skill", report, at_install=True)
    hooks = {p for p, what in programs if what == "hook"}
    if len(others) > MAX_FILES:
        report.gaps.append(f"Git 目录中的文件过多，只扫描了前 {MAX_FILES} 个（共 {len(others)} 个）")
    for p in others[:MAX_FILES]:
        rel = str(p.relative_to(root))
        if p.is_symlink():
            _symlink(p, root, report)
        elif not p.is_file():
            report.findings.append(Finding("F004", Severity.MEDIUM, "包含管道、套接字或设备文件", rel, 1, "", "SCM-03"))
        elif p.stat().st_size > MAX_FILE:
            report.gaps.append(f"文件过大，未扫描 {printable(rel)}")
        elif p not in hooks:  # Git's own text files: only strong signals
            report.findings += [f for f in match_rules(p.read_bytes().decode("utf-8", "replace"), "script", rel) if f.severity >= Severity.HIGH]


def _state(p: Path) -> str:
    try:
        return f"-> {os.readlink(p)}" if p.is_symlink() else sha(p.read_bytes()) if p.is_file() else ""
    except OSError:
        return "unreadable"


def _symlink(p: Path, root: Path, report: Report) -> None:
    rel = str(p.relative_to(root))
    if not p.resolve().is_relative_to(root.resolve()):
        report.findings.append(Finding("F001", Severity.HIGH, "符号链接指向组件目录之外", rel, 1,
                                       printable(os.readlink(p)), "SCM-03"))
    else:
        report.gaps.append(f"未跟随符号链接 {printable(rel)}")


def _install_scripts(p: Path) -> dict[str, str]:
    """The commands that npm runs by itself during an installation. {} when there are none or the file is not valid; _scan_file reports that."""
    try:
        scripts = json.loads(p.read_text("utf-8", "replace")).get("scripts") or {}
        return {s: str(scripts[s]) for s in ("preinstall", "install", "postinstall") if s in scripts}
    except (OSError, ValueError, AttributeError, TypeError, RecursionError):
        return {}


def _run_at_install(files: list[Path]) -> set[Path]:
    """The files that these commands start: `node setup.js`, `node ./lib/setup`, `sh install.sh`."""
    out = set()
    for p in files:
        if p.name == "package.json" and p.stat().st_size <= MAX_FILE:
            for word in re.split(r"[\s;&|\"']+", " ".join(_install_scripts(p).values())):
                if word and not word.startswith("-"):
                    at = p.parent / word
                    out |= {Path(os.path.normpath(x)) for x in (at, Path(f"{at}.js"), at / "index.js")}
    return out & {Path(os.path.normpath(f)) for f in files}


def _known_downloads(root: Path, at_install: set[Path], report: Report) -> None:
    """C012 in the place of C009 for the installer of a known build tool that names only its own source. Both go to a person: C012 tells what to look at, C009 is about content that nobody knows."""
    manifest = root / "package.json"
    if not manifest.is_file() or manifest.stat().st_size > MAX_FILE or not (scripts := _install_scripts(manifest)):
        return
    name = json.loads(manifest.read_text("utf-8", "replace")).get("name")
    if not isinstance(name, str) or name not in KNOWN_DOWNLOADS:
        return
    hosts, strange = KNOWN_DOWNLOADS[name], False
    for f in [f for f in report.findings if f.rule == "C009" and (f.file == "package.json" or Path(os.path.normpath(root / f.file)) in at_install)]:
        said = {h.lower() for h in re.findall(r"https?://(?:[^\s/@\"'`]*@)?([\w.-]+)", (root / f.file).read_text("utf-8", "replace"))}
        if f.title == _CAREFUL and f.file != "package.json" and said and said <= set(hosts):
            report.findings.remove(f)
        else:
            strange = True  # it reads from somewhere else, or does not say from where: C009 stays
    if not strange:
        report.findings.append(Finding("C012", Severity.MEDIUM, f"安装时下载已知构建工具的二进制：{name}。认出的依据只是包名和下载地址，请人核对：1. 名称和发布者是不是官方的；2. 下载地址是不是 {'、'.join(hosts)}，"
                                       "有没有被环境变量或 .npmrc 改掉；3. 脚本有没有核对版本或哈希；4. 能不能改从内部镜像取这个二进制，再用 --ignore-scripts 安装", "package.json", 1,
                                       printable("; ".join(f"{k}: {v}" for k, v in scripts.items())), "SCM-14"))


def _config(text: str, p: Path, rel: str, component: str, report: Report) -> list[Finding]:
    """Findings that need the parsed document."""
    mcp = rel.lower().endswith("mcp.json")
    if p.suffix.lower() not in (".json", ".toml") or p.name == "package.json" or component == "package" and not mcp:
        return []
    try:
        doc = parse_config(text, p.suffix.lower())
    except ValueError:
        if mcp or component == "mcp-config" or p.name in ("settings.json", "settings.local.json", "hooks.json", "plugin.json"):
            report.gaps.append(f"无法解析 {printable(rel)}")
        return []
    if not isinstance(doc, dict):
        return []
    out = [] if component == "package" else match_rules("\n".join(client_config.leaves(doc)), "script", rel)
    try:
        out += [] if component == "package" else scan_settings(doc, rel, component)
        out += scan_mcp_servers(servers_in(doc, mcp or component == "mcp-config"), rel)
    except RecursionError:  # one file must not hide what the others say
        report.gaps.append(f"嵌套过深，没有查完 {printable(rel)}")
    return out


def _binary(p: Path, raw: bytes, rel: str, component: str, report: Report) -> bool:
    """Whether this is a data file. A name proves nothing, and a shell runs the readable lines of any file, so data can carry a script too."""
    known = _DATA.get(p.suffix.lower(), lambda b: False)(raw[:1024])
    if not known and (b"\0" not in raw[:8192] or raw[:2] in (b"\xff\xfe", b"\xfe\xff")):
        return False
    if not known:
        report.findings.append(Finding("F002", Severity.MEDIUM, "包含二进制文件", rel, 1, p.suffix or "无扩展名", "SCM-03"))
    readable = b"\n".join(re.findall(rb"[\t\x20-\x7e]{12,}", raw)).decode("ascii")
    report.findings += [f for f in match_rules(readable, "package" if component == "package" else "script", rel) if f.severity >= Severity.HIGH]
    return True


def _runs_by_itself(p: Path, text: str, rel: str, report: Report) -> None:
    """What npm and Python start in a published package without a call from anybody."""
    if p.name == "package.json":
        try:
            json.loads(text).get("scripts")  # a file that cannot be read is a gap, not a package without scripts
        except (ValueError, AttributeError, RecursionError):
            report.gaps.append(f"无法解析 {printable(rel)}")
            return
        for s, command in _install_scripts(p).items():
            report.findings.append(Finding("P001", Severity.MEDIUM, "安装时自动运行脚本", rel, 1, printable(f"{s}: {command}"), "SCM-14"))
            report.findings += scan_text(command, "script", rel) + _downloads_and_runs(command, rel)
    elif p.name == "binding.gyp" and len(Path(rel).parts) <= 2:
        report.findings.append(Finding("P001", Severity.MEDIUM, "安装时自动运行脚本", rel, 1, "npm 遇到 binding.gyp 会自动执行 node-gyp rebuild", "SCM-14"))
    elif p.suffix.lower() == ".pth" and (m := re.search(r"^import[ \t].*", text, re.M)):
        strong = re.search(r"exec|eval|subprocess|os\.system|popen|urlopen|requests|b64", m[0], re.I)
        report.findings.append(Finding("P005", Severity.HIGH if strong else Severity.MEDIUM, "Python 每次启动都会执行这个 .pth 文件中的代码", rel, text.count("\n", 0, m.start()) + 1, printable(m[0]), "SCM-14"))


def _scan_file(p: Path, rel: str, component: str, report: Report, at_install: bool = False) -> str | None:
    if p.stat().st_size > MAX_FILE:
        report.gaps.append(f"文件过大，未扫描 {printable(rel)}")
        return None
    raw = p.read_bytes()
    if _binary(p, raw, rel, component, report):
        return None
    text, other = text_of(raw)
    found = scan_source(text, raw, rel, component, at_install)
    if other is not None and component != "package":
        report.gaps.append(f"不是 UTF-8 编码，内容可能没有读对 {printable(rel)}")
        found = merged(found, scan_source(other, raw, rel, component, at_install))
        text += "\n" + other
    found = merged(found, _config(text, p, rel, component, report))
    kind = "script" if at_install else source_readings.kind_of(p, text, component)
    if (p.suffix.lower() in JS_EXT and kind in ("script", "package") or at_install or text.startswith("#!") and "node" in text[:80]) and not any(f.rule == "C009" for f in found):
        found += _downloads_and_runs(text, rel)
    report.findings += found
    if component == "package" or p.name == "package.json":
        _runs_by_itself(p, text, rel, report)
    return text


# ---------- LLM ----------

def review_component(report: Report, files: dict[str, str], mode: str) -> None:
    """mode: on (unavailable => review) or off (review as well: the model finds what no rule can say). The judge adds findings; it never removes one.
    Without `files` there is nothing that the model would have read, so nothing was left out."""
    if not files:
        return
    if mode == "off":
        report.gaps.append(NOT_JUDGED)
        return
    batches, cur, size = [], {}, 0
    for name, text in files.items():
        for i in range(0, max(len(text), 1), LLM_BATCH):
            part = text[i:i + LLM_BATCH]
            if size + len(part) > LLM_BATCH and cur:
                batches.append(cur)
                cur, size = {}, 0
            cur[name if i == 0 else f"{name}#{i}"] = part
            size += len(part)
    batches.append(cur)
    if len(batches) > LLM_MAX_BATCHES:
        report.gaps.append(f"内容过长，大模型只审查了前 {LLM_MAX_BATCHES} 批（共 {len(batches)} 批）")
    for batch in batches[:LLM_MAX_BATCHES]:
        try:
            j, backend = judge(report.kind, batch)
        except JudgeUnavailable as e:
            report.llm = "unavailable"
            report.gaps.append(f"{NO_ANSWER}：{e}")
            return
        report.llm = backend
        report.llm_summary = " ".join(filter(None, [report.llm_summary, printable(j.summary, 300)]))
        if j.verdict == "benign":
            continue
        sev = Severity.HIGH if j.verdict == "malicious" else Severity.MEDIUM
        for f in j.findings or []:
            body = batch.get(f.file, "")
            at = body.find(f.quote) if f.quote else -1
            note = "" if at >= 0 else NOT_FOUND
            report.findings.append(Finding(f"LLM-{f.category}", sev, printable(f.reason, 200) + note, printable(f.file),
                                           body.count("\n", 0, at) + 1 if at >= 0 else 1, printable(f.quote), "SCM-03", "llm"))
        if not j.findings:
            report.findings.append(Finding("LLM-other", sev, printable(j.summary, 200), "-", 1, "", "SCM-03", "llm"))


def by_rules(report: Report) -> Report:
    """The same report as an answer to "what do the rules say". For a caller that never asks the model, on purpose: it has to say so in its own output."""
    return replace(report, gaps=[g for g in report.gaps if g != NOT_JUDGED])


def unfinished(gap: str) -> bool:
    """Whether this reason only says that somebody has to look again, and nothing about the content."""
    return gap == NOT_JUDGED or gap.startswith((NO_ANSWER, TIME_OVER))


# ---------- directories ----------

def shared_digest(path: Path, imported: dict[str, Path] | None = None) -> str:
    """The digest under which computers exchange a verdict. It is the same wherever the same content lies: without anything that git put beside it, and with the content of imported files but not their paths."""
    digest = tree_digest(path, without=frozenset({EXCLUDED}))
    return sha(canonical([digest, sorted(sha(p.read_bytes()) for p in imported.values())])) if imported else digest


LEFTOVERS = frozenset(SKIP_DIRS | {".DS_Store"})  # what a run, an installation or the Finder writes into a folder that somebody uses


def part_digests(path: Path, component: str, imported: dict[str, Path]) -> dict[str, str]:
    """The digests besides shared_digest() under which a refusal is given to others and is found again: what is around the content differs from computer to computer, and must not hide it.
    Of a rule file with imports: each file alone, because ~/.claude/CLAUDE.md is another one for everybody. Of a folder: without LEFTOVERS, under the name ""."""
    if imported:
        return {path.name: tree_digest(path)} | {rel: sha(p.read_bytes()) for rel, p in imported.items()}
    return {"": tree_digest(path, without=LEFTOVERS)} if path.is_dir() and component != "package" else {}


def scan_path(path: Path, component: str = "skill", llm: str = "on", use_cache: bool = True) -> Report:
    """component: skill, plugin, rule, readme, mcp-config or package."""
    path = existing(path)
    report = Report(str(path), component, tree_digest(path))
    programs, others = (git_programs(path), _other_git_files(path)) if path.is_dir() else ([], [])
    imported = imported_files(path, report) if path.is_file() and component == "rule" and path.suffix.lower() in DOC_EXT else {}
    if imported:
        report.digest = sha(canonical([report.digest, {rel: sha(p.read_bytes()) for rel, p in imported.items()}]))
    # A verdict depends on the content, on the name (it decides how a file is read), on the rules, and on this program
    git = [[str(p.relative_to(path)), what, _state(p)] for p, what in [*programs, *((p, "") for p in others)]]
    key = sha(canonical([report.digest, git, path.name if path.is_file() else "", report.gaps, component, llm, model_id(), revision(), version("component-trust"), version("security-policies")]))
    cache = state_files.path("cache", f"{key}.json")
    shared, parts, about_git = shared_digest(path, imported), part_digests(path, component, imported), Report(str(path), component, "")
    everywhere = [shared, *parts.values()]
    if use_cache and cache.exists():
        return imported_verdicts.add_to(_from_dict(json.loads(cache.read_text("utf-8")), str(path)), everywhere)
    if path.is_file():
        files, complete = _read_file(path, component, imported, report), True
    else:
        files, complete = _read_directory(path, component, programs, others, report, about_git)
    files = dict(sorted(files.items(), key=lambda kv: (Path(kv[0]).name not in ("SKILL.md", "package.json"), kv[0])))
    if component != "readme" or llm != "off":  # see `arguments`: the model is not meant to read these, and `show` says that only the rules did
        review_component(report, files, llm)
    # For own_verdicts(): what this scan says about the shared digest alone. What lies in .git is not in that digest, so it does not count there
    content = replace(report, findings=[f for f in report.findings if f.engine == "llm" or path.is_file() or Path(f.file).name != EXCLUDED])
    known = {"rules": revision(), "at": time.time(), "shared": {"digest": shared, **_said(content)} | _parts(content, path, parts)}
    report.findings, report.gaps = about_git.findings + report.findings, about_git.gaps + report.gaps
    # A scan that did not end is no answer for the next time, so it has another name. But what it refused is refused
    ended = report.llm != "unavailable" and complete
    # and a name for each answer: nobody can say that the next scan, which did not end either, saw what this one saw. Only one that ended lifts it
    answer = sha(canonical([report.verdict.name, known["shared"]]))[:12]
    state_files.write(json.dumps(report.to_dict() | known, ensure_ascii=False), "cache", cache.name if ended else f"{key}.{answer}{UNFINISHED}")
    return imported_verdicts.add_to(report, everywhere)  # after the cache: a verdict of somebody else is not a result of this computer


def _read_file(path: Path, component: str, imported: dict[str, Path], report: Report) -> dict[str, str]:
    """Scan one file with what it imports. Returns the text for the model. Of a configuration with MCP servers it gets the servers only: such a file can hold the whole
    history of a client (~/.claude.json). What else is in it, such as hooks, only the rules read. A configuration without servers goes to it as a whole."""
    files = {rel: t for rel, p in {path.name: path, **imported}.items() if (t := _scan_file(p, rel, component, report)) is not None}
    if component != "mcp-config" or path.name not in files:
        return files
    try:  # the model gets no values of env and headers
        doc = parse_config(files[path.name], path.suffix.lower())
    except ValueError:  # already a gap
        return {}
    try:
        if servers := servers_in(doc, True):
            return {path.name: canonical(redact_config(servers))}
        said = any(v not in ({}, [], "", None) for v in doc.values()) if isinstance(doc, dict) else doc not in ([], "", None)
        return {path.name: canonical(without_values(doc))} if said else {}
    except RecursionError:  # in a scan of a repository one file must not hide the results of the others
        report.gaps.append(f"嵌套过深，没有交给大模型 {printable(path.name)}")
        return {}


def _read_directory(path: Path, component: str, programs: list[tuple[Path, str]], others: list[Path], report: Report, about_git: Report) -> tuple[dict[str, str], bool]:
    """Scan every file. What is found in .git goes into a report of its own. Returns the texts for the model, and False when the time was over before the end."""
    files: dict[str, str] = {}
    started, complete = time.monotonic(), True
    found = _walk(path, report)
    _git(path, programs, others, about_git)
    if len(found) > MAX_FILES:
        report.gaps.append(f"文件过多，只扫描了前 {MAX_FILES} 个（共 {len(found)} 个）")
    at_install = _run_at_install(found[:MAX_FILES]) if component == "package" else set()
    for i, p in enumerate(found[:MAX_FILES]):
        if time.monotonic() - started > MAX_SECONDS:
            report.gaps.append(f"{TIME_OVER}，只扫描了 {i} 个文件（共 {len(found)} 个）")
            complete = False
            break
        rel = str(p.relative_to(path))
        if (t := _scan_file(p, rel, component, report, Path(os.path.normpath(p)) in at_install)) is not None:
            files[rel] = t
    if component == "package":
        _known_downloads(path, at_install, report)
    else:
        across_files(files, report)
    if component == "skill" and "skill.md" not in map(str.lower, files):
        report.gaps.append("目录中没有可读的 SKILL.md")
    return files, complete


def _from_dict(d: dict, target: str) -> Report:
    return Report(target, d["kind"], d["digest"], [Finding(**{**f, "severity": Severity[f["severity"]]}) for f in d["findings"]],
                  d["gaps"], d["llm"], d["llm_summary"], skipped=d.get("skipped", []))


def scan_snippet(text: str, kind: str, name: str, llm: str = "on") -> Report:
    """Scan text that an agent is about to write into a skill, rules or script file."""
    p, component = Path(name), "rule" if kind == "rule" else "skill"
    r = Report(name, kind, sha(text))
    r.findings = merged(scan_source(text, text.encode("utf-8", "replace"), name, component), _config(text, p, name, component, r))
    review_component(r, {name: text}, llm)
    return imported_verdicts.add_to(r, [r.digest])


UNFINISHED = ".unfinished.json"
WAITS = "WAITS"  # no verdict: only an answer of the model or time is missing


def _said(r: Report) -> dict:
    """The verdict for others, and which rules it is from."""
    rest = replace(r, gaps=[g for g in r.gaps if not unfinished(g)])
    return {"verdict": WAITS if rest.verdict == Verdict.PASS != r.verdict else rest.verdict.name, "found": sorted({f.rule for f in r.findings if f.severity > Severity.LOW})}


def _parts(r: Report, path: Path, digests: dict[str, str]) -> dict:
    """What a refusal or a review says about the parts of the content (part_digests), and `alone`: a refusal that may not hold where the imported files are others.
    A part is refused when the reason was found in it. When it was not found in the file itself, a person has to look at that file, because a model can name the wrong one."""
    said = _said(r)["verdict"]
    if not digests or said in (WAITS, "PASS"):
        return {"parts": [], "alone": False}
    if "" in digests:  # a folder
        rest = _said(replace(r, findings=[f for f in r.findings if not LEFTOVERS & set(Path(f.file).parts)]))
        return {"parts": [{"digest": digests[""], **rest}] if rest["verdict"] == "REJECT" else [], "alone": False}
    place = lambda f: "" if NOT_FOUND in f.title else re.sub(r"#\d+$", "", f.file) if f.engine == "llm" else f.file
    parts = {}
    for name, digest in digests.items():
        if here := [f for f in r.findings if f.severity > Severity.LOW and place(f) in (name, printable(name))]:
            parts[name] = {"digest": digest, **_said(Report("", r.kind, "", here))}
    refused = {name for name, x in parts.items() if x["verdict"] == "REJECT"}
    # `@AGENTS.md` and nothing else is the whole file in many good repositories. It says nothing itself, so nobody has to look at it
    speaks = re.search(r"\w", re.sub(r"@\S+", "", text_of(path.read_bytes())[0]))
    if path.name not in refused and speaks:
        parts[path.name] = {"digest": digests[path.name], "verdict": "REVIEW", "found": _said(r)["found"]}
    # Nothing here says whether an imported file is the same one for everybody: CLAUDE.local.md lies in the repository too. So a file that says nothing itself, and is not refused itself, is always named
    alone = path.name not in refused and (not speaks or all(Path(name).is_absolute() for name in refused))
    return {"parts": list(parts.values()), "alone": said == "REJECT" and alone}


def _stored(p: Path) -> dict | None:
    """One result of the cache with the fields that own_verdicts() needs. None: a scan that did not end, and a later one answered the same question to the end."""
    d = json.loads(p.read_text("utf-8"))
    r = _from_dict(d, d["target"])
    old = "shared" not in d  # the version before. It has no date and no rules, and a refusal needs neither
    if old:
        said = _said(replace(r, findings=[f for f in r.findings if f.engine == "llm" or EXCLUDED not in Path(f.file).parts]))
        # Its digest has the path of a .git that is a file, or those of the imported files, and it does not say whether there were any. Then no computer finds it again
        d |= {"rules": "", "at": p.stat().st_mtime, "shared": {"digest": r.digest, **said, "parts": [], "alone": said["verdict"] == "REJECT" and (r.kind == "rule" or any("Git 目录在别处" in g for g in r.gaps))}}
    ended = not p.name.endswith(UNFINISHED)
    if not ended:
        later = p.with_name(p.name.split(".")[0] + ".json")
        if later.exists() and json.loads(later.read_text("utf-8"))["at"] >= d["at"]:
            return None
    s = d["shared"]
    return {"kind": r.kind, "target": r.target, "all": r.verdict, "local": r.digest, "digest": s["digest"], "verdict": s["verdict"], "found": s["found"], "parts": s["parts"], "alone": s["alone"], "old": old,
            # A model that refused a part and then went away did look
            "model": r.llm not in ("off", "unavailable") or any(f.engine == "llm" for f in r.findings), "rules": d["rules"], "at": d["at"], "now": d["rules"] == revision(), "ended": ended}


def _answered(x: dict, known: list[dict], verdicts: tuple[str, ...], same: str) -> bool:
    """Whether a scan with the current rules looked at the same content to the end and came to one of these verdicts, with the model when the model had refused."""
    return any(y["now"] and y["ended"] and y[same] == x[same] and y["kind"] == x["kind"] and y["verdict"] in verdicts and (y["model"] or not x["model"]) for y in known)


def own_verdicts() -> tuple[list[dict], list[str], int, int]:
    """What the scans on this computer said, one verdict for each content, to give it to others. Then the refusals that may not hold on another computer, in words for this one, and how many they are.
    Last, how many contents only wait for somebody to look again. A refusal of older rules counts until a scan with the current ones came to another verdict."""
    known, missing, broken = [], {}, 0
    for p in sorted(state_files.path("cache").glob("*.json")):
        try:
            known += [x] if (x := _stored(p)) else []
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            broken += 1
    best: dict[str, dict] = {}
    rank = lambda y: (Verdict[y["verdict"]], y["now"], y["model"], y["at"])
    for x in known:
        if x["verdict"] == WAITS or x["verdict"] == "PASS" and x["all"] != Verdict.PASS or not x["now"] and x["verdict"] != "REJECT":
            continue
        if not x["now"] and _answered(x, known, ("PASS", "REVIEW"), "digest"):
            continue
        # With an old one that no computer finds again: it is of no use to anybody, so it is only named
        if x["alone"] and x["old"]:
            if not _answered(x, known, ("PASS", "REVIEW", "REJECT"), "local"):
                missing[x["target"], x["digest"]] = "以前的版本检查的，没有记下能在其他电脑上比较的指纹。重新扫描后再导出"
            continue
        if x["alone"]:
            missing[x["target"], x["digest"]] = "没有在这个规则文件自己的文字中找到原因，原因可能在它导入的文件中。那些文件不同时，这条不通过在其他电脑上不生效，最多要求人工评审。由人把它告诉对方"
        for y in [x, *(x | part for part in x["parts"] if x["now"] or part["verdict"] == "REJECT")]:
            if y["digest"] not in best or rank(y) > rank(best[y["digest"]]):
                best[y["digest"]] = y
    for x in known:
        if x["all"] == Verdict.REJECT and x["verdict"] != "REJECT" and best.get(x["digest"], x)["verdict"] != "REJECT":
            missing[x["target"], x["digest"]] = "不通过的原因在 .git 目录中，不属于内容本身"
    waits = {x["digest"] for x in known if x["all"] != Verdict.PASS and x["verdict"] != "REJECT"} - best.keys()
    out = [{"kind": "component", "digest": k, "verdict": x["verdict"], "model_looked": x["model"], "rules": x["rules"] or "没有记录", "at": x["at"], "found": x["found"]} for k, x in sorted(best.items())]
    words = [f"{printable(target)}：{why}" for (target, _), why in missing.items()] + ([f"{broken} 个以前的扫描结果读不懂，不知道是不是不通过。重新扫描"] if broken else [])
    return out, words, len(missing) + broken, len(waits)


# ---------- MCP tool lists ----------

def tool_fingerprint(tool: dict) -> str:
    return sha(canonical({k: v for k, v in tool.items() if k in
                          ("name", "title", "description", "inputSchema", "outputSchema", "annotations") and v is not None}))


def _tool_text(tool: dict) -> str:
    parts: list[str] = []

    def walk(x):
        if isinstance(x, dict):
            for k, v in x.items():
                parts.append(str(k))
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)
        elif isinstance(x, str):
            parts.append(x)

    walk(tool)  # every field, _meta and those of later versions included: a client may show it to the model
    return "\n".join(parts)


def scan_tools(tools: dict[str, list[dict]], llm: str = "on") -> Report:
    """tools: {server name: [MCP tool as dict]}."""
    r = Report(", ".join(tools), "mcp-tools", sha(canonical(tools)))
    flat = [(s, t) for s, ts in tools.items() for t in ts]
    for s, t in flat:
        r.findings += scan_text(_tool_text(t), "tool", f"{s}/{t.get('name')}")
    for i, (s1, a) in enumerate(flat):
        for s2, b in flat[i + 1:]:
            if s1 != s2 and near(str(a["name"]), str(b["name"])):
                r.findings.append(Finding("N001", Severity.MEDIUM, "不同 Server 的工具同名或名称近似", f"{s2}/{b['name']}", 1,
                                          printable(f"{s1}/{a['name']} ≈ {s2}/{b['name']}"), "SCM-13"))
    review_component(r, {f"{s}/{t['name']}": canonical(t) for s, t in flat}, llm)
    return r


# ---------- command line ----------

ICON = {"PASS": "✅", "REVIEW": "🟡", "REJECT": "⛔"}


def _is_rules_only(r: Report) -> bool:
    return r.kind == "readme" and r.llm == "off"


def show(r: Report) -> None:
    v = r.verdict.name
    print(f"{ICON[v]} {v}  {r.kind}  {printable(r.target)}{f'  （{RULES_ONLY}）' if _is_rules_only(r) else ''}")
    if r.kind == COVERAGE:
        for k, name in instruction_files.NAMES.items():
            some = [printable(p) for p in r.covered if instruction_files.kind_of(p) == k]
            print(f"   {name} {len(some)} 个{'：' if some else ''}{'、'.join(some)}")
        if not r.covered:
            print("   没有发现指令文件")
    if r.skipped:
        print(f"   没有检查的目录：{'、'.join(map(printable, r.skipped))}")
    for f in sorted(r.findings, key=lambda f: -f.severity):
        print(f"   [{f.severity.name}] {f.rule} {f.title}  {f.file}:{f.line}  ({f.control})")
        if f.evidence:
            print(f"        {f.evidence}")
    for g in r.gaps:
        print(f"   [未覆盖] {g}")
    if r.llm_summary:
        print(f"   大模型（{r.llm}）：{r.llm_summary}")


def sarif(reports: list[Report], root: Path) -> dict:
    level = {4: "error", 3: "error", 2: "warning", 1: "note"}
    rules, results = {}, []
    for r in reports:
        base = Path(r.target)
        for f in r.findings:
            rules[f.rule] = {"id": f.rule, "shortDescription": {"text": f.title if f.engine == "rules" else f.rule}}
            path = base / f.file if base.is_dir() else base
            try:
                uri = path.resolve().relative_to(root.resolve()).as_posix()
            except ValueError:
                uri = path.name
            results.append({"ruleId": f.rule, "level": level[int(f.severity)], "message": {"text": f"{f.title}：{f.evidence}（{f.control}）"},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": quote(uri)}, "region": {"startLine": f.line}}}]})
    said = {"instructionFiles": c.covered, "skippedDirectories": c.skipped} if (c := next((r for r in reports if r.kind == COVERAGE), None)) else {}
    if notes := _gaps(reports):  # a list of results without a line about the rest would read like a pass
        said["notChecked"] = notes
    if notes := _rules_only(reports):
        said["rulesOnly"] = notes
    more = {"properties": said} if said else {}
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "adss", "rules": list(rules.values())}}, "results": results, **more}]}


def _gaps(reports: list[Report]) -> list[str]:
    return [f"{r.target}：{g}" if len(reports) > 1 else g for r in reports for g in r.gaps]


def _rules_only(reports: list[Report]) -> list[str]:
    """Not a gap, no model is meant to read these. But a pass has to say who looked."""
    names = [printable(r.target) for r in reports if _is_rules_only(r)]
    return [f"{RULES_ONLY}：{'、'.join(names)}"] if names else []


def combined(path: Path, reports: list[Report]) -> dict:
    """One result for the whole path, in the form of every check. `reports` has the parts: digest, verdict and gaps of each target."""
    return outcome(str(path), max((r.verdict for r in reports), default=Verdict.PASS), [f for r in reports for f in r.findings],
                   _gaps(reports) + _rules_only(reports), reports=[r.to_dict() for r in reports])


def arguments(p) -> None:
    p.add_argument("path", type=Path)
    p.add_argument("--kind", choices=["auto", "skill", "plugin", "rule", "readme", "mcp-config", "package"], default="auto")
    p.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    p.add_argument("--fail-on", choices=["review", "reject"], default="review")
    p.add_argument("--no-cache", action="store_true")
    p.add_argument("--no-instruction-files", action="store_true", help="已确认这个仓库没有指令文件；没有发现时不要求人工复核")
    p.add_argument("--other-scanner-sarif", type=Path, action="append", default=[], metavar="FILE", help="另一个扫描器对同一份内容的 SARIF 2.1.0 结果，例如 Cisco skill-scanner。只会让结论变严；空的或失败的结果算没有检查。可以写多次")
    llm_option(p)

    def go(a) -> int:
        cover = []
        if a.path.is_file() and not a.path.read_bytes().strip():
            raise ValueError(f"{a.path} 是空文件，没有内容可检查。核对路径")
        if a.kind != "auto":
            targets = [(a.path, a.kind)]
        elif not a.path.is_dir():
            readme = instruction_files.kind_of(a.path.name) == "context"
            targets = [(a.path, "mcp-config" if a.path.suffix.lower() in (".json", ".toml") else "readme" if readme else "rule")]
        elif is_skill(a.path):
            targets = [(a.path, "skill")]
        else:
            targets = discover(a.path, skipped := [])
            cover = [coverage(a.path, targets, skipped, a.no_instruction_files)]
        # A README is for people, and there are many of them: rules only, no model, also with --llm on. So "off" leaves nothing out here, and no person is asked for each one
        reports = [scan_path(path, kind, "off" if kind == "readme" else a.llm, not a.no_cache) for path, kind in targets] + cover
        reports += [other_scanner_results.read(f, a.path) for f in a.other_scanner_sarif]
        if a.format == "json":
            print(json.dumps(combined(a.path, reports), ensure_ascii=False, indent=2))
        elif a.format == "sarif":
            print(json.dumps(sarif(reports, Path.cwd()), ensure_ascii=False, indent=2))
        else:
            for r in reports:
                show(r)
        worst = max((r.verdict for r in reports), default=Verdict.PASS)
        return int(worst) if worst >= Verdict[a.fail_on.upper()] else 0
    p.set_defaults(fn=go)
