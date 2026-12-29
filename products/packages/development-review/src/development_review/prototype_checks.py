"""K25 check of a prototype or vibe-coded app before real data or users: open database rules, server keys in the browser, missing checks.

Dangerous calls are seen by their name and within one line. Where a value comes from is not followed: a query or a page that is put together on one line and used on another passes,
and so do the calls of a library that no rule names."""
from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

from inspection_runtime.data_types import printable
from inspection_runtime.finding_output import CRIT, HIGH, LOW, MED, Found, files, path_check, read
from security_policies import coding_rules
from security_policies.application_source_rules import HTML_OUT, source
from security_policies.redaction import redact_sensitive

# The coding standard also has these. By the CWE of the rule, because a company numbers its own rules
SAME = {"V016": "CWE-79", "V017": "CWE-89", "V010": "secret", "V019": "secret"}
PAGE = (".html", ".htm")
SCRIPT, SCRIPT_END = re.compile(r"(?i)<script\b"), re.compile(r"(?i)</script")
LONG = 2000  # characters in a line. Beyond it is a bundle: the rules need the square of the length, so they get it in pieces that end at a semicolon
PIECE = re.compile(r".{500}[^;]{0,1500};?|.+")


def sql(schema: dict[str, str]) -> Found:
    """Migrations together: a later file can enable row level security for a table from an earlier one."""
    f, tables, secured, text = Found(), {}, set(), ""
    name = lambda s: s.replace('"', "").lower().removeprefix("public.")
    for file, t in sorted(schema.items()):
        t = re.sub(r"--[^\n]*|/\*[\s\S]*?\*/", lambda m: "\n" * m[0].count("\n"), t)
        for m in re.finditer(r'(?i)create\s+table\s+(?:if\s+not\s+exists\s+)?((?:"?\w+"?\.)?"?\w+"?)', t):
            tables[name(m[1])] = (file, t.count("\n", 0, m.start()) + 1)
        secured |= {name(m[1]) for m in re.finditer(r'(?i)alter\s+table\s+(?:only\s+)?((?:"?\w+"?\.)?"?\w+"?)\s+enable\s+row\s+level\s+security', t)}
        secured -= {name(m[1]) for m in re.finditer(r'(?i)alter\s+table\s+((?:"?\w+"?\.)?"?\w+"?)\s+disable\s+row\s+level\s+security', t)}
        for m in re.finditer(r"(?is)create\s+policy\s+(.*?);", t):
            if re.search(r"(?i)(using|with\s+check)\s*\(\s*(true|1\s*=\s*1)\s*\)", m[1]) and not re.search(r"(?i)to\s+service_role", m[1]):
                write = not re.search(r"(?i)\bfor\s+select\b", m[1])
                f.add("V002", CRIT if write else HIGH, "行级策略对所有人放行" + ("，包括写入" if write else ""), file, m[1].split("\n")[0], "PDL-07",
                      t.count("\n", 0, m.start()) + 1)
        if m := re.search(r"(?i)insert\s+into\s+storage\.buckets[^;]*\btrue\b", t):
            f.add("V003", MED, "公开的存储桶", file, "storage.buckets public = true", "PDL-07", t.count("\n", 0, m.start()) + 1)
        for m in re.finditer(r"(?is)create\s+(?:or\s+replace\s+)?function\s+(\S+?)\s*\(.*?security\s+definer.*?;", t):
            if "search_path" not in m[0]:
                f.add("V004", MED, "SECURITY DEFINER 函数没有固定 search_path，并且绕过行级安全", file, m[1], "PDL-07", t.count("\n", 0, m.start()) + 1)
        text += t
    if re.search(r"(?i)supabase|auth\.uid\(\)|storage\.buckets|\banon\b", text) or any("supabase" in k for k in schema):
        for t, (file, n) in tables.items():
            if t not in secured and "." not in t:
                f.add("V001", CRIT, "表没有启用行级安全：任何人用公开的 anon 密钥就能读写", file, t, "PDL-07", n)
    return f


def scripts(text: str) -> Iterator[tuple[int, str]]:
    """(number, line) of the scripts of a page, in one pass: a page of nothing but `<script` must not take hours."""
    at, n, counted = 0, 1, 0
    while (m := SCRIPT.search(text, at)) and (start := text.find(">", m.end()) + 1):
        at = end.start() if (end := SCRIPT_END.search(text, start)) else len(text)
        n, counted = n + text.count("\n", counted, start), start
        yield from enumerate(text[start:at].splitlines(), n)


def standard(d: dict, text: str, rel: str, found: Found, whole) -> list:
    """The coding standard on the same file, with its own severities: known calls that put a value into a shell, eval, SQL or HTML, one line at a time. Without the lines that `found` already reports for the same reason."""
    lines, name = list(enumerate(text.splitlines(), 1)), rel
    if rel.lower().endswith(PAGE):  # the standard has no language for a page. Its scripts are JavaScript; the text around them is not code
        lines, name = list(scripts(text)), f"{rel}.js"
    language = coding_rules.language(d, name)
    if not language:
        return []
    lines = [(n, x) for n, t in lines for x in (PIECE.findall(t) if len(t) > LONG else [t])]
    cwe, known, out = {r["id"]: r.get("cwe") for r in d["rules"]}, {(x.line, SAME.get(x.rule)): x.severity for x in found}, []
    for x in coding_rules.feedback(d, {name: lines}, LOW, whole if name == rel else lambda _: None):
        kind = "secret" if x.rule.startswith("SEC-") else cwe.get(x.rule)
        empties = kind == "CWE-79" and language == "javascript" and "innerHTML" in x.evidence and not HTML_OUT.search(x.evidence)  # el.innerHTML = "" puts nothing into the page
        if not empties and (kind is None or known.get((x.line, kind), 0) < x.severity):
            x.file, x.evidence = rel, printable(redact_sensitive(x.evidence)[0])  # the whole line: it can be a bundle, or hold a key
            out.append(x)
    return out


def check(path: Path, a=None) -> tuple[Found, list[str]]:
    f, schema, n, bundles, d = Found(), {}, 0, 0, coding_rules.load()
    root = path if path.is_dir() else path.parent
    for p in files(path, "*.sql", "*.js", "*.jsx", "*.ts", "*.tsx", "*.mjs", "*.vue", "*.svelte", "*.html", "*.htm", "*.py", "*.rules", "*.rules.json", ".env",
                   ".env.*", "*.env", *(g for gs in d["languages"].values() for g in gs), limit=20_000):
        rel = p.relative_to(root).as_posix()
        if p.name.endswith((".example", ".sample", ".template")):
            continue
        text = read(p, 20_000_000)
        n += 1
        if p.suffix == ".sql":
            schema[rel] = text
        elif p.name == ".env" or p.name.startswith(".env.") or p.suffix == ".env":
            f.add("V020", MED, "目录中有 .env 文件。确认它没有进入 Git 和发布包", rel, "", "PDL-07")
            f += source(text, rel)
        else:
            found = source(text, rel)
            bundles += any(len(t) > LONG for t in text.splitlines())
            f += found + standard(d, text, rel, found, lambda name, rel=rel, text=text: text if name == rel else "" if (root / name).is_file() else None)
    f += sql(schema)
    if n and not any(p.name == ".gitignore" and ".env" in p.read_text("utf-8", "replace") for p in [root / ".gitignore"] if p.exists()) and path.is_dir():
        f.add("V021", LOW, ".gitignore 没有排除 .env", ".gitignore", "", "PDL-07")
    return f, [f"检查了 {n} 个文件", *(x for x in (coding_rules.label(d), coding_rules.notice(d), f"{bundles} 个文件有很长的行，例如打包后的代码。编码规范分段检查了它们，可能漏掉跨段的写法" if bundles else "") if x),
               "只看单行中已知的危险调用，不跟踪数据从哪里来：分几行拼好再执行的内容看不到，要由人看", "这个检查找常见的错误，不能代替越权测试：用两个账号互相访问对方的数据"]


def arguments(p) -> None:
    path_check(p, check, "proto")
