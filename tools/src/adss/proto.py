"""K25 check of a prototype or vibe-coded app before real data or users: open database rules, server keys in the browser, missing checks."""
from __future__ import annotations

import base64
import json
import re
from pathlib import Path

from .checks import CRIT, HIGH, LOW, MED, Found, command, files, read

CLIENT = re.compile(r"(^|/)(src|app|pages|components|public|dist|build|out|client|www|static)/|\.(html|jsx|tsx|vue|svelte)$")
SERVER = re.compile(r"(^|/)(api|server|functions|supabase/functions|netlify|lambda|backend)/|\.server\.[jt]sx?$|route\.[jt]s$")
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.(eyJ[A-Za-z0-9_-]{8,})\.[A-Za-z0-9_-]{8,}")
PUBLIC_SECRET = re.compile(r"\b(NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC)_\w*(SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|OPENAI|ANTHROPIC|DEEPSEEK|API_SECRET)\w*")
MODEL_HOST = re.compile(r"api\.(openai|anthropic|deepseek|moonshot)\.com|generativelanguage\.googleapis\.com|dashscope\.aliyuncs\.com|open\.bigmodel\.cn|dangerouslyAllowBrowser:\s*true")
AUTH_WORD = re.compile(r"(?i)auth|session|getUser|jwt|verify|clerk|passport|middleware|requireUser|currentUser|permission|signature|token")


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


WRITE_ROUTE = re.compile(r"export\s+(async\s+)?(function|const)\s+(POST|PUT|PATCH|DELETE)\b|export\s+default\s+(async\s+)?function\s+handler"
                         r"|Deno\.serve\(|app\.(post|put|delete|patch)\(")


def source(text: str, rel: str) -> Found:
    f = Found()
    add = lambda r, s, t, m, c="PDL-07", ev=None: f.add(r, s, t, rel, ev or m[0], c, text.count("\n", 0, m.start()) + 1)
    client = bool(CLIENT.search(rel)) and not SERVER.search(rel)
    for m in JWT.finditer(text):
        try:
            role = json.loads(base64.urlsafe_b64decode(m[1] + "=" * (-len(m[1]) % 4))).get("role")
        except (ValueError, AttributeError):
            continue
        if role == "service_role":
            add("V010", CRIT, "service_role 密钥写在代码中：它绕过全部行级安全", m, ev="role=service_role")
    if m := PUBLIC_SECRET.search(text):
        add("V011", CRIT, "带公开前缀的变量会打包进浏览器代码", m)
    if client and (m := MODEL_HOST.search(text)):
        add("V012", HIGH, "浏览器直接调用模型 API，密钥会暴露给每个访问者", m)
    if m := re.search(r"allow\s+(read|write|read\s*,\s*write)[^;]*:\s*if\s+true", text):
        add("V013", CRIT if "write" in m[0] else HIGH, "Firebase 规则对所有人放行", m)
    if re.search(r"\.rules(\.json)?$|database\.rules", rel) and (m := re.search(r'"\.(read|write)"\s*:\s*"?true"?', text)):
        add("V013", CRIT, "Firebase 规则对所有人放行", m)
    if SERVER.search(rel) and (m := WRITE_ROUTE.search(text)) and not AUTH_WORD.search(text):
        add("V014", HIGH, "写接口中没有看到登录或权限检查", m)
    if m := re.search(r"(?i)(Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*|cors\(\s*\)|origin:\s*[\"']\*[\"'])", text):
        add("V015", MED, "允许任何网站跨域调用", m)
    if m := re.search(r"dangerouslySetInnerHTML|\bv-html=|\.innerHTML\s*=(?!\s*[\"'`]{2})|\{@html", text):
        add("V016", MED, "把内容当作 HTML 输出。内容来自模型或用户时会执行脚本", m, "OUT-03")
    if m := re.search(r"(?i)(execute|query|raw)\(\s*(f[\"']|`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)", text):
        add("V017", HIGH, "用字符串拼接 SQL", m)
    if m := re.search(r"(?i)(isAdmin|role)\s*[=:]\s*(localStorage|sessionStorage|req\.(body|query)|searchParams)", text):
        add("V018", HIGH, "角色由客户端决定", m)
    if m := re.search(r"(?i)(postgres(ql)?|mysql|mongodb(\+srv)?)://[^\s\"'`:]+:[^\s\"'`@$]{4,}@[^\s\"'`/]*(prod|rds\.amazonaws|rds\.aliyuncs|supabase\.co)", text):
        add("V019", CRIT, "原型直接连接生产数据库", m, "PDL-06", re.sub(r":[^:@/]+@", ":…@", m[0]))
    return f


def check(path: Path, a=None) -> tuple[Found, list[str]]:
    f, schema, n = Found(), {}, 0
    root = path if path.is_dir() else path.parent
    for p in files(path, "*.sql", "*.js", "*.jsx", "*.ts", "*.tsx", "*.mjs", "*.vue", "*.svelte", "*.html", "*.py", "*.rules", "*.rules.json", ".env",
                   ".env.*", "*.env", limit=20_000):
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
            f += source(text, rel)
    f += sql(schema)
    if not any(p.name == ".gitignore" and ".env" in p.read_text("utf-8", "replace") for p in [root / ".gitignore"] if p.exists()) and path.is_dir():
        f.add("V021", LOW, ".gitignore 没有排除 .env", ".gitignore", "", "PDL-07")
    return f, [f"检查了 {n} 个文件", "这个检查找常见的错误，不能代替越权测试：用两个账号互相访问对方的数据"]


def register(sub) -> None:
    command(sub, "proto-check", "K25 原型和 AI 生成应用检查（行级安全、浏览器中的密钥、公开规则）", check, "proto")
