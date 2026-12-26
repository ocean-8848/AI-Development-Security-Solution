"""K25 and K11 read application code with the same rules: keys in the browser, open rules, missing checks."""
from __future__ import annotations

import base64
import json
import re

from inspection_runtime.finding_output import CRIT, HIGH, MED, Found

CLIENT = re.compile(r"(^|/)(src|app|pages|components|public|dist|build|out|client|www|static)/|\.(html|jsx|tsx|vue|svelte)$")
SERVER = re.compile(r"(^|/)(api|server|functions|supabase/functions|netlify|lambda|backend)/|\.server\.[jt]sx?$|route\.[jt]s$")
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.(eyJ[A-Za-z0-9_-]{8,})\.[A-Za-z0-9_-]{8,}")
PUBLIC_SECRET = re.compile(r"\b(NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC)_\w*(SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|OPENAI|ANTHROPIC|DEEPSEEK|API_SECRET)\w*")
MODEL_HOST = re.compile(r"api\.(openai|anthropic|deepseek|moonshot)\.com|generativelanguage\.googleapis\.com|dashscope\.aliyuncs\.com|open\.bigmodel\.cn|dangerouslyAllowBrowser:\s*true")
AUTH_WORD = re.compile(r"(?i)auth|session|getUser|jwt|verify|clerk|passport|middleware|requireUser|currentUser|permission|signature|token")
WRITE_ROUTE = re.compile(r"export\s+(async\s+)?(function|const)\s+(POST|PUT|PATCH|DELETE)\b|export\s+default\s+(async\s+)?function\s+handler"
                         r"|Deno\.serve\(|app\.(post|put|delete|patch)\(")

HTML_OUT = re.compile(r"dangerouslySetInnerHTML|\bv-html=|\.innerHTML\s*\+?=(?!=|\s*[\"'`]{2})|\{@html|\{\{[^{}\n]{0,200}\|\s*safe\s*(?:\||\}\})")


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
    if m := HTML_OUT.search(text):
        add("V016", MED, "把内容当作 HTML 输出。内容来自模型或用户时会执行脚本", m, "OUT-03")
    if m := re.search(r"(?i)(execute|query|raw)\(\s*(f[\"']|`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)", text):
        add("V017", HIGH, "用字符串拼接 SQL", m)
    if m := re.search(r"(?i)(isAdmin|role)\s*[=:]\s*(localStorage|sessionStorage|req\.(body|query)|searchParams)", text):
        add("V018", HIGH, "角色由客户端决定", m)
    if m := re.search(r"(?i)(postgres(ql)?|mysql|mongodb(\+srv)?)://[^\s\"'`:]+:[^\s\"'`@$]{4,}@[^\s\"'`/]*(prod|rds\.amazonaws|rds\.aliyuncs|supabase\.co)", text):
        add("V019", CRIT, "原型直接连接生产数据库", m, "PDL-06", re.sub(r":[^:@/]+@", ":…@", m[0]))
    return f
