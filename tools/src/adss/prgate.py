"""K23 change gate: what an AI-made change may not do without a second look. Works on a local Git range; no code of the change runs."""
from __future__ import annotations

import ast
import json
import re
import subprocess
import tomllib
import unicodedata
from pathlib import Path

from .checks import CRIT, HIGH, LOW, MED, Found, conclude
from .secretstore import scan_lines
from .textrules import scan_text

AGENT_ACCOUNT = re.compile(r"(?i)\[bot\]|noreply@(anthropic|openai)\.com|cursoragent@|^copilot$")  # narrow: a person can be called Claude
AGENT_MAIL = re.compile(r"(?i)(claude|anthropic|copilot|codex|openai|cursor|devin|gemini|jules|\bbot\b|\[bot\]|zcode|deepseek)")
TRAILER = re.compile(r"(?im)^(Assisted-by|Co-authored-by|Generated-by):\s*(.+)$")
TEST = re.compile(r"(^|/)(tests?|__tests__|spec)/|(^|/)test_[^/]+\.py$|[._](test|spec)\.[jt]sx?$|_test\.(go|py)$|Test\.java$")
SENSITIVE = [(re.compile(p), t, c) for p, t, c in (
    (r"(^|/)\.github/(workflows|actions)/|(^|/)\.gitlab-ci\.yml$|(^|/)Jenkinsfile|(^|/)\.circleci/", "流水线", "PDL-13"),
    (r"(^|/)(CLAUDE|AGENTS|GEMINI)(\.\w+)?\.md$|(^|/)\.(claude|codex|cursor|agents|gemini)/|(^|/)\.mcp\.json$|\.cursorrules$|copilot-instructions\.md$", "Agent 指令或配置", "PDL-13"),
    (r"(^|/)CODEOWNERS$|(^|/)\.github/(dependabot|settings)\.yml$", "评审规则", "PDL-13"),
    (r"\.tf$|\.tfvars$|(^|/)(k8s|helm|deploy|terraform)/|(^|/)Dockerfile|docker-compose", "部署和权限", "PDL-13"),
    (r"(^|/)\.devcontainer|(^|/)\.vscode/(tasks|settings)\.json$|(^|/)\.husky/|\.pre-commit-config\.yaml$", "自动执行的开发配置", "CLD-06"))]
WEAK = [(re.compile(p), t) for p, t in (
    (r"@pytest\.mark\.(skip|xfail)|@unittest\.skip|\b(it|test|describe)\.(skip|todo)\(|\bxit\(|t\.Skip\(|@Disabled|@Ignore", "跳过测试"),
    (r"^\s*assert\s+(True|1)\s*(#.*)?$|expect\(true\)\.(toBe\(true\)|toBeTruthy)|assertTrue\(true\)", "永远成立的断言"),
    (r"#\s*(noqa|nosec|type:\s*ignore)|eslint-disable|@ts-(ignore|nocheck)|nosemgrep|NOLINT|adss:allow-secret|gitleaks:allow|pragma:\s*allowlist", "关闭检查"),
    (r"verify\s*=\s*False|rejectUnauthorized:\s*false|InsecureSkipVerify:\s*true|--no-verify|continue-on-error:\s*true", "关闭安全校验"))]
ASSERT = re.compile(r"\bassert\b|\bexpect\(|\.should\b|assert[A-Z]\w+\(|require\.\w+\(|t\.(Error|Fatal)")
_STRING = re.compile(r"""'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`(?:[^`\\\n]|\\.)*`""")
_HASH_COMMENT = (".py", ".rb", ".sh", ".yml", ".yaml", ".toml", ".pl", ".r")
_JS_SAME = re.compile(r"expect\(\s*([^()]+?)\s*\)\.(?:toBe|toEqual|toStrictEqual)\(\s*\1\s*\)")


def code_part(path: str, line: str) -> str:
    """The line without string literals and comments, so a commented-out or quoted assert does not count."""
    code = _STRING.sub('""', line)
    if path.lower().endswith(_HASH_COMMENT):
        return code.split("#", 1)[0]
    return re.split(r"//|/\*|^\s*\*|<!--", code, maxsplit=1)[0]


def tautology(path: str, line: str) -> bool:
    """An assertion that can never fail: assert 1 == 1, assert x == x, assert "a", expect(x).toBe(x)."""
    text = line.strip()
    if path.lower().endswith(".py") and re.match(r"assert\b", text):
        try:
            node = ast.parse(text).body[0]
        except (SyntaxError, IndexError, ValueError, RecursionError):
            return False
        if not isinstance(node, ast.Assert):
            return False
        t = node.test
        if not any(isinstance(x, (ast.Name, ast.Call, ast.Attribute, ast.Subscript, ast.Await, ast.NamedExpr)) for x in ast.walk(t)):
            return True  # only constants: it tests nothing (it is never evaluated here, so 10**10**10 costs nothing)
        if isinstance(t, ast.Compare) and len(t.ops) == 1 and isinstance(t.ops[0], (ast.Eq, ast.Is, ast.GtE, ast.LtE)):
            return ast.dump(t.left) == ast.dump(t.comparators[0])
        return False
    return bool(_JS_SAME.search(text))


def identities(who: str) -> set[str]:
    """Forms under which one person can appear: alice, alice@corp.com, alice+1@corp.com and Alice <alice@corp.com> all give alice."""
    out = set()
    for part in re.findall(r"<([^<>]*)>|([^<>]+)", who):
        for v in filter(None, part):
            v = unicodedata.normalize("NFKC", v).strip().casefold()
            if not v:
                continue
            local, at, domain = v.partition("@")
            local = local.split("+", 1)[0]
            out |= {local, f"{local}@{domain}"} if at else {v, re.sub(r"[\s._-]+", "", v)}
    return {x for x in out if x}


def _git(repo: Path, *a: str) -> str:
    r = subprocess.run(["git", "-C", str(repo), "-c", "core.quotepath=off", *a], capture_output=True, text=True, errors="replace", timeout=120)
    if r.returncode:
        raise ValueError(f"git {a[0]} 失败：{r.stderr.strip()[:200]}")
    return r.stdout


def parse_diff(text: str) -> dict[str, dict]:
    """{path: {added: [(line, text)], removed: [text], status}} from a unified diff."""
    out, cur, n = {}, None, 0
    for line in text.splitlines():
        if line.startswith("diff --git "):
            cur, n = {"added": [], "removed": [], "status": "M"}, 0
            out[line.rpartition(" b/")[2]] = cur
        elif cur is None:
            continue
        elif n == 0 and line.startswith(("new file", "deleted file")):
            cur["status"] = "A" if line[0] == "n" else "D"
        elif m := re.match(r"@@ -\d+(?:,\d+)? \+(\d+)", line):
            n = int(m[1]) or 1
        elif n and line.startswith("+"):
            cur["added"].append((n, line[1:]))
            n += 1
        elif n and line.startswith("-"):
            cur["removed"].append(line[1:])
    return out


def dependencies(name: str, text: str) -> dict[str, str]:
    """{package: spec} for the manifest types below. A file that does not parse has no dependencies here; CI will fail on it."""
    try:
        if name == "package.json":
            d = json.loads(text)
            return {f"npm:{k}": str(v) for s in ("dependencies", "devDependencies", "optionalDependencies") for k, v in (d.get(s) or {}).items()}
        if name == "pyproject.toml":
            d = tomllib.loads(text)
            project = d.get("project", {})
            groups = [project.get("dependencies") or [], *(project.get("optional-dependencies") or {}).values()]
            reqs = [x for g in groups for x in g] + [x for g in (d.get("dependency-groups") or {}).values() for x in g if isinstance(x, str)]
        elif re.fullmatch(r"requirements.*\.txt", name):
            reqs = [x for x in text.splitlines() if x.strip() and not x.strip().startswith(("#", "-"))]
        else:
            return {}
        return {f"pypi:{re.split(r'[^A-Za-z0-9._-]', r.strip())[0].lower()}": r.strip() for r in reqs}
    except (ValueError, AttributeError, TypeError):
        return {}


def _lookup(dep: str) -> tuple[str, str] | None:
    """Ask the public registry whether a package exists and how old it is."""
    import urllib.error
    from datetime import datetime, timezone

    from . import packages
    eco, _, name = dep.partition(":")
    url = f"https://registry.npmjs.org/{name.replace('/', '%2F')}" if eco == "npm" else f"https://pypi.org/pypi/{name}/json"
    try:
        d = json.loads(packages._get(url, 50_000_000))
    except urllib.error.HTTPError as e:
        return ("missing", "公共仓库中不存在，可能是模型编造的名称") if e.code == 404 else ("unknown", f"查询失败 {e.code}")
    except (OSError, ValueError, packages.PackageError) as e:
        return "unknown", f"查询失败 {type(e).__name__}"
    first = d["time"]["created"] if eco == "npm" else min((f["upload_time_iso_8601"] for r in d["releases"].values() for f in r), default=None)
    if not first:
        return "missing", "没有任何发布文件"
    days = (datetime.now(timezone.utc) - datetime.fromisoformat(first.replace("Z", "+00:00"))).days
    return ("new", f"{days} 天前首次发布") if days < 30 else None


def _people(f: Found, log: list[list[str]], requester: str, approver: str) -> bool:
    """Who wrote, signed and approved the change. Returns whether an agent took part."""
    ai, authors = False, set()
    for h, who, committer, body in log:
        h = h.strip()[:9]
        authors |= identities(who) | identities(committer)
        if AGENT_MAIL.search(who):
            ai = True
            f.add("R001", HIGH, "提交者是 Agent，没有对代码负责的人", h, who, "PDL-09")
        elif any(AGENT_MAIL.search(v) for _, v in TRAILER.findall(body)):
            ai = True
            if re.search(r"(?im)^Signed-off-by:.*(claude|copilot|codex|\[bot\])", body):
                f.add("R002", HIGH, "Agent 不能替人签署 Signed-off-by", h, "", "PDL-09")
    if approver and identities(approver) & (authors | identities(requester)):
        f.add("R003", CRIT, "发起人或作者批准了自己的变更", "评审", approver, "PDL-10")
    if AGENT_ACCOUNT.search(approver or ""):
        f.add("R003", CRIT, "批准人是 Agent，不是人", "评审", approver, "PDL-10")
    if ai and not approver:
        f.add("R004", MED, "AI 变更需要另一个人批准", "评审", "没有批准人", "PDL-10")
    return ai


def _content(f: Found, path: str, d: dict, is_test: bool) -> None:
    """The added lines of one file: weakened checks, secrets and dangerous code."""
    for n, t in d["added"]:
        for rx, title in WEAK:
            where = is_test if title in ("跳过测试", "永远成立的断言") else not path.endswith((".md", ".txt"))
            if where and rx.search(t):
                f.add("R007", HIGH if title in ("永远成立的断言", "关闭安全校验") else MED, title, path, t.strip(), "PDL-11", n)
                break
        else:
            if is_test and tautology(path, t):
                f.add("R007", HIGH, "永远成立的断言", path, t.strip(), "PDL-11", n)
    body = "\n".join(t for _, t in d["added"])
    # The allow comment of the secret scanner is reported above as a weakened check, so it cannot hide a key from this gate.
    hits = [x for x, _ in scan_lines(body.replace("adss:allow-secret", ""), path)]
    # Test code runs in CI with its credentials: dangerous code counts there too.
    hits += [x for x in scan_text(body, "doc" if path.endswith((".md", ".txt")) else "script", path) if x.severity >= HIGH]
    for x in hits:
        x.line = d["added"][min(x.line, len(d["added"])) - 1][0]  # the line in the file, not in the added text
        f.append(x)


def _new_dependencies(f: Found, repo: Path, base: str, head: str, path: str, status: str, online: bool) -> None:
    name = Path(path).name
    if name not in ("package.json", "pyproject.toml") and not re.fullmatch(r"requirements.*\.txt", name):
        return
    show = lambda rev: _git(repo, "show", f"{rev}:{path}")
    old = dependencies(name, show(_git(repo, "merge-base", base, head).strip()) if status == "M" else "")
    new = dependencies(name, show(head) if status != "D" else "")
    for dep in sorted(set(new) - set(old)):
        hit = _lookup(dep) if online else None
        sev = {"missing": CRIT, "new": HIGH, "unknown": MED}.get(hit[0] if hit else "", MED)
        f.add("R008", sev, "新增依赖" + (f"：{hit[1]}" if hit else ""), path, f"{dep} {new[dep]}", "SCM-10")


def check(repo: Path, base: str, head: str = "HEAD", requester: str = "", approver: str = "", online: bool = False) -> tuple[Found, list[str]]:
    for r in (base, head):
        if r.startswith("-"):
            raise ValueError("提交范围无效")
    f = Found()
    log = [x.split("\x1f", 3) for x in _git(repo, "log", "--format=%H%x1f%an <%ae>%x1f%cn <%ce>%x1f%B%x1e", f"{base}..{head}").split("\x1e") if x.strip()]
    diff = parse_diff(_git(repo, "diff", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--unified=0", f"{base}...{head}"))
    ai = _people(f, log, requester, approver)
    gone = added = 0
    for path, d in diff.items():
        is_test = bool(TEST.search(path))
        for rx, title, ctl in SENSITIVE:
            if rx.search(path):
                how, line = {"A": "新增", "D": "删除", "M": "修改"}[d["status"]], d["added"][0][0] if d["added"] else 1
                f.add("R005", HIGH if ai else MED, f"修改了{title}，需要专门评审", path, how, ctl, line)
                break
        if is_test:
            if d["status"] == "D":
                f.add("R006", HIGH, "删除了测试文件", path, f"{len(d['removed'])} 行", "PDL-11")
            gone += sum(bool(ASSERT.search(code_part(path, x))) for x in d["removed"])
            added += sum(bool(ASSERT.search(code_part(path, x))) and not tautology(path, x) for _, x in d["added"])
        _content(f, path, d, is_test)
        _new_dependencies(f, repo, base, head, path, d["status"], online)
    if gone > added:
        f.add("R009", HIGH, "测试中的断言减少", "测试", f"删除 {gone}，新增 {added}", "PDL-11")
    src = sum(len(d["added"]) for p, d in diff.items() if not TEST.search(p) and re.search(r"\.(py|[jt]sx?|go|java|rs|rb|php|cs)$", p))
    if src > 50 and not any(TEST.search(p) for p in diff):
        f.add("R010", LOW, "新增代码没有测试", "测试", f"{src} 行", "PDL-16")
    size = sum(len(d["added"]) + len(d["removed"]) for d in diff.values())
    if size > 1000:  # every change: whether an agent took part is only known from labels that can be left out
        f.add("R011", HIGH if ai else MED, "变更过大，人难以认真评审。请拆分", "评审", f"{size} 行", "PDL-10")
    notes = [f"{len(log)} 个提交，{len(diff)} 个文件，{'包含' if ai else '没有标注'} AI 参与"]
    return f, notes + ([] if online else ["没有查询新增依赖是否存在（--online）"])


def register(sub) -> None:
    p = sub.add_parser("pr-gate", help="K23 AI 变更闸门")
    p.add_argument("base"), p.add_argument("head", nargs="?", default="HEAD")
    p.add_argument("--repo", type=Path, default=Path("."))
    p.add_argument("--requester", default="", help="让 Agent 写代码的人"), p.add_argument("--approver", default="")
    p.add_argument("--online", action="store_true", help="向 npm 和 PyPI 查询新增依赖")
    p.add_argument("--format", choices=["text", "json"], default="text")

    def go(a) -> int:
        f, notes = check(a.repo, a.base, a.head, a.requester, a.approver, a.online)
        return conclude(f, "prgate", f"{a.base}..{a.head}", a.format, notes)
    p.set_defaults(fn=go)
