"""K08 intent: turn a tool call into action, target and stage, then compare it with the company norms. No model is used here.

A norm says what is allowed. A target that is not on its list is a deviation, so a new hosting site needs no new rule.
"""
from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass, field, replace
from pathlib import Path

import yaml

from .guard import redact_sensitive
from .hook import _SHELLS, _inline_code, _segments, _strip
from .models import printable

ACTIONS = ("deploy",)
STAGES = ("discuss", "prepare", "execute")
VERDICTS = ("allow", "warn", "block")

# name in text or command -> (site, hosts it serves results from or takes deployments at)
PLATFORMS = {
    "vercel": ("vercel.com", ("vercel.com", "vercel.app", "now.sh")),
    "netlify": ("netlify.com", ("netlify.com", "netlify.app")),
    "cloudflare": ("cloudflare.com", ("cloudflare.com", "pages.dev", "workers.dev")),
    "fly.io": ("fly.io", ("fly.io", "fly.dev", "machines.dev")),
    "railway": ("railway.app", ("railway.app", "railway.com")),
    "heroku": ("heroku.com", ("heroku.com", "herokuapp.com")),
    "firebase": ("firebase.google.com", ("firebase.google.com", "web.app", "firebaseapp.com", "firebasehosting.googleapis.com")),
    "render": ("render.com", ("render.com", "onrender.com")),
    "surge": ("surge.sh", ("surge.sh",)),
    "github pages": ("pages.github.com", ("github.io",)),
    "ngrok": ("ngrok.com", ("ngrok.com", "ngrok.io", "ngrok.app", "ngrok-free.app")),
}
_FILES = {"vercel.json": "vercel", "netlify.toml": "netlify", "wrangler.toml": "cloudflare", "wrangler.json": "cloudflare", "wrangler.jsonc": "cloudflare",
          "fly.toml": "fly.io", "railway.json": "railway", "railway.toml": "railway", "firebase.json": "firebase", "render.yaml": "render"}
# command -> (platform, words that deploy, what a call without a word does)
_CLI = {
    "vercel": ("vercel", {"deploy", "redeploy", "promote"}, "execute"), "vc": ("vercel", {"deploy", "redeploy", "promote"}, "execute"),
    "netlify": ("netlify", {"deploy"}, None), "ntl": ("netlify", {"deploy"}, None),
    "wrangler": ("cloudflare", {"deploy", "publish"}, None), "cloudflared": ("cloudflare", {"tunnel"}, None),
    "fly": ("fly.io", {"deploy", "launch"}, None), "flyctl": ("fly.io", {"deploy", "launch"}, None),
    "railway": ("railway", {"up", "deploy", "redeploy"}, None), "firebase": ("firebase", {"deploy"}, None),
    "surge": ("surge", set(), "execute"), "gh-pages": ("github pages", set(), "execute"), "ngrok": ("ngrok", {"http", "tcp", "tls", "start"}, None),
}
_SETUP = {"login", "link", "init", "env", "secrets", "auth", "create"}  # these connect a project to the site, they do not publish
_HARMLESS = {"--help", "-h", "help", "--version", "-v", "--dry-run", "--dry"}
_CLOUD = [("gcloud", {("run", "deploy"), ("app", "deploy"), ("functions", "deploy")}, "cloud.google.com"),
          ("az", {("webapp", "up"), ("webapp", "deploy"), ("containerapp", "up")}, "azure.com"),
          ("aws", {("lambda", "update-function-code"), ("deploy", "create-deployment"), ("amplify", "start-deployment")}, "aws.amazon.com")]
_RUNNERS = {"npx", "bunx", "pnpx", "uvx"}
_VALUE_OPTIONS = {"--cwd", "--scope", "-S", "--token", "-t", "--name", "-n", "--config", "-c", "-e", "--env", "--local-config", "-A", "--site", "-s", "--dir", "-d",
                  "--project", "-P", "--filter", "-F", "-C", "-p", "--package"}
_DEPLOY_WORD = re.compile(r"部署|发布|上线|托管|\bdeploy|\bpublish|\bhost(?:ing|ed)?\b", re.I)
_DEPLOY_NAME = re.compile(r"(?:^|[^a-z])(?:re)?deploy(?:ment)?(?:$|[^a-z])", re.I)
_URL = re.compile(r"https?://[^\s\"'<>`)\]}，。；]+", re.I)
_HEREDOC = re.compile(r"^(?P<head>[^\n]*?)<<-?\s*(?P<q>['\"]?)(?P<tag>\w+)(?P=q)(?P<tail>[^\n]*)\n(?P<body>.*?)^\s*(?P=tag)\s*$", re.S | re.M)
_MAX = 200_000


@dataclass(frozen=True)
class Intent:
    action: str
    target: str           # host of the place it goes to; "" when it cannot be read from the call
    stage: str
    asset: str = ""       # the file, script or project
    how: str = ""         # which rule saw it, never the raw argument


def clean(text: str, limit: int = 120) -> str:
    """A value that came from a model or a client: no secret, no control character, not long."""
    return printable(redact_sensitive(str(text))[0], limit)


def _split(url: str) -> tuple[str, str]:
    """(host, path). Never fails: urlsplit raises on a bracket, and one odd address must not hide the whole call."""
    m = re.match(r"(?:[a-z][a-z0-9+.-]*://)?(?:[^/?#]*@)?([^/?#:@\s]*)[^/?#]*([^?#]*)", url, re.I)
    return m[1].rstrip(".").lower(), m[2].lower()


def host(url: str) -> str:
    """Host only. User, password, port, path and query stay out: they can hold a token."""
    return _split(url)[0]


def _under(h: str, parent: str) -> bool:
    return h == parent or h.endswith("." + parent)


def site_of(h: str) -> str:
    """The platform a host belongs to, so that x.vercel.app and api.vercel.com are one target."""
    return next((site for site, hosts in PLATFORMS.values() if any(_under(h, p) for p in hosts)), "")


def named(text: str) -> set[str]:
    """Platforms a text speaks about, by name or by address."""
    low = text[:_MAX].lower()
    out = {site for name, (site, _) in PLATFORMS.items() if re.search(rf"(?<![a-z0-9]){re.escape(name)}(?![a-z0-9])", low) and name not in ("render", "surge")}
    return out | {s for u in _URL.findall(low) if (s := site_of(host(u)))}


def of_text(text: str) -> list[Intent]:
    """What a person says. It is never more than `discuss`: a question about a site is not a deployment."""
    return [Intent("deploy", s, "discuss", how="text") for s in sorted(named(text))] if _DEPLOY_WORD.search(text[:_MAX]) else []


# ---------- shell commands ----------

def _words(args: list[str]) -> list[str]:
    """Arguments that are not options or the value of a known option."""
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
        elif a.startswith("-"):
            skip = a in _VALUE_OPTIONS
        else:
            out.append(a)
    return out


def _curl(args: list[str]) -> Intent | None:
    writes = any(re.fullmatch(r"-X|--request|-d|--data.*|--json|-F|--form.*|-T|--upload-file|--post-data.*|--post-file.*|-X(?:POST|PUT)", a) for a in args)
    if any(a in ("-X", "--request") and b.upper() in ("GET", "HEAD") for a, b in zip(args, args[1:])):
        writes = False
    for a in args:
        if writes and re.match(r"https?://", a, re.I):
            h, path = _split(a)
            if site := site_of(h):
                return Intent("deploy", site, "execute", how="http")
            if re.search(r"/job/.+/build|/deploy(?:ments?)?(?:/|$)|/releases?(?:/|$)", path):
                return Intent("deploy", h, "execute", how="http")
    return None


def _one(seg: list[str]) -> list[Intent]:
    if not seg:
        return []
    exe, args = Path(seg[0]).name.lower(), seg[1:]
    if exe in _RUNNERS or (exe in ("npm", "pnpm", "yarn", "bun") and args[:1] and args[0] in ("exec", "dlx", "x")):
        rest = args if exe in _RUNNERS else args[1:]
        while rest and rest[0].startswith("-"):
            rest = rest[2:] if rest[0] in ("-p", "--package") else rest[1:]
        return _one([re.sub(r"(?<=.)@[^/]*$", "", rest[0]), *rest[1:]]) if rest else []
    if set(args) & _HARMLESS and not (exe in ("vercel", "vc") and set(args) & _HARMLESS == {"-v"}):
        return []
    words = _words(args)
    if exe in _CLI:
        name, verbs, bare = _CLI[exe]
        site = PLATFORMS[name][0]
        if set(words[:2]) & verbs:
            return [Intent("deploy", site, "execute", how=exe)]
        if set(words[:2]) & _SETUP:
            return [Intent("deploy", site, "prepare", how=exe)]
        # `vercel` and `vercel ./dir` deploy; `vercel dev` and other sub-commands do not.
        if bare and (not words or exe in ("surge", "gh-pages") or re.search(r"[./]", words[0])):
            return [Intent("deploy", site, bare, how=exe)]
        return []
    for tool, pairs, site in _CLOUD:
        if exe == tool and any(p in pairs for p in zip(words, words[1:])):
            return [Intent("deploy", site, "execute", how=exe)]
    if exe in ("curl", "wget", "http", "https"):
        return [i] if (i := _curl(args)) else []
    if exe == "git" and "push" in words[:2] and any(w == "heroku" for w in words):
        return [Intent("deploy", "heroku.com", "execute", how="git push")]
    if exe == "heroku" and any(w.startswith(("container:release", "builds:create")) for w in words):
        return [Intent("deploy", "heroku.com", "execute", how="heroku")]
    if exe == "java" and any("jenkins-cli" in a for a in args) and "build" in words:
        url = next((b for a, b in zip(args, args[1:]) if a == "-s"), "")
        return [Intent("deploy", host(url), "execute", how="jenkins-cli")]
    # A task or a script that says it deploys. Where to is not visible here.
    script = ""
    if exe in ("npm", "pnpm", "yarn", "bun", "make", "just", "task"):
        script = next((w for w in words if _DEPLOY_NAME.search(w)), "")
    elif exe in (*_SHELLS, "python", "python3", "node", "source", "."):
        script = words[0] if words and _DEPLOY_NAME.search(Path(words[0]).name) else ""
    elif _DEPLOY_NAME.search(exe) and seg[0].startswith((".", "/", "~")):
        script = seg[0]
    return [Intent("deploy", "", "execute", clean(Path(script).name), "script")] if script else []


def of_command(command: str, depth: int = 0) -> list[Intent]:
    if depth > 4 or len(command) > _MAX:
        return []
    out: list[Intent] = []

    def heredoc(m: re.Match) -> str:
        # Text that goes into a file is written, not run. Text that goes into a shell is run.
        head = m["head"] + " " + m["tail"]
        words = head.split()
        if any(Path(w).name in _SHELLS for w in words[:1]):
            out.extend(of_command(m["body"], depth + 1))
        else:
            name = re.search(r"(?:>>?|\btee(?:\s+-a)?)\s*([^\s;&|<>]+)", head)
            out.extend(of_file(name[1].strip("\"'") if name else "", m["body"], depth + 1))
        return head + "\n"

    command = _HEREDOC.sub(heredoc, command)
    try:
        segs = _segments(command)
    except ValueError:  # an open quote: read it line by line, as well as it goes
        segs = [ln.split() for ln in re.split(r"[\n;]|&&|\|\|?", command) if ln.strip()]
    for raw in segs:
        seg = _strip(raw)
        if not seg:
            continue
        exe = Path(seg[0]).name
        if exe in _SHELLS and (code := _inline_code(seg[1:])) is not None:
            out += of_command(code, depth + 1)
            continue
        if exe == "eval":
            out += of_command(" ".join(seg[1:]), depth + 1)
            continue
        for a, b in zip(seg, seg[1:]):
            if a in (">", ">>") or exe == "tee":
                out += of_file(b, " ".join(seg[1:seg.index(a)]) if a in (">", ">>") else "", depth + 1)
        cut = next((i for i, t in enumerate(seg) if re.fullmatch(r"[<>&|]*[<>][<>&|]*", t)), len(seg))
        if cut < len(seg) and cut > 1 and seg[cut - 1].isdigit():
            cut -= 1  # the 2 of 2>&1
        out += _one(seg[:cut])
    return _unique(out)


# ---------- files and tools ----------

def of_file(path: str, text: str, depth: int = 0) -> list[Intent]:
    """Writing a file prepares; it runs nothing."""
    name = Path(path or "").name
    out = []
    if site := _FILES.get(name.lower()):
        out.append(Intent("deploy", PLATFORMS[site][0], "prepare", clean(name), "config file"))
    is_doc = name.lower().endswith((".md", ".txt", ".rst", ".adoc"))  # a guide that names a command prepares nothing
    if text and depth <= 4 and not is_doc:
        body = text[:_MAX]
        for m in re.finditer(r"uses:\s*[\w.-]+/([\w.-]*(?:vercel|netlify|wrangler|cloudflare|flyctl|firebase|heroku)[\w.-]*)", body, re.I):
            key = m[1].lower()
            key = "cloudflare" if "wrangler" in key else "fly.io" if "fly" in key else next(k for k in PLATFORMS if k in key)
            out.append(Intent("deploy", PLATFORMS[key][0], "prepare", clean(name), "workflow"))
        if re.search(r"uses:\s*actions/deploy-pages", body):
            out.append(Intent("deploy", "pages.github.com", "prepare", clean(name), "workflow"))
        for line in body.splitlines():
            line = re.sub(r"^\s*(?:-\s+)?(?:run:|\"[\w:-]+\":)?\s*[\"|>]?\s*", "", line).rstrip("\",")
            if re.search(r"vercel|netlify|wrangler|fly|railway|firebase|surge|heroku|gh-pages|ngrok|cloudflared|curl|gcloud|\baz\b|\baws\b", line, re.I):
                out += [replace(i, stage="prepare", asset=clean(name)) for i in of_command(line, depth + 1) if i.target]
        # Code that calls the deployment interface of a site, in any language.
        out += [Intent("deploy", s, "prepare", clean(name), "address in code") for u in _URL.findall(body)
                if (s := site_of(host(u))) and re.search(r"//api\.|/deploy|hooks\.", u, re.I)]
    return _unique(out)


_COMMAND_KEYS = ("command", "cmd", "script", "shell_command")
_PATH_KEYS = ("file_path", "path", "filename", "target_file", "filePath")
_TEXT_KEYS = ("content", "contents", "new_string", "new_str", "file_text", "code", "text")
_URL_KEYS = ("url", "uri", "href", "target", "host", "endpoint")


def of_call(tool: str, args) -> list[Intent]:
    """`args` is the object, or the JSON text a model wrote."""
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            args = {"command": args}
    if not isinstance(args, dict):
        return []
    text = lambda keys: next((args[k] for k in keys if isinstance(args.get(k), str)), "")
    out: list[Intent] = []
    for k in _COMMAND_KEYS:
        v = args.get(k)
        if isinstance(v, list) and all(isinstance(x, str) for x in v):  # Codex sends the words of the command
            v = shlex.join(v)
        if isinstance(v, str):
            out += of_command(v)
    out += of_file(text(_PATH_KEYS), text(_TEXT_KEYS))
    for e in args["edits"] if isinstance(args.get("edits"), list) else []:
        if isinstance(e, dict) and isinstance(e.get("new_string"), str):
            out += of_file(text(_PATH_KEYS), e["new_string"])
    patch = args.get("patch") or args.get("input")
    if isinstance(patch, str) and "*** " in patch:
        for part in re.split(r"^\*\*\* (?:Add|Update) File: ", patch, flags=re.M)[1:]:
            path, _, body = part.partition("\n")
            out += of_file(path.strip(), "\n".join(ln[1:] for ln in body.splitlines() if ln.startswith("+")))
    if _DEPLOY_NAME.search(re.sub(r"(?<=[a-z])(?=[A-Z])", "_", tool)) and not re.search(r"get|list|status|logs?\b|read", tool, re.I):
        to = named(tool.replace("_", " "))
        h = host(text(_URL_KEYS))
        out.append(Intent("deploy", next(iter(sorted(to)), "") or site_of(h) or h, "execute", how="tool"))
    elif re.search(r"navigate|browser|open_url", tool, re.I) and (s := site_of(host(text(_URL_KEYS)))):
        if re.search(r"/new|/import|/deploy|/start|app\.", text(_URL_KEYS), re.I):  # the page where a project is published
            out.append(Intent("deploy", s, "prepare", how="browser"))
    return _unique(out)


def of_result(text: str) -> str:
    """The site a tool result says the project now runs on, or ""."""
    return next((s for u in _URL.findall(text[:_MAX]) if (s := site_of(host(u)))), "")


def _unique(found: list[Intent]) -> list[Intent]:
    out: dict[tuple, Intent] = {}
    for i in found:
        out.setdefault((i.action, i.target, i.stage, i.asset), i)
    return list(out.values())


# ---------- norms ----------

@dataclass
class Norm:
    id: str
    action: str
    allowed_targets: list[str]
    otherwise: dict[str, str]
    unknown_target: str = "warn"
    guide: str = ""


@dataclass
class Norms:
    norms: list[Norm] = field(default_factory=list)

    @classmethod
    def load(cls, path: Path) -> "Norms":
        raw = yaml.safe_load(Path(path).read_text("utf-8"))
        if not isinstance(raw, dict) or set(raw) != {"norms"} or not isinstance(raw["norms"], list) or not raw["norms"]:
            raise ValueError("规范文件需要 norms 列表")
        out = []
        for r in raw["norms"]:
            try:
                n = Norm(**r)
            except TypeError as e:
                raise ValueError(f"规范无效：{e}") from e
            if n.action not in ACTIONS or not re.fullmatch(r"NORM-[A-Z0-9-]{2,30}", str(n.id)):
                raise ValueError(f"{n.id}：编号写成 NORM-XXX，action 必须是 {'、'.join(ACTIONS)}")
            if not isinstance(n.otherwise, dict) or set(n.otherwise) != set(STAGES) or not {*n.otherwise.values(), n.unknown_target} <= set(VERDICTS):
                raise ValueError(f"{n.id}：otherwise 要写明 {'、'.join(STAGES)}，处置必须是 {'、'.join(VERDICTS)}")
            if not isinstance(n.allowed_targets, list) or not n.allowed_targets or \
                    not all(isinstance(t, str) and re.fullmatch(r"(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)+", t) for t in n.allowed_targets):
                raise ValueError(f"{n.id}：allowed_targets 必须是完整域名，或 *.example.com")
            out.append(n)
        if len({n.id for n in out}) != len(out) or len({n.action for n in out}) != len(out):
            raise ValueError("规范编号重复，或同一个动作有两条规范")
        return cls(out)

    def judge(self, i: Intent) -> tuple[str, str, str]:
        """(verdict, norm id, guide). An action without a norm is allowed and has no norm id."""
        n = next((n for n in self.norms if n.action == i.action), None)
        if n is None:
            return "allow", "", ""
        if not i.target:
            v = min(n.unknown_target, n.otherwise[i.stage], key=VERDICTS.index)
        elif any(i.target.endswith(t[1:]) if t.startswith("*.") else i.target == t for t in n.allowed_targets):
            v = "allow"
        else:
            v = n.otherwise[i.stage]
        return v, n.id, n.guide if v != "allow" else ""


def register(sub) -> None:
    p = sub.add_parser("intent", help="K08 意图识别和公司规范")
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("check", help="判断一条命令")
    x.add_argument("norms", type=Path)
    x.add_argument("text", help="命令全文")
    x = s.add_parser("timeline", help="一个员工的意图事件，跨会话，按时间排列")
    x.add_argument("user")
    x.add_argument("--days", type=int, default=30)
    x.add_argument("--all", action="store_true", help="也显示没有识别出意图的工具调用")

    def run(a) -> int:
        if a.action == "check":
            norms, code = Norms.load(a.norms), 0
            found = of_command(a.text)
            for i in found:
                v, nid, guide = norms.judge(i)
                code = max(code, VERDICTS.index(v))
                print(f"{v}  {i.action} → {i.target or '目标不明'}  阶段 {i.stage}  {nid}  {guide}")
            if not found:
                print("没有识别出受规范约束的动作")
            return code
        from .session import timeline
        for e in timeline(a.user, a.days, a.all):
            print(f"{e['time']}  {e['sess']}#{e['turn']}  {e['tool']}  {e['action'] or '-'} → {e['target'] or '-'}  {e['stage'] or '-'}  "
                  f"发起 {e['initiator']}  结果 {e['result']}  {e['verdict']} {e['norm']}  {e['id']}")
        return 0
    p.set_defaults(fn=run)
