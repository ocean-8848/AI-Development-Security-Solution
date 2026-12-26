"""K26 one read-only check of a repository or folder: deployment files, Helm values, gateway configuration and known vulnerabilities, with a baseline and reports.

It sends nothing, writes nothing below the target, follows no links and prints no secret. Exit code: 0 report only, or nothing at the --fail-on level;
1 nothing at that level, but a file could not be checked; 2 a new finding at that level; 3 wrong arguments or a wrong baseline.
"""
from __future__ import annotations

import html
import json
import os
import re
import signal
import stat
import threading
from collections import Counter
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from fnmatch import fnmatchcase
from pathlib import Path

import yaml

from . import aivuln, deploy, gwaudit
from .checks import CRIT, HIGH, LOW, MED, SKIP, Found, yaml_docs
from .guard import SECRETS
from .models import Report, Severity, printable
from .scan import sarif
from .secretstore import scan_lines
from .store import emit, sha

MAX_BYTES, MAX_FILES, SECONDS, MAX_DAYS = 2_000_000, 5000, 10, 366
YAML, LOCK = (".yml", ".yaml"), (*aivuln.LOCKS, "package.json", "pyproject.toml")
# A YAML or JSON file that cannot be parsed matters only when it looks like one of the files below.
LOOKS = re.compile(r"(?m)^(apiVersion|services|model_list|binds|gateways)\s*:|^\s*\"(apiVersion|services|model_list|binds|gateways)\"\s*:")
TEMPLATE = re.compile(r"(?m)^\s*(\{[%{]|FROM\b.*\{\{)")
FIX = {
    "B000": "修正 YAML 语法", "B001": "写明版本号，最好再加 @sha256 摘要", "B002": "从镜像中删除密钥并更换它；构建时用 BuildKit secret，运行时由密钥库注入",
    "B003": "先下载固定版本，核对哈希，再执行", "B004": "用 .dockerignore 排除这些文件；已经发布的镜像中的凭证要更换", "B005": "去掉 trust_remote_code；只加载 safetensors，并只允许具体的来源",
    "B006": "加入非 root 的 USER；Kubernetes 设置 runAsNonRoot: true", "B010": "去掉 privileged，只加需要的能力", "B011": "去掉 host 命名空间，用端口映射或 Service",
    "B012": "去掉这些能力", "B013": "改用命名卷；需要容器 API 时用只开放必要接口的代理", "B014": "绑定 127.0.0.1 或内部网络，由带鉴权的网关对外", "B015": "把值移到密钥库或 Secret，更换已经提交的值",
    "B016": "去掉默认值，写成 ${变量:?必须设置}", "B017": "接入 internal 网络，或者加默认拒绝的出站 NetworkPolicy，只开放白名单", "B018": "出站规则只写需要的地址，并排除 169.254.0.0/16",
    "B020": "设置 automountServiceAccountToken: false", "B021": "设置 runtimeClassName，使用 gVisor 或 Kata", "B022": "设置 allowPrivilegeEscalation: false", "B023": "设置 CPU 和内存上限",
    "B024": "设置只读根文件系统，丢弃全部能力（ALL），再逐个加回需要的能力和可写目录", "B025": "打开鉴权，并更换曾经暴露的凭证", "B026": "配置访问密钥，从密钥库注入；同时只绑定内部网络", "B027": "换成随机口令，从密钥库注入",
    "G001": "改用 https", "G002": "确认上游经过批准；批准后用 --approve-upstream 写明域名", "G003": "从环境变量或密钥库读取，并更换这个密钥", "G004": "写明带日期或版本编号的模型", "G005": "设置随机的主密钥，用 os.environ/ 引用",
    "G006": "关闭正文日志，或者脱敏并设定保留期", "G007": "设置保留期", "G008": "设置 disable_env_credential_login: true，用 SSO 登录", "G009": "关闭 allow_client_side_credentials", "G010": "去掉 user_url_validation: false",
    "G011": "设置 turn_off_message_logging: true，或者使用内部的日志平台", "G012": "去掉透传接口，或者设置 auth: true", "G013": "改为出错时拒绝", "G014": "改为拦截", "G015": "设置 streaming_buffer_until_moderated: true",
    "G016": "设置 default_on: true", "G017": "改用 https", "G018": "增加 mode 为 post_call 的护栏", "G020": "隔离主机，更换全部密钥，升级到干净的版本", "G021": "升级", "G022": "写明版本号", "G023": "设置 LITELLM_SALT_KEY",
    "G024": "设置为 True，或者在反向代理上阻断", "G025": "修改初始口令，先初始化再开放网络", "G026": "设置随机的 SESSION_SECRET", "G027": "换成随机口令", "G028": "关闭调试模式", "G029": "加 --headless，或者设置 NODE_ENV=production；只绑定内部网络",
    "G033": "把 TRUSTED_CUSTOM_HOSTS 设为批准的上游", "G034": "把 mode 改为 strict", "G035": "加入认证策略，或者确认前面的代理已经认证", "G040": "改为 FAIL_CLOSE", "G041": "给插件镜像加 @sha256 摘要", "G042": "打开两个方向的检查",
    "G043": "把阈值改为 high 或更严", "G044": "设置 failure_mode_allow: false", "G045": "为每条模型路由配置认证", "G046": "加入认证插件", "G047": "检查全部消息", "G048": "只列出需要的工具，不转发凭证，不关闭转义",
    "V001": "升级到写明的版本", "V005": "隔离主机，更换全部密钥，换成干净的版本"}
SECRET_FIX = "删除并更换这个密钥，改由密钥库注入"
LABEL = {CRIT: "严重", HIGH: "高", MED: "中", LOW: "低"}
fix = lambda rule: SECRET_FIX if rule.startswith("SEC-") else FIX.get(rule, "按这条发现的说明修改")


# ---------- read the folder ----------

class Slow(BaseException):
    """Not an Exception, so that no check can swallow it."""


class Other(Exception):
    """Not a deployment file, whatever its name says."""


@contextmanager
def deadline(seconds: float):
    """Stop a file that is made to be slow. Only the main thread of a POSIX system has this timer; elsewhere the size limits remain."""
    if threading.current_thread() is not threading.main_thread() or not hasattr(signal, "SIGALRM"):
        yield
        return

    def stop(*_):
        raise Slow
    old = signal.signal(signal.SIGALRM, stop)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def docker_name(name: str) -> bool:
    return bool(re.fullmatch(r"(?i)(.*\.)?(docker|container)file([._-].*)?", name)) and not name.lower().endswith((".dockerignore", ".md", ".py", ".sh"))


def wanted(name: str, folder: str = "") -> bool:
    return docker_name(name) or name.lower().endswith((*YAML, ".json")) or name in LOCK or bool(re.fullmatch(r".*(requirements|constraints).*\.txt", name)) or name.endswith(".txt") and folder == "requirements"


def walk(root: Path, exclude: list[str]) -> tuple[list[Path], list[tuple[str, str]], list[str]]:
    """(files, what was not checked and why, notes)."""
    if root.is_symlink() or not root.exists():
        raise ValueError(f"目标不存在，或者是符号链接：{root}")
    if root.is_file():
        return [root], [], []
    out, missed, skipped, left = [], [], Counter(), 0

    def failed(e: OSError) -> None:
        missed.append((os.path.relpath(e.filename, root), "目录不能读取"))
    for cur, dirs, names in os.walk(root, onerror=failed):
        here = Path(cur)
        for d in sorted(dirs):
            if (here / d).is_symlink():
                missed.append(((here / d).relative_to(root).as_posix(), "符号链接指向的目录，没有跟随"))
            elif d in SKIP:
                skipped[d] += 1
        dirs[:] = sorted(d for d in dirs if d not in SKIP and not (here / d).is_symlink())
        for n in sorted(names):
            p = here / n
            rel = p.relative_to(root)
            if here.name == "charts" and n.endswith(".tgz"):
                missed.append((rel.as_posix(), "打包的子 Chart，没有解开"))
            elif wanted(n, here.name):
                if any(fnmatchcase(rel.as_posix(), g) for g in exclude):
                    left += 1
                elif p.is_symlink():
                    missed.append((rel.as_posix(), "符号链接，没有跟随"))
                else:
                    out.append(p)
    notes = [f"按 --exclude 跳过 {left} 个文件"] if left else []
    if skipped:
        notes.append("没有进入这些目录：" + "、".join(f"{d}（{n} 个）" for d, n in sorted(skipped.items())))
    if len(out) > MAX_FILES:
        missed.append((".", f"文件太多：只检查了前 {MAX_FILES} 个，另有 {len(out) - MAX_FILES} 个没有检查"))
    return out[:MAX_FILES], missed, notes


def load(p: Path) -> str:
    """The text of a regular file. A link, a device or a pipe is refused by the system call itself."""
    fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode):
            raise ValueError("不是普通文件")
        raw = f.read(MAX_BYTES + 1)
    text = raw.decode("utf-8-sig", "replace")
    problem = f"大于 {MAX_BYTES // 1_000_000} MB" if len(raw) > MAX_BYTES else "不是 UTF-8 文本" if "\0" in text else ""
    if problem and p.suffix.lower() in (*YAML, ".json") and not LOOKS.search(text.replace("\0", "")):
        raise Other
    if problem:
        raise ValueError(problem)
    return text


# ---------- check ----------

def _charts(files: list[Path]) -> set[Path]:
    return {p.parent for p in files if p.name == "Chart.yaml"}


def values(docs: list[dict], text: str, file: str) -> Found:
    """Helm values: only what is wrong whatever the templates do with it."""
    f = Found()
    for d in docs:
        for path, node in gwaudit._walk(d):
            for key, rule, sev, title in (("privileged", "B010", CRIT, "特权容器"), ("hostNetwork", "B011", HIGH, "共用主机命名空间")):
                if node.get(key) is True:
                    f.add(rule, sev, title, file, f"{path}.{key}: true".lstrip("."), "CLD-11", deploy.line_of(text, f"{key}: true"))
            if isinstance(node.get("repository"), str) and str(node.get("tag")) in ("latest", "main", "nightly", "dev", "edge") and not node.get("digest"):
                f.add("B001", MED, "镜像没有锁定版本", file, f"{path}: {node['repository']}:{node['tag']}", "CLD-13", deploy.line_of(text, node["repository"]))
    return f


PROBE = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "probe", "labels": {"a": "b"}}, "spec": {"containers": [{"name": "c", "image": "ollama/ollama:1"}]}}


def _flat(docs: list[dict]) -> list[dict]:
    """`kind: List` holds other manifests."""
    out = []
    for d in docs:
        out += _flat([x for x in d.get("items") or [] if isinstance(x, dict)]) if d.get("kind") == "List" else [d]
    return out


def _configmap(d: dict, file: str, text: str, approved: list[str]) -> Found:
    """A gateway configuration inside a ConfigMap, as a rendered chart has it."""
    f = Found()
    for body in (d.get("data") or {}).values() if d.get("kind") == "ConfigMap" else ():
        if isinstance(body, str) and re.search(r"(?m)^(model_list|binds|gateways|llm):", body):
            line = deploy.line_of(text, next(x.strip() for x in body.splitlines() if x.strip()))
            for c in yaml_docs(body):
                for x in _gateway(c, body, file, approved):
                    f.append(x)
                    x.line += line - 1
    return f


def _gateway(d: dict, text: str, file: str, approved: list[str]) -> Found:
    return gwaudit.litellm(d, text, file, approved) if isinstance(d.get("model_list"), list) else gwaudit.agentgateway(d, text, file) if gwaudit.is_agentgateway(d) else Found()


def _is_compose(d: dict) -> bool:
    s = d.get("services")
    return isinstance(s, dict) and "jobs" not in d and any(isinstance(x, dict) and x.keys() & {"image", "build", "command", "ports", "extends", "environment"} for x in s.values())


class Folder:
    """One run. `missed`: (file, reason) for what could not be checked. `templates`: chart → number of templates that must be rendered first."""

    def __init__(self, root: Path, exclude: list[str], approved: list[str]):
        self.files, self.missed, self.notes = walk(root, exclude)
        self.root = root if root.is_dir() else root.parent
        self.approved, self.charts = approved, _charts(self.files)
        self.found, self.k8s, self.plugins, self.uses, self.seen = Found(), [], [], [], set()
        self.kinds, self.templates, self.odd = Counter(), Counter(), 0

    def run(self) -> None:
        for p in self.files:
            rel = p.relative_to(self.root).as_posix()
            try:
                with deadline(SECONDS):
                    found = self.one(p, rel)
                self.found += found
            except Other:
                self.odd += 1
            except Slow:
                self.missed.append((rel, f"超过 {SECONDS} 秒"))
            except (OSError, ValueError, yaml.YAMLError) as e:
                # The message of a parser can quote the file, so only the kind of error is shown.
                self.missed.append((rel, str(e) if type(e) is ValueError and len(str(e)) < 40 and str(e).isprintable() and p.suffix not in (".toml", ".lock") else "不能读取或不能解析"))
            except Exception:                                # a manifest with a shape that no check expects
                self.missed.append((rel, "结构和预期不同，检查没有完成"))
        self.together()
        self.vulnerabilities()

    def one(self, p: Path, rel: str) -> Found:
        name = p.name.lower()
        if p.name in LOCK or name.endswith(".txt"):
            text = load(p)
            if not aivuln._has_lock(p):
                self.uses += aivuln.file_uses(p, rel, self.root, self.seen)
                self.kinds["依赖文件"] += 1
            return Found()
        if docker_name(p.name) and not name.endswith((*YAML, ".json")):
            text = load(p)
            if re.search(r"(?i)\.(jinja2?|j2|tmpl|tpl|template)$", p.name) or TEMPLATE.search(text):
                raise ValueError("模板，先渲染再检查")
            if not re.search(r"(?im)^\s*FROM\s+\S", text):
                self.odd += 1
                return Found()
            self.kinds["Dockerfile"] += 1
            self.uses += aivuln._dockerfile(text, rel)
            f = deploy.dockerfile(text, rel)
            return f + self.secrets(text, rel, f)
        text = load(p)
        if name.endswith(".json") and not re.search(r'"(apiVersion|services|model_list|binds|gateways)"\s*:', text):
            return Found()
        chart = next((c for c in self.charts if p.is_relative_to(c / "templates")), None)
        if chart and re.search(r"(?m)^[^#\n]*\{\{", text):     # {{ in a comment does not make it a template
            self.templates[chart.relative_to(self.root).as_posix()] += 1
            return Found()
        try:
            docs = yaml_docs(text)
        except (yaml.YAMLError, ValueError):
            if LOOKS.search(text):
                raise ValueError("模板，先渲染再检查" if "{{" in text or "{%" in text else "不能解析的 YAML") from None
            self.odd += 1
            return Found()
        return self.document(_flat(docs), text, p, rel)

    def document(self, docs: list[dict], text: str, p: Path, rel: str) -> Found:
        f, kind = Found(), ""
        manifests = [d for d in docs if d.get("apiVersion") and d.get("kind")]
        if p.name in ("Chart.yaml", "kustomization.yaml", "kustomization.yml"):
            return f
        if manifests:
            kind = "Kubernetes 清单"
            for d in manifests:                              # alone first, so that one bad manifest cannot stop the others
                deploy.kubernetes([(PROBE, rel, ""), (d, rel, text)])
                f += _configmap(d, rel, text, self.approved)
            plugins = [(d, rel, text) for d in manifests if d["kind"] == "WasmPlugin"]
            gwaudit.higress(plugins, self.approved)
        elif any(_is_compose(d) for d in docs):
            kind = "Compose"
            f += deploy.compose(text, rel)
        for d in docs:
            if more := _gateway(d, text, rel, self.approved) if not manifests else []:
                kind = "网关配置"
                f += more
            if manifests or kind == "Compose":
                for img, env, cmd, name, ln, complete in gwaudit.running(d, text):
                    if gwaudit.GATEWAY_IMAGE.search(img):
                        # deploy and gwaudit both report a sample password; the versions come from the vulnerability data
                        f += [x for x in gwaudit.image(img, env, rel, name, ln, cmd, complete) if x.rule not in ("G021", "G022")]
        if not kind and (re.search(r"(^|[-_.])values([-_.]|$)", p.stem) or p.stem.startswith("values")) and p.suffix in YAML:
            kind = "Helm values"
            f += values(docs, text, rel)
        if not kind and not any(isinstance(d.get("model_list"), list) or gwaudit.is_agentgateway(d) for d in docs):
            return f                                         # some other YAML
        self.kinds[kind or "网关配置"] += 1
        self.uses += aivuln.read_yaml(text, rel, p.parent)
        if manifests:                                        # only now is it certain that every check can read them
            self.k8s += [(d, rel, text) for d in manifests]
            self.plugins += plugins
        seen = f + (deploy.kubernetes([(d, rel, text) for d in manifests]) if manifests else Found())
        return f + self.secrets(text, rel, seen)

    def secrets(self, text: str, rel: str, known: Found = ()) -> Found:
        """Values with the shape of a secret. `known`: findings of this file that already name the variable."""
        f, lines = Found(), text.split("\n")
        named = [n for x in known if x.rule in ("B002", "B015", "B016", "B027", "G003", "G005") for n in re.findall(r"\w+", x.evidence)] + (["api_key"] if any(x.rule == "G003" for x in known) else [])
        crd = "CustomResourceDefinition" in text                  # descriptions of fields, no values
        for x, _ in scan_lines(text, rel):
            if x.rule in ("SEC-assigned_secret", "SEC-high_entropy", "SEC-url_password"):
                if crd or not self._assigned(lines[x.line - 1], named):
                    continue
            f.add(x.rule, x.severity, x.title, rel, re.sub(r"^.*（", "（", x.evidence), x.control, x.line)     # without the first characters
        return f

    @staticmethod
    def _assigned(line: str, named: list[str]) -> bool:
        """Is this weak match a value in this line, and not a comment, a reference, a sample or the name of a key in a Secret?"""
        if re.match(r"\s*(#|//|checksum/)", line) or re.search(r"(?i)\bpassword :\w+", line) or line.rstrip().endswith(":") or "[redacted]" in line or any(re.search(rf"\b{re.escape(n)}[\"']?\s*[=:]", line) for n in named):
            return False
        m = re.search(r"([\w.-]+)[\"']?\s*[:=]\s*(.+)", line)
        value = m[2].strip(" \"'") if m else line
        return not (re.match(r"[$:\[{<|>]", value) or deploy.SAMPLE.search(value) or gwaudit.FAKE.match(value) or m and deploy.NOT_SECRET.search(m[1])
                    or m and re.search(r"(?i)(secretkey|existingsecret\w*)$", m[1]) and re.fullmatch(r"[a-z-]+", value))

    def together(self) -> None:
        """Checks that need all manifests: a policy and its workload can be in different files."""
        try:
            with deadline(SECONDS * 6):
                found = deploy.kubernetes(self.k8s)
                more, notes = gwaudit.higress(self.plugins, self.approved)
            self.found += found + more
            self.notes += notes
        except (Exception, Slow) as e:
            self.missed.append((".", "全部 Kubernetes 清单" + ("：超过时间" if isinstance(e, Slow) else "：结构和预期不同")))

    def vulnerabilities(self) -> None:
        data = aivuln.load(None if state_outside(self.root) else aivuln.SHIPPED)
        uses = list(dict.fromkeys(self.uses))
        for u in uses:
            self.found += aivuln.summary(u, data)
        if vague := sorted({u.component.name if u.component else "由变量决定的镜像" for u in uses if not u.version or not data["by"].get(u.component.name)}):
            self.notes.append(f"没有比较漏洞：{'、'.join(vague)}（版本不固定、读不出来或没有数据）")
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(data["date"])).days
        self.notes.append(f"漏洞数据日期 {data['date'][:10]}" + (f"，已经 {age} 天没有更新，不能说明版本没有漏洞。运行 adss ai-vuln update" if age > aivuln.STALE_DAYS else ""))


def state_outside(target: Path) -> bool:
    """home() creates its folder, so it must not be called when that folder is below the target."""
    return not Path(os.environ.get("ADSS_HOME") or Path.home() / ".adss").resolve().is_relative_to(target.resolve())


def mask(text: str) -> str:
    """The last line of defence: the checks themselves name the setting, not the value."""
    for _, rx in SECRETS:
        text = rx.sub("…", text)
    return re.sub(r"//[^/@\s]*@", "//…@", text)


def scan(root: Path, exclude: list[str] = (), approved: list[str] = ()) -> dict:
    run = Folder(root, list(exclude), list(approved))
    run.run()
    rows, seen = [], Counter()
    unique = {(f.rule, f.file, f.line, f.title, f.evidence): f for f in run.found}
    for f in sorted(unique.values(), key=lambda f: (f.file, f.line, f.rule, f.evidence)):
        f.title, f.evidence = mask(f.title), mask(f.evidence)
        # Not the line: other edits move it. V: the title has the version and the number of advisories, so a new advisory is a new finding.
        what = (f.rule, f.file, f.title if f.rule[0] == "V" else f.evidence)
        seen[what] += 1
        rows.append({**f.to_dict(), "fix": fix(f.rule), "fingerprint": sha(json.dumps([*what, seen[what]], ensure_ascii=False))[:20], "state": "new", "finding": f})
    rows.sort(key=lambda r: (-r["finding"].severity, r["file"], r["line"]))
    templates = [{"file": f"{c}/templates".removeprefix("./"), "reason": f"{n} 个 Helm 模板。先运行 helm template，再检查结果", "template": True} for c, n in sorted(run.templates.items())]
    if run.odd:
        run.notes.append(f"{run.odd} 个文件的名称相符，但内容不是部署文件，没有检查")
    return {"target": str(root), "date": f"{datetime.now(timezone.utc):%Y-%m-%d}", "checked": dict(run.kinds), "findings": rows,
            "unchecked": [{"file": mask(f), "reason": why, "template": False} for f, why in run.missed] + templates, "notes": run.notes}


# ---------- baseline ----------

def read_baseline(p: Path) -> list[dict]:
    docs = yaml_docs(load(p))
    items = docs[0].get("findings") if len(docs) == 1 and docs[0].get("version") == 1 else None
    if not isinstance(items, list):
        raise ValueError(f"基线文件无效：{p}")
    for n, x in enumerate(items, 1):
        try:
            x["expires"] = date.fromisoformat(str(x["expires"]))
            ok = all(isinstance(x[k], str) and x[k].strip() for k in ("fingerprint", "owner", "reason"))
        except (KeyError, TypeError, ValueError):
            ok = False
        if not ok:
            raise ValueError(f"基线第 {n} 条无效：需要 fingerprint、owner、reason 和 expires（年-月-日）")
        if x["expires"] > date.today() + timedelta(days=MAX_DAYS):
            raise ValueError(f"基线第 {n} 条的到期日超过 {MAX_DAYS} 天")
    return items


def apply(r: dict, items: list[dict], today: date | None = None) -> None:
    today, by = today or datetime.now(timezone.utc).date(), {x["fingerprint"]: x for x in items}
    for f in r["findings"]:
        if x := by.pop(f["fingerprint"], None):
            f["state"] = "accepted" if x["expires"] >= today else "expired"
            f["accepted"] = {"owner": x["owner"], "reason": x["reason"], "expires": str(x["expires"])}
    if by:
        r["notes"].append(f"基线中有 {len(by)} 条不再出现，可以删除：{'、'.join(sorted(by)[:10])}")


def new_baseline(r: dict, owner: str, reason: str, expires: str) -> str:
    until = date.fromisoformat(expires)
    if not (owner and reason and date.today() <= until <= date.today() + timedelta(days=MAX_DAYS)):
        raise ValueError(f"--format baseline 需要 --owner、--reason 和 {MAX_DAYS} 天之内的 --expires")
    old = {"owner": owner, "reason": reason, "expires": expires}
    items = [{"fingerprint": f["fingerprint"], "rule": f["rule"], "file": f["file"], "title": f["title"], **(f["accepted"] if f["state"] == "accepted" else old)} for f in r["findings"]]
    return "# adss posture 的基线。每条都要有负责人、理由和到期日；到期后重新报告。改动由安全负责人评审。\n" + yaml.safe_dump({"version": 1, "findings": items}, allow_unicode=True, sort_keys=False, width=1000)


# ---------- output ----------

live = lambda r: [f for f in r["findings"] if f["state"] != "accepted"]
STATE = {"new": "新发现", "expired": "例外已到期", "accepted": "已接受"}


def to_json(r: dict) -> str:
    return json.dumps({**r, "findings": [{k: v for k, v in f.items() if k != "finding"} for f in r["findings"]]}, ensure_ascii=False, indent=2) + "\n"


def to_sarif(r: dict) -> str:
    """The SARIF of `adss scan`, with what GitHub code scanning uses: a stable fingerprint, a severity and how to fix. Paths start at the current folder when the target is below it."""
    root = Path(r["target"]).resolve()
    base = Path.cwd().resolve() if root.is_relative_to(Path.cwd().resolve()) else root if root.is_dir() else root.parent
    out = sarif([Report(str(root), "posture", "", [f["finding"] for f in r["findings"]])], base)
    run = out["runs"][0]
    worst: dict[str, int] = {}
    for f, x in zip(r["findings"], run["results"]):
        worst[f["rule"]] = max(worst.get(f["rule"], 0), f["finding"].severity)
        x["partialFingerprints"] = {"adssPosture/v1": f["fingerprint"]}
        x["message"]["text"] += f"。修复：{f['fix']}"
        if f["state"] == "accepted":
            x["suppressions"] = [{"kind": "external", "status": "accepted", "justification": f"{f['accepted']['owner']}：{f['accepted']['reason']}，到 {f['accepted']['expires']}"}]
    for x in run["tool"]["driver"]["rules"]:
        x["help"] = {"text": fix(x["id"])}
        x["properties"] = {"security-severity": {1: "3.0", 2: "5.5", 3: "8.0", 4: "9.5"}[worst[x["id"]]], "tags": ["security"]}
    run["automationDetails"] = {"id": "adss-posture/"}
    run["invocations"] = [{"executionSuccessful": True, "toolExecutionNotifications": [
        {"level": "warning", "message": {"text": f"没有检查 {printable(u['file'])}：{u['reason']}"}} for u in r["unchecked"]]}]
    return json.dumps(out, ensure_ascii=False, indent=2) + "\n"


def to_gitlab(r: dict) -> str:
    """GitLab Code Quality. The paths start at the target, so check the root of the repository."""
    level = {"CRITICAL": "blocker", "HIGH": "critical", "MEDIUM": "major", "LOW": "minor"}
    return json.dumps([{"description": f"{f['rule']} {f['title']}：{f['evidence']}（{f['control']}）。修复：{f['fix']}", "check_name": f["rule"], "fingerprint": f["fingerprint"],
                        "severity": level[f["severity"]], "location": {"path": f["file"], "lines": {"begin": f["line"]}}} for f in live(r)], ensure_ascii=False, indent=2) + "\n"


def to_text(r: dict) -> str:
    now, held = live(r), sum(f["state"] == "accepted" for f in r["findings"])
    out = [f"{printable(r['target'])}：{len(now)} 条发现" + (f"，另有 {held} 条已接受" if held else ""),
           "   检查了 " + ("、".join(f"{k} {n} 个" for k, n in r["checked"].items()) or "0 个部署文件")]
    for f in now:
        out.append(f"   [{LABEL[f['finding'].severity]}] {f['rule']} {f['title']}  {printable(f['file'])}:{f['line']}  ({f['control']})" + ("  例外已到期" if f["state"] == "expired" else ""))
        out += [f"        {printable(f['evidence'])}"] if f["evidence"] else []
        out.append(f"        修复：{f['fix']}")
    out += [f"   [没有检查] {printable(u['file'])}：{u['reason']}" for u in r["unchecked"]] + [f"   [说明] {printable(n, 400)}" for n in r["notes"]]
    return "\n".join(out) + "\n"


CSS = """body{font:15px/1.6 system-ui,"PingFang SC","Microsoft YaHei",sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#1c2430;background:#fff}
h1{font-size:1.5rem}h2{font-size:1.15rem;margin-top:2rem}table{border-collapse:collapse;width:100%}th,td{border-bottom:1px solid #d9dee5;padding:.45rem .5rem;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{color:#56606d;font-weight:600}.n{display:inline-block;margin:0 1.6rem .5rem 0}.n b{display:block;font-size:1.7rem}.s4,.s3{color:#a4161a;font-weight:600}.s2{color:#8a5300;font-weight:600}.s1{color:#56606d}
code{font-size:.88em}details{margin:.2rem 0}@media print{details>*{display:block}}"""


def to_html(r: dict) -> str:
    """One file without scripts or external parts. Everything from the target is escaped."""
    e = lambda x, n=300: html.escape(printable(str(x), n))
    now, held = live(r), [f for f in r["findings"] if f["state"] == "accepted"]
    count, groups = Counter(f["finding"].severity for f in now), {}
    for f in now:
        groups.setdefault((f["rule"], f["title"] if f["rule"][0] == "V" else f["rule"]), []).append(f)
    rows = []
    for (rule, _), fs in sorted(groups.items(), key=lambda g: (-max(f["finding"].severity for f in g[1]), -len(g[1]))):
        top = max(f["finding"].severity for f in fs)
        places = "".join(f"<div><code>{e(f['file'])}:{f['line']}</code> {e(f['evidence'])}{'（例外已到期）' if f['state'] == 'expired' else ''}</div>" for f in fs)
        rows.append(f"<tr><td class=s{int(top)}>{LABEL[top]}</td><td>{e(max(fs, key=lambda f: f['finding'].severity)['title'])}<br><small>{e(rule)}</small></td><td>{e('、'.join(sorted({f['control'] for f in fs})))}</td>"
                    f"<td>{e(fs[0]['fix'])}</td><td><details{' open' if len(fs) < 4 else ''}><summary>{len(fs)} 处</summary>{places}</details></td></tr>")
    table = lambda head, body: f"<table><tr>{''.join(f'<th>{h}</th>' for h in head)}</tr>{''.join(body)}</table>"
    kinds = "、".join(f"{k} {n} 个" for k, n in r["checked"].items()) or "没有找到部署文件"
    return "".join([
        "<!DOCTYPE html><html lang=zh-CN><meta charset=utf-8><meta http-equiv=Content-Security-Policy content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        f"<meta name=viewport content='width=device-width'><title>AI 部署检查报告</title><style>{CSS}</style><h1>AI 部署检查报告</h1><p>{e(r['target'])}，{e(r['date'])}。检查了：{e(kinds)}。</p>",
        "".join(f"<div class=n><b class=s{int(s)}>{count[s]}</b>{LABEL[s]}</div>" for s in (CRIT, HIGH, MED, LOW)),
        f"<div class=n><b>{len(held)}</b>已接受</div><div class=n><b>{len(r['unchecked'])}</b>没有检查</div>",
        "<h2>发现和修复方法</h2>", table(("严重程度", "问题", "控制", "怎样修复", "位置"), rows) if rows else "<p>没有新的发现。</p>",
        "<h2>没有检查的内容</h2>", table(("文件", "原因"), [f"<tr><td><code>{e(u['file'])}</code></td><td>{e(u['reason'])}</td></tr>" for u in r["unchecked"]]) if r["unchecked"] else "<p>没有。</p>",
        "<h2>已接受的发现</h2>" + table(("问题", "位置", "负责人", "理由", "到期"), [f"<tr><td>{e(f['title'])}</td><td><code>{e(f['file'])}</code></td><td>{e(f['accepted']['owner'])}</td><td>{e(f['accepted']['reason'])}</td><td>{e(f['accepted']['expires'])}</td></tr>" for f in held]) if held else "",
        "<h2>怎样理解这份报告</h2><ul><li>只读了文件，没有连接任何服务。线上配置可能与文件不同。</li><li>没有发现不等于没有风险：只检查已知的规则。</li>", "".join(f"<li>{e(n, 600)}</li>" for n in r["notes"]), "</ul></html>\n"])


FORMATS = {"text": to_text, "json": to_json, "sarif": to_sarif, "gitlab": to_gitlab, "html": to_html}
FILES = {"posture.json": to_json, "posture.sarif": to_sarif, "gl-code-quality-report.json": to_gitlab, "report.html": to_html}


def write(r: dict, out: Path, root: Path) -> None:
    folder = root.resolve() if root.is_dir() else root.resolve().parent
    if out.resolve().is_relative_to(folder):
        raise ValueError("--out 不能在被检查的目录里面：本工具不写入被检查的目录")
    out.mkdir(parents=True, exist_ok=True)
    for name, make in FILES.items():
        part = out / f".{name}.{os.getpid()}"
        with os.fdopen(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600), "w", encoding="utf-8") as f:
            f.write(make(r))
        part.replace(out / name)                             # replaces a link, does not write through it


def exit_code(r: dict, level: str | None) -> int:
    if not level:
        return 0
    if any(f["finding"].severity >= Severity[level.upper()] for f in live(r)):
        return 2
    return int(any(not u["template"] for u in r["unchecked"]))


def register(sub) -> None:
    p = sub.add_parser("posture", help="K26 一次检查一个仓库或目录的全部部署文件和网关配置：只读，不联网，默认只报告",
                       epilog="退出码：0 只报告，或没有达到 --fail-on 等级的新发现；1 没有达到等级的新发现，但有文件不能检查；2 有达到等级的新发现；3 参数或基线错误。没有渲染的 Helm 模板只列出，不影响退出码。")
    p.add_argument("path", type=Path)
    p.add_argument("--format", choices=[*FORMATS, "baseline"], default="text", help="打印的格式。baseline：把现有的发现写成基线，需要 --owner、--reason 和 --expires")
    p.add_argument("--out", type=Path, metavar="目录", help="同时写出 JSON、SARIF、GitLab 和 HTML 报告。不能在被检查的目录里面")
    p.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], help="有这个等级或更高的新发现时，退出码为 2。不写时只报告")
    p.add_argument("--baseline", type=Path, metavar="文件", help="已接受的发现")
    p.add_argument("--exclude", action="append", default=[], metavar="通配符", help="相对路径，例如 'tests/*'（* 也匹配子目录），可重复")
    p.add_argument("--approve-upstream", action="append", default=[], metavar="域名")
    p.add_argument("--owner"), p.add_argument("--reason"), p.add_argument("--expires", metavar="年-月-日")

    def run(a) -> int:
        items = read_baseline(a.baseline) if a.baseline else []
        r = scan(a.path, a.exclude, a.approve_upstream)
        apply(r, items)
        text = new_baseline(r, a.owner or "", a.reason or "", a.expires or "") if a.format == "baseline" else FORMATS[a.format](r)
        if a.out:
            write(r, a.out, a.path)
        code = exit_code(r, a.fail_on)
        if state_outside(a.path):                            # the event log must not be written into the target either
            emit("check", "posture", target=printable(str(a.path)), result=["pass", "review", "reject"][code], rules=sorted({f["rule"] for f in live(r)}))
        print(text, end="")
        return code
    p.set_defaults(fn=run)
