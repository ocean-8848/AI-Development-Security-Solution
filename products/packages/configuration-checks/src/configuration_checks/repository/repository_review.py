"""K26 one read-only check of a repository or folder: deployment files, Helm values, gateway configuration and known vulnerabilities, with a baseline and reports.

It writes nothing below the target, follows no links and prints no secret. It sends nothing but the result to the outlet of the administrator, when there is one (RESULT_OUTLET).
Exit code: 0 report only, or nothing at the --fail-on level; 1 nothing at that level, but a file could not be checked; 2 a new finding at that level; 3 wrong arguments or a wrong baseline.
"""
from __future__ import annotations

import json
import os
import re
from collections import Counter
from pathlib import Path

import yaml

from inspection_runtime import result_outlet
from inspection_runtime.data_types import Severity, printable
from inspection_runtime.finding_output import CRIT, HIGH, MED, RESULTS, Found, line_of, yaml_docs
from inspection_runtime.state_store import emit, new_id, sha, today
from security_policies.redaction import SECRETS
from security_policies.secret_detection import scan_lines
from configuration_checks.deployment import deployment_boundary
from configuration_checks.gateway import gateway_configuration
from configuration_checks.gateway.agentgateway_configuration import agentgateway, is_agentgateway, walk
from configuration_checks.gateway.gateway_files import Place
from configuration_checks.gateway.higress_configuration import higress
from configuration_checks.model_upstreams import FAKE
from configuration_checks.untrusted_files import LOCK, LOOKS, YAML, Other, Slow, deadline, docker_name, read_text, walk_files
from configuration_checks.vulnerabilities import component_versions, component_vulnerabilities, vulnerability_records
from . import repository_baseline
from .repair_advice import fix
from .repository_reports import FORMATS, live, verdict, write

SECONDS = 10  # for one file
TEMPLATE = re.compile(r"(?m)^\s*(\{[%{]|FROM\b.*\{\{)")


def _charts(files: list[Path]) -> set[Path]:
    return {p.parent for p in files if p.name == "Chart.yaml"}


def values(docs: list[dict], text: str, file: str) -> Found:
    """Helm values: only what is wrong whatever the templates do with it."""
    f = Found()
    for d in docs:
        for path, node in walk(d):
            for key, rule, sev, title in (("privileged", "B010", CRIT, "特权容器"), ("hostNetwork", "B011", HIGH, "共用主机命名空间")):
                if node.get(key) is True:
                    f.add(rule, sev, title, file, f"{path}.{key}: true".lstrip("."), "CLD-11", line_of(text, f"{key}: true"))
            if isinstance(node.get("repository"), str) and str(node.get("tag")) in ("latest", "main", "nightly", "dev", "edge") and not node.get("digest"):
                f.add("B001", MED, "镜像没有锁定版本", file, f"{path}: {node['repository']}:{node['tag']}", "CLD-13", line_of(text, node["repository"]))
    return f


def _configmap(d: dict, file: str, text: str, approved: list[str]) -> Found:
    """A gateway configuration inside a ConfigMap, as a rendered chart has it."""
    f = Found()
    for body in (d.get("data") or {}).values() if d.get("kind") == "ConfigMap" else ():
        if isinstance(body, str) and re.search(r"(?m)^(model_list|mcp_servers|binds|gateways|llm):", body):
            line = line_of(text, next(x.strip() for x in body.splitlines() if x.strip()))
            for c in yaml_docs(body):
                for x in _gateway(c, body, file, approved):
                    f.append(x)
                    x.line += line - 1
    return f


def _gateway(d: dict, text: str, file: str, approved: list[str], place: Place | None = None) -> Found:
    return gateway_configuration.litellm(d, text, file, approved, place) if _is_litellm(d) else agentgateway(d, text, file) if is_agentgateway(d) else Found()


def _is_litellm(d: dict) -> bool:
    return isinstance(d.get("model_list"), list) or "model_list" not in d and gateway_configuration.is_litellm(d)


def _is_compose(d: dict) -> bool:
    s = d.get("services")
    return isinstance(s, dict) and "jobs" not in d and any(isinstance(x, dict) and x.keys() & {"image", "build", "command", "ports", "extends", "environment"} for x in s.values())


class Folder:
    """One run. `missed`: (file, reason) for what could not be checked. `templates`: chart → number of templates that must be rendered first."""

    def __init__(self, root: Path, exclude: list[str], approved: list[str]):
        self.files, self.missed, self.notes = walk_files(root, exclude)
        self.root = root if root.is_dir() else root.parent
        self.approved, self.charts = approved, _charts(self.files)
        self.found, self.k8s, self.plugins, self.uses, self.seen = Found(), [], [], [], set()
        self.kinds, self.templates, self.odd = Counter(), Counter(), 0
        self.data = vulnerability_records.load(None if state_outside(self.root) else vulnerability_records.SHIPPED)

    def run(self) -> None:
        for p in self.files:
            rel = p.relative_to(self.root).as_posix()
            try:
                with deadline(SECONDS):
                    found = self.one(p, rel)
                self.found += [x for x in found if x.rule != "G036"]
                self.missed += [(x.file, f"{x.title}：{x.evidence}") for x in found if x.rule == "G036"]  # a part of a file, for example one MCP server
            except Other:
                self.odd += 1
            except Slow:
                self.missed.append((rel, f"超过 {SECONDS} 秒"))
            except (OSError, ValueError, yaml.YAMLError) as e:
                # The message of a parser can quote the file, so only the kind of error is shown.
                self.missed.append((rel, str(e) if type(e) is ValueError and len(str(e)) < 40 and str(e).isprintable() and p.suffix not in (".toml", ".lock") else "不能读取或不能解析"))
            except Exception:  # a manifest with a shape that no check expects
                self.missed.append((rel, "结构和预期不同，检查没有完成"))
        self.together()
        self.vulnerabilities()

    def one(self, p: Path, rel: str) -> Found:
        name = p.name.lower()
        if p.name in LOCK or name.endswith(".txt"):
            text = read_text(p)
            if not component_versions.has_lock(p):
                self.uses += component_versions.file_uses(p, rel, self.root, self.seen)
                self.kinds["依赖文件"] += 1
            return Found()
        if docker_name(p.name) and not name.endswith((*YAML, ".json")):
            text = read_text(p)
            if re.search(r"(?i)\.(jinja2?|j2|tmpl|tpl|template)$", p.name) or TEMPLATE.search(text):
                raise ValueError("模板，先渲染再检查")
            if not re.search(r"(?im)^\s*FROM\s+\S", text):
                self.odd += 1
                return Found()
            self.kinds["Dockerfile"] += 1
            self.uses += component_versions.dockerfile_uses(text, rel)
            f = deployment_boundary.dockerfile(text, rel)
            return f + self.secrets(text, rel, f)
        text = read_text(p)
        if name.endswith(".json") and not re.search(r'"(apiVersion|services|model_list|mcp_servers|binds|gateways)"\s*:', text):
            return Found()
        chart = next((c for c in self.charts if p.is_relative_to(c / "templates")), None)
        if chart and re.search(r"(?m)^[^#\n]*\{\{", text):  # {{ in a comment does not make it a template
            self.templates[chart.relative_to(self.root).as_posix()] += 1
            return Found()
        try:
            docs = yaml_docs(text)
        except (yaml.YAMLError, ValueError):
            if LOOKS.search(text):
                raise ValueError("模板，先渲染再检查" if "{{" in text or "{%" in text else "不能解析的 YAML") from None
            self.odd += 1
            return Found()
        return self.document(deployment_boundary.manifests(deployment_boundary.with_kind(docs, p)), text, p, rel)

    def document(self, docs: list[dict], text: str, p: Path, rel: str) -> Found:
        f, kind, place = Found(), "", Place(p, self.root, len(self.files) == 1)
        manifests = [d for d in docs if d.get("apiVersion") and d.get("kind")]
        if p.name == "Chart.yaml":
            return f
        if manifests:
            kind = "Kubernetes 清单"
            for d in manifests:  # alone first, so that one bad manifest cannot stop the others
                deployment_boundary.alone(d, rel, text)
                f += _configmap(d, rel, text, self.approved)
            plugins = [(d, rel, text) for d in manifests if d["kind"] == "WasmPlugin"]
            higress(plugins, self.approved)
        elif any(_is_compose(d) for d in docs):
            kind = "Compose"
            f += deployment_boundary.compose(text, rel)
        for d in docs:
            if more := _gateway(d, text, rel, self.approved, place) if not manifests else []:
                kind = "网关配置"
                f += more
            if manifests or kind == "Compose":
                for img, env, cmd, name, ln, complete, unread in gateway_configuration.running(d, text, place):
                    img = component_versions.expand(img, gateway_configuration.host_values(place)) if kind == "Compose" else img
                    if gateway_configuration.GATEWAY_IMAGE.search(img):
                        # deploy and gwaudit both report a sample password; the versions come from the vulnerability data
                        f += [x for x in gateway_configuration.image(img, env, rel, name, ln, cmd, complete, {"malicious": [], "minimum": "", "data": self.data}, unread) if x.rule not in ("G021", "G022")]
        if gateway_configuration.uses_database(docs, text, place) and gateway_configuration.ALSO_IN_DATABASE not in self.notes:
            self.notes.append(gateway_configuration.ALSO_IN_DATABASE)
        if not kind and (re.search(r"(^|[-_.])values([-_.]|$)", p.stem) or p.stem.startswith("values")) and p.suffix in YAML:
            kind = "Helm values"
            f += values(docs, text, rel)
        if not kind and not any(_is_litellm(d) or is_agentgateway(d) for d in docs):
            return f  # some other YAML
        self.kinds[kind or "网关配置"] += 1
        self.uses += component_versions.read_yaml(text, rel, p.parent)
        if manifests:  # only now is it certain that every check can read them
            self.k8s += [(d, rel, text) for d in manifests]
            self.plugins += plugins
        seen = f + (deployment_boundary.kubernetes([(d, rel, text) for d in manifests]) if manifests else Found())
        return f + self.secrets(text, rel, seen)

    def secrets(self, text: str, rel: str, known: Found = ()) -> Found:
        """Values with the shape of a secret. `known`: findings of this file that already name the variable."""
        f, lines = Found(), text.split("\n")
        named = [n for x in known if x.rule in ("B002", "B015", "B016", "B027", "G003", "G005") for n in re.findall(r"\w+", x.evidence)] + (["api_key"] if any(x.rule == "G003" for x in known) else [])
        crd = "CustomResourceDefinition" in text  # descriptions of fields, no values
        for x, _ in scan_lines(text, rel):
            if x.rule in ("SEC-assigned_secret", "SEC-high_entropy", "SEC-url_password"):
                if crd or not self.assigned(lines[x.line - 1], named):
                    continue
            f.add(x.rule, x.severity, x.title, rel, re.sub(r"^.*（", "（", x.evidence), x.control, x.line)  # without the first characters
        return f

    @staticmethod
    def assigned(line: str, named: list[str]) -> bool:
        """Is this weak match a value in this line, and not a comment, a reference, a sample or the name of a key in a Secret?"""
        if re.match(r"\s*(#|//|checksum/)", line) or re.search(r"(?i)\bpassword :\w+", line) or line.rstrip().endswith(":") or "[redacted]" in line or any(re.search(rf"\b{re.escape(n)}[\"']?\s*[=:]", line) for n in named):
            return False
        m = re.search(r"([\w.-]+)[\"']?\s*[:=]\s*(.+)", line)
        value = m[2].strip(" \"'") if m else line
        return not (re.match(r"[$:\[{<|>]", value) or deployment_boundary.SAMPLE.search(value) or FAKE.match(value) or m and deployment_boundary.NOT_SECRET.search(m[1])
                    or m and re.search(r"(?i)(secretkey|existingsecret\w*)$", m[1]) and re.fullmatch(r"[a-z-]+", value))

    def together(self) -> None:
        """Checks that need all manifests: a policy and its workload can be in different files."""
        try:
            with deadline(SECONDS * 6):
                found = deployment_boundary.kubernetes(self.k8s)
                more, notes = higress(self.plugins, self.approved)
            self.found += found + more
            self.notes += notes
        except (Exception, Slow) as e:
            self.missed.append((".", "全部 Kubernetes 清单" + ("：超过时间" if isinstance(e, Slow) else "：结构和预期不同")))

    def vulnerabilities(self) -> None:
        data = self.data
        uses = list(dict.fromkeys(self.uses))
        for u in uses:
            self.found += component_vulnerabilities.summary(u, data)
        if vague := component_vulnerabilities.unread(uses, data):
            self.notes.append(f"没有比较漏洞：{'、'.join(sorted(vague))}（版本不固定、读不出来或没有数据）")
        self.notes += [component_vulnerabilities.old(data) or f"漏洞数据日期 {data['date'][:10]}", *component_vulnerabilities.old_advisories(component_vulnerabilities.names_of(uses), data)]


def state_outside(target: Path) -> bool:
    """home() creates its folder, so it must not be called when that folder is below the target."""
    return not Path(os.environ.get("ADSS_HOME") or Path.home() / ".adss").resolve().is_relative_to(target.resolve())


def mask(text: str) -> str:
    """The last line of defence: the checks themselves name the setting, not the value."""
    for _, rx in SECRETS:
        text = rx.sub("…", text)
    return re.sub(r"//[^/@\s]*@", "//…@", text)


def scan(root: Path, exclude: list[str] = (), approved: list[str] = ()) -> dict:
    """The report: findings with `fix`, `fingerprint` and `state`, and under `unchecked` what nobody looked at. `finding` is the object behind the fields."""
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
    return {"run": new_id("RUN"), "target": str(root), "date": str(today()), "checked": dict(run.kinds), "findings": rows,
            "unchecked": [{"file": mask(f), "reason": why, "template": False} for f, why in run.missed] + templates, "notes": [f"检查了 {sum(run.kinds.values())} 个文件", *run.notes]}


def exit_code(r: dict, level: str | None) -> int:
    if not level:
        return 0
    if any(f["finding"].severity >= Severity[level.upper()] for f in live(r)):
        return 2
    return int(any(not u["template"] for u in r["unchecked"]))


def record(r: dict) -> None:
    """The result for the audit log and for the outlet of the administrator, as every check leaves it."""
    now, code = live(r), verdict(r)
    emit("check", "repository-review", run=r["run"], target=printable(r["target"]), result=RESULTS[code], rules=sorted({f["rule"] for f in now}), unchecked=len(r["unchecked"]))
    # What was not read can hide a finding, so then none of them counts as gone
    seen = {"covered": ()} if r["unchecked"] else {}
    result_outlet.publish(lambda: result_outlet.from_check(r["run"], "repository-review", r["target"], RESULTS[code], [f["finding"] for f in now], notes=[printable(n, 300) for n in r["notes"]], **seen))


def arguments(p) -> None:
    p.epilog = "退出码：0 只报告，或没有达到 --fail-on 等级的新发现；1 没有达到等级的新发现，但有文件不能检查；2 有达到等级的新发现；3 参数或基线错误。没有渲染的 Helm 模板只列出，不影响退出码，但结果不是“通过”。"
    p.add_argument("path", type=Path)
    p.add_argument("--format", choices=[*FORMATS, "baseline"], default="text", help="打印的格式。baseline：把现有的发现写成基线，需要 --owner、--reason 和 --expires")
    p.add_argument("--out", type=Path, metavar="目录", help="同时写出 JSON、SARIF、GitLab 和 HTML 报告。不能在被检查的目录里面")
    p.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], help="有这个等级或更高的新发现时，退出码为 2。不写时只报告")
    p.add_argument("--baseline", type=Path, metavar="文件", help="已接受的发现")
    p.add_argument("--exclude", action="append", default=[], metavar="通配符", help="相对路径，例如 'tests/*'（* 也匹配子目录），可重复")
    p.add_argument("--approve-upstream", action="append", default=[], metavar="域名", help="批准的模型上游，可重复")
    p.add_argument("--owner", help="和 --format baseline 一起使用：谁接受这些发现")
    p.add_argument("--reason", help="和 --format baseline 一起使用：为什么接受")
    p.add_argument("--expires", metavar="年-月-日", help="和 --format baseline 一起使用：到期后重新报告")

    def run(a) -> int:
        items = repository_baseline.read(a.baseline) if a.baseline else []
        r = scan(a.path, a.exclude, a.approve_upstream)
        repository_baseline.apply(r, items)
        text = repository_baseline.create(r, a.owner or "", a.reason or "", a.expires or "") if a.format == "baseline" else FORMATS[a.format](r)
        if a.out:
            write(r, a.out, a.path)
        if state_outside(a.path):  # the audit log must not be written into the target either
            record(r)
        print(text, end="")
        return exit_code(r, a.fail_on)
    p.set_defaults(fn=run)
