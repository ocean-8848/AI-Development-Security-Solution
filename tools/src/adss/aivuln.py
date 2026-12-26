"""K26 known vulnerabilities in AI components: read versions from deployment and lock files, match them against a local copy of OSV data."""
from __future__ import annotations

import json
import os
import re
import tempfile
import tomllib
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import cache
from pathlib import Path
from typing import NamedTuple

import yaml

from .checks import CRIT, HIGH, LOW, MED, Found, conclude, files, line_of, read, yaml_docs
from .models import home

HERE = Path(__file__).parent
SHIPPED = HERE / "ai_vulns.json"
SOURCE = "https://osv-vulnerabilities.storage.googleapis.com"
STALE_DAYS = 30                                              # older data cannot show that a version is clean
LICENCE = ("Trimmed from the OSV export (osv.dev). Original databases: GitHub Advisory Database (GHSA), PyPA Advisory Database (PYSEC), Go Vulnerability Database (GO), "
           "OSV conversion of the CVE List and NVD (CVE), PSF, OSS-Fuzz (OSV): CC-BY 4.0. OpenSSF Malicious Packages (MAL): Apache-2.0. "
           "Changes: only AI components, records of the same vulnerability joined, details and references removed.")
LEVELS = {"LOW": 1, "MODERATE": 2, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SEV = {0: MED, 1: LOW, 2: MED, 3: HIGH, 4: CRIT}             # 0: the advisory has no usable rating, so a person looks
NAMES = {0: "未评级", 1: "低", 2: "中", 3: "高", 4: "严重"}


# ---------- version order ----------

PEP440 = re.compile(r"v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d*))?(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?"
                    r"(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+[a-z0-9._-]+)?", re.I)
SEMVER = re.compile(r"[vb]?(\d+(?:\.\d+)*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?")


def _release(text: str) -> tuple[int, ...]:
    out = [int(x) for x in text.split(".")]
    while len(out) > 1 and not out[-1]:
        out.pop()
    return tuple(out)


@cache
def key(version: str, order: str) -> tuple | None:
    """A sort key, or None when this is not a version. The local part (+cu121) is dropped: an advisory is about the public version."""
    if len(version) > 100:
        return None
    if order == "semver":
        if not (m := SEMVER.fullmatch(version)):
            return None
        pre = tuple((0, int(x), "") if x.isdigit() else (1, 0, x) for x in (m[2] or "").split(".") if x)
        return _release(m[1]), not pre, pre
    if not (m := PEP440.fullmatch(version)):
        return None
    epoch, release, pre, pre_n, post_n, post, post_m, dev, dev_n = m.groups()
    letter = {"a": 0, "alpha": 0, "b": 1, "beta": 1}.get((pre or "").lower(), 2)
    has_post = post is not None or post_n is not None
    # 1.0.dev1 < 1.0a1.dev1 < 1.0a1 < 1.0rc1 < 1.0 < 1.0.post1.dev1 < 1.0.post1
    pre_key = (letter, int(pre_n or 0)) if pre else (-1, 0) if dev and not has_post else (3, 0)
    return int(epoch or 0), _release(release), pre_key, int(post_n or post_m or 0) if has_post else -1, int(dev_n or 0) if dev else float("inf")


NEXT = r"(?:alpha|beta|rc|preview|pre|dev|nightly|canary|next|snapshot|a|b)"
TAG = re.compile(rf"(?:^|[-_])(?:v?(\d+(?:\.\d+){{2,5}}(?:\.post\d+|rc\d+|a\d+|b\d+|\.dev\d+)*)(?:[-.]({NEXT}(?:[-.]?\d+)*)(?![a-z0-9]))?|(b\d{{3,}}))(?![0-9a-z])", re.I)


def tag_version(tag: str, order: str) -> str | None:
    """The version in an image tag: v0.6.0-cu121 → 0.6.0. None for a tag that can move: latest, main, 1, 0.6.

    A suffix that is not a pre-release is a build variant (-cuda, -slim, -fix1) and is compared as the version before it.
    """
    if not (m := TAG.search(tag)):
        return None
    version, pre, build = m.groups()
    if build:
        return build.lower() if order == "semver" else None
    if pre and order == "pep440" and re.match(r"(?i)nightly|canary|next|snapshot", pre):
        pre = "dev0"
    text = f"{version}-{pre}" if pre else version
    return text if key(text, order) else None


# ---------- local data ----------

@dataclass(frozen=True, eq=False)                            # compared and hashed as one object: there is one for each name
class Component:
    name: str
    order: str
    packages: dict[str, list[str]]
    images: list[str]


@cache
def components() -> dict[str, Component]:
    raw = yaml.safe_load((HERE / "ai_components.yaml").read_text("utf-8"))["components"]
    out = {n: Component(n, c["order"], c["packages"], c["images"]) for n, c in raw.items()}
    if bad := [n for n, c in out.items() if c.order not in ("pep440", "semver") or not set(c.packages) <= {"PyPI", "npm", "Go", "GIT"}]:
        raise ValueError(f"ai_components.yaml 中的条目无效：{bad}")
    return out


def _norm(eco: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if eco == "PyPI" else name if eco == "npm" else name.lower()


@cache
def _packages() -> dict[tuple[str, str], Component]:
    return {(eco, _norm(eco, p)): c for c in components().values() for eco, ps in c.packages.items() for p in ps}


def by_package(eco: str, name: str) -> Component | None:
    return _packages().get((eco, _norm(eco, name)))


def by_image(repository: str) -> Component | None:
    parts = repository.lower().split("/")
    names = {parts[-1], "/".join(parts[-2:])}
    return next((c for c in components().values() if names & set(c.images)), None)


def load(path: Path | None = None) -> dict:
    """The data file named by the caller, or the newer one of the shipped copy and the result of `ai-vuln update`."""
    found = []
    for p in [path] if path else [SHIPPED, home() / "ai_vulns.json"]:
        if path or p.exists():
            d = json.loads(p.read_text("utf-8"))
            if not isinstance(d, dict) or not d.get("vulns") or not d.get("date"):
                raise ValueError(f"漏洞数据无效：{p}")
            found.append(d)
    if not found:
        raise ValueError("没有漏洞数据。运行 adss ai-vuln update")
    return _index(max(found, key=lambda d: d["date"]))


def _index(data: dict) -> dict:
    data["by"] = {}
    for v in data["vulns"]:
        data["by"].setdefault(v["component"], []).append(v)
    return data


def affected(version: str, vuln: dict, order: str) -> bool:
    k = key(version, order)
    if any(key(x, order) == k for x in vuln.get("versions", [])):
        return True
    for low, fixed, last in vuln.get("ranges", []):
        if (low == "0" or key(low, order) <= k) and (not fixed or k < key(fixed, order)) and (not last or k <= key(last, order)):
            return True
    return False


def _branch_fix(version: str, vuln: dict, order: str) -> str:
    """The fix on the release branch of this version (same major and minor), when only a wider range of the same advisory still contains it.

    Example: "0 to 1.110.0" and "1.108.0 to 1.108.6" for version 1.108.25. The advisory contradicts itself, so a person decides.
    """
    k, ranges = key(version, order), vuln.get("ranges", [])
    minor = lambda x: (key(x, order)[0 if order == "semver" else 1] + (0, 0))[:2]
    wide = [r for r in ranges if affected(version, {"ranges": [r]}, order)]
    for low, fixed, _ in ranges:
        if fixed and minor(fixed) == minor(version) and key(fixed, order) <= k and low != "0" and wide and \
                all((w[0] == "0" or key(w[0], order) <= key(low, order)) and w[0] != low for w in wide):
            return fixed
    return ""


def match(component: str, version: str, data: dict) -> list[dict]:
    order = components()[component].order
    hits = [v for v in data["by"].get(component, []) if affected(version, v, order)]
    hits = [v | {"severity": 2, "doubt": fix} if (fix := _branch_fix(version, v, order)) else v for v in hits]
    # Another database gives a wider range for the same vulnerability. Nobody here can tell which one is right, so a person decides.
    for v in data["by"].get(component, []):
        if v.get("others") and not affected(version, v, order):
            if o := next((o for o in v["others"] if affected(version, o, order)), None):
                hits.append(v | {"severity": 2, "ranges": o.get("ranges", []), "versions": o.get("versions", []), "disputed": o["id"]})
    return sorted(hits, key=lambda v: (not v["id"].startswith("MAL-"), -v["severity"], v["id"]))


def _range(v: dict, version: str, order: str) -> tuple[str, str]:
    """(affected range, fixed version) of the range that this version is in, for the report."""
    for low, fixed, last in v.get("ranges", []):
        if affected(version, {"ranges": [[low, fixed, last]]}, order):
            text = " ".join(x for x in (f">={low}" if low != "0" else "", f"<{fixed}" if fixed else "", f"<={last}" if last else "") if x)
            return text or "全部版本", fixed or ""
    return "=" + version, ""


def upgrade(component: str, version: str, data: dict) -> tuple[str, int]:
    """(version to move to, advisories that still cover it). A fix can itself be in a later advisory, so follow the chain until no fix is named."""
    order, start = components()[component].order, version
    while True:
        hits = match(component, version, data)
        fixes = [f for v in hits if (f := _range(v, version, order)[1])]
        new = max(fixes, key=lambda x: key(x, order), default="")
        if not new or key(new, order) <= key(version, order):
            return ("" if version == start else version), len(hits)
        version = new


def _advice(component: str, version: str, data: dict) -> str:
    target, left = upgrade(component, version, data)
    if not target:
        return "公告没有写修复版本"
    return f"升级目标 {target}" + (f"，但还有 {left} 条公告包括这个版本，没有写更新的修复版本" if left else "，在数据中没有匹配的公告")


# ---------- read versions ----------

class Use(NamedTuple):
    component: Component | None                              # None: the name of the image is not known either
    version: str | None                                      # None: cannot tell
    raw: str
    file: str
    line: int


VAR = re.compile(r"\$\{(\w+)(?::?-([^{}]*))?[^{}]*\}|\$(\w+)")


MAX_REF = 2000                                               # longer than any image name


def expand(text: str, env: dict[str, str]) -> str:
    """Compose and Dockerfile variables: the known value, then the default in the text. Anything else stays as it is and is not a version."""
    if len(text) > MAX_REF:
        return text
    out = VAR.sub(lambda m: env.get(m[1] or m[3]) or (m[2] if m[2] else m[0]), text)
    return out if len(out) <= MAX_REF else text              # ARG A=$A$A$A, repeated, doubles without end


# The tag is the version of the publisher's own product (docker/Dockerfile of lmcache 0.5.9: LMCACHE_VERSION), so the version of vLLM is not known.
OWN_VERSION = ("lmcache/vllm-openai",)


def image_use(raw: str, env: dict[str, str], file: str, line: int) -> Use | None:
    ref = expand(raw.strip().strip("\"'"), env)
    named, _, digest = ref.partition("@")
    head, _, last = named.rpartition("/")
    last, _, tag = last.partition(":")
    c = by_image(f"{head}/{last}" if head else last)
    if not c:
        return Use(None, None, raw, file, line) if re.fullmatch(r"\$\{?\w+\}?", ref) else None
    return Use(c, "" if named.partition(":")[0].endswith(OWN_VERSION) else tag_version(tag, c.order), raw, file, line)


def _images(node):
    """Every image in a Compose file, a Kubernetes manifest, Helm values or a CI file, at any depth."""
    stack, seen = [node], set()
    while stack:
        n = stack.pop()
        if isinstance(n, (list, dict)) and id(n) in seen:    # YAML anchors: the same object, possibly very many times
            continue
        seen.add(id(n))
        if isinstance(n, list):
            stack += n
        elif isinstance(n, dict):
            if isinstance(n.get("image"), str):
                yield n["image"]
            if isinstance(n.get("repository"), str) and "tag" in n:
                yield f"{n['repository'].partition('@')[0]}:{'' if n['tag'] is None else n['tag']}"
            stack += n.values()


def _dotenv(folder: Path) -> dict[str, str]:
    p = folder / ".env"
    if not p.is_file() or p.is_symlink():
        return {}
    return {m[1]: m[2].strip().strip("\"'") for m in re.finditer(r"(?m)^\s*(?:export\s+)?(\w+)=([^\n#]*)", read(p))}


def read_yaml(text: str, file: str, folder: Path) -> list[Use]:
    try:
        docs = yaml_docs(text, bounded=False)                # _images visits a repeated node once
        found = [i for d in docs for i in _images(d)]
    except (yaml.YAMLError, RecursionError):                 # a template, for example a Helm chart: read the image lines as text
        found = [m[1].strip() for m in re.finditer(r"(?m)^\s*-?\s*image:\s*(\S.*)$", text)]
        return [u for i in found if (u := image_use(re.sub(r"\{\{.*?\}\}", "${X}", i), {}, file, line_of(text, i))) and u.component]
    env = _dotenv(folder) if any("services" in d for d in docs) else {}
    return [u for i in found if (u := image_use(i, env, file, line_of(text, i)))]


def _pip(spec: str, file: str, line: int) -> Use | None:
    """One requirement: `vllm[audio]==0.6.0 ; python_version > "3.9" --hash=…`, or a wheel by address."""
    if m := re.search(r"(?:^|[/=@\s])([A-Za-z0-9_.]+)-(\d[\w.!+]*)-[\w.]+-[\w.]+-[\w.]+\.whl", spec):
        c = by_package("PyPI", m[1])
        return Use(c, m[2] if key(m[2], c.order) else None, spec, file, line) if c else None
    if not (m := re.match(r"\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*(.*)", spec)) or not (c := by_package("PyPI", m[1])):
        return None
    pin = re.fullmatch(r"={2,3}\s*([^\s,;*]+)\s*(?:;.*|\\|--hash.*)?", m[2].strip())
    return Use(c, pin[1] if pin and key(pin[1], c.order) else None, spec.strip(), file, line)


def _node(name: str, version: str, file: str, line: int) -> Use | None:
    if not (c := by_package("npm", name)):
        return None
    exact = re.fullmatch(r"[v=]?(\d+\.\d+\.\d+(?:-[\w.-]+)?)", version or "")
    return Use(c, exact[1] if exact else None, f"{name}@{version or '没有版本'}", file, line)


INSTALL = re.compile(r"\b(?:(pip3?|uv\s+tool|uv)\s+(?:--?\S+\s+)*install|(npm|pnpm|yarn)\s+(?:global\s+|--?\S+\s+)*(?:install|i|add)|(npx|pnpx))\s+([^&|;]*)")


def joined_lines(text: str) -> list[str]:
    """Continued lines become one and keep their number: the line breaks move to the end of the instruction. A comment inside it is left out."""
    out: list[str] = []
    parts: list[str] = []
    for raw in text.split("\n"):
        if parts and raw.lstrip().startswith("#"):
            parts.append("")
            continue
        more = raw.rstrip().endswith("\\")
        parts.append(raw.rstrip()[:-1] if more else raw)
        if not more:
            out += [" ".join(x for x in parts if x), *[""] * (len(parts) - 1)]
            parts = []
    return out + ([" ".join(x for x in parts if x)] if parts else [])


def _dockerfile(text: str, file: str) -> list[Use]:
    env, out, stages = {}, [], set()
    for n, raw in enumerate(joined_lines(text), 1):
        word, _, rest = raw.strip().partition(" ")
        word = word.upper()
        if word in ("ARG", "ENV"):
            env |= {k: expand(v.strip("\"'"), env) for k, v in re.findall(r"(\w+)=(\"[^\"]*\"|'[^']*'|\S+)", rest)}
        elif word == "FROM":
            parts = [p for p in rest.split() if not p.startswith("--")]
            if parts and parts[0].lower() not in stages:
                out.append(image_use(parts[0], env, file, n))
            if len(parts) == 3:
                stages.add(parts[2].lower())
        elif word == "COPY" and (m := re.match(r"--from=(\S+)", rest)) and m[1].lower() not in stages:
            out.append(image_use(m[1], env, file, n))
        elif word == "RUN":
            for m in INSTALL.finditer(rest):
                for spec in re.sub(r"\s*([=<>!~]=)\s*", r"\1", expand(m[4], env)).replace('"', " ").replace("'", " ").split():
                    if m[1]:
                        out.append(_pip(spec, file, n))
                    else:
                        name, _, version = spec[1:].partition("@") if spec.startswith("@") else spec.partition("@")
                        out.append(_node("@" + name if spec.startswith("@") else name, version, file, n))
    return [u for u in out if u]


def _requirements(path: Path, seen: set[Path], root: Path) -> list[Use]:
    """A requirements file and the files that it includes with -r or -c, but nothing outside `root`."""
    if path.resolve() in seen or not path.is_file() or not path.resolve().is_relative_to(root.resolve()):
        return []
    seen.add(path.resolve())
    out, text = [], read(path)
    for n, raw in enumerate(text.splitlines(), 1):
        line = re.sub(r"(^|\s)#.*", "", raw).strip()
        if m := re.match(r"(?:-r|-c|--requirement|--constraint)[\s=]*(\S+)", line):
            out += _requirements(path.parent / m[1], seen, root)
        elif line and (not line.startswith("-") or line.endswith(".whl")):
            out.append(_pip(line, str(path), n))
        elif m := re.search(r"#egg=([\w.-]+)", raw):
            out.append(_pip(m[1], str(path), n))
    return [u for u in out if u]


def _toml_lock(text: str, file: str) -> list[Use]:
    """uv.lock, poetry.lock and pdm.lock have the same table."""
    out = []
    for p in tomllib.loads(text).get("package") or []:
        name, version = str(p.get("name", "")), str(p.get("version", ""))
        if c := by_package("PyPI", name):
            out.append(Use(c, version if version and key(version, c.order) else None, f"{name} {version}", file, line_of(text, f'name = "{name}"')))
    return out


def _json_lock(text: str, file: str) -> list[Use]:
    data, out = json.loads(text), []
    for group in ("default", "develop"):                     # Pipfile.lock
        for name, p in (data.get(group) or {}).items() if isinstance(data.get(group), dict) else ():
            if by_package("PyPI", name):
                out.append(_pip(name + str((p or {}).get("version", "")), file, line_of(text, f'"{name}"')))
    for place, p in (data.get("packages") or {}).items():    # package-lock.json, version 2 and 3
        if "node_modules/" in place:
            name = str(p.get("name") or place.rpartition("node_modules/")[2])   # `name` is set for an alias
            if by_package("npm", name):                     # looking for the line is slow, and a lock file is long
                out.append(_node(name, str(p.get("version", "")), file, line_of(text, f'"{place}"')))
    stack = [] if "packages" in data else [data.get("dependencies") or {}]
    while stack:                                             # version 1
        for name, p in stack.pop().items():
            if isinstance(p, dict):
                if by_package("npm", name):
                    out.append(_node(name, str(p.get("version", "")), file, line_of(text, f'"{name}"')))
                stack.append(p.get("dependencies") or {})
    return [u for u in out if u]


def _yarn(text: str, file: str) -> list[Use]:
    out = [_node(m[1], m[2], file, text.count("\n", 0, m.start()) + 1)
           for m in re.finditer(r'(?m)^"?(@?[^@\s"]+)@[^\n]*:\n(?:[ \t]+[^\n]*\n)*?[ \t]+version:?[ \t]+"?([^"\s]+)', text)]
    return [u for u in out if u]


def _pnpm(text: str, file: str) -> list[Use]:
    out = []
    for place in (yaml_docs(text) or [{}])[-1].get("packages") or {}:
        if m := re.fullmatch(r"/?(@?[^@]+)[@/](\d[^()/]*)(?:\(.*)?", str(place)):
            out.append(_node(m[1], m[2], file, line_of(text, str(place))))
    return [u for u in out if u]


def _gomod(text: str, file: str) -> list[Use]:
    out = []
    for m in re.finditer(r"(?m)^\s*(?:require\s+)?([\w.-]+\.[\w.-]+/\S+)\s+(v\d\S*)", text):
        if c := by_package("Go", m[1]):
            out.append(Use(c, m[2] if key(m[2], c.order) else None, f"{m[1]} {m[2]}", file, text.count("\n", 0, m.start()) + 1))
    return out


def _package_json(text: str, file: str) -> list[Use]:
    data = json.loads(text)
    return [u for k in ("dependencies", "devDependencies", "optionalDependencies") for n, v in (data.get(k) or {}).items() if (u := _node(n, str(v), file, line_of(text, f'"{n}"')))]


def _pyproject(text: str, file: str) -> list[Use]:
    d = tomllib.loads(text)
    project = d.get("project") or {}
    specs = [*(project.get("dependencies") or []), *(x for g in (project.get("optional-dependencies") or {}).values() for x in g),
             *(x for g in (d.get("dependency-groups") or {}).values() for x in g if isinstance(x, str)),
             *((d.get("tool") or {}).get("poetry") or {}).get("dependencies", {})]
    return [u for s in specs if (u := _pip(s, file, line_of(text, s)))]


LOCKS = {"uv.lock": _toml_lock, "poetry.lock": _toml_lock, "pdm.lock": _toml_lock, "Pipfile.lock": _json_lock, "package-lock.json": _json_lock,
         "npm-shrinkwrap.json": _json_lock, "yarn.lock": _yarn, "pnpm-lock.yaml": _pnpm, "go.mod": _gomod}
PY_LOCKS, NODE_LOCKS = {"uv.lock", "poetry.lock", "pdm.lock"}, {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"}
PATTERNS = ("Dockerfile*", "*.Dockerfile", "Containerfile*", "*.yml", "*.yaml", "*requirements*.txt", "*constraints*.txt", "package.json", "pyproject.toml", *LOCKS)


def _is_dockerfile(p: Path) -> bool:
    return "Dockerfile" in p.name or p.name.startswith("Containerfile")


def _has_lock(p: Path) -> bool:
    """The lock file beside it has the exact versions."""
    locks = {"package.json": NODE_LOCKS, "pyproject.toml": PY_LOCKS}.get(p.name)
    return bool(locks) and any((p.parent / x).exists() for x in locks)


def file_uses(p: Path, rel: str, root: Path, seen: set[Path]) -> list[Use]:
    """The AI components that one file names."""
    if p.suffix == ".txt":
        return [u._replace(file=os.path.relpath(u.file, root)) for u in _requirements(p, seen, root)]
    if _is_dockerfile(p):
        return _dockerfile(read(p), rel)
    if p.name == "package.json":
        return _package_json(read(p), rel)
    if p.name == "pyproject.toml":
        return _pyproject(read(p), rel)
    if p.name in LOCKS:
        return LOCKS[p.name](read(p), rel)
    if p.suffix in (".yml", ".yaml", ".json"):               # JSON is YAML; a manifest can be JSON
        return read_yaml(read(p), rel, p.parent)
    raise ValueError(f"不认识的文件类型：{p.name}")


def uses(path: Path) -> tuple[list[Use], int, list[str]]:
    """(every use of an AI component below this path, number of files read, files that could not be read)."""
    root = path if path.is_dir() else path.parent
    found, n, broken, seen = [], 0, [], set()
    paths = files(path, *PATTERNS)
    if path.is_dir():                                        # requirements/base.txt
        paths += [p for p in files(path, "*.txt") if p.parent.name == "requirements" and p not in paths]
    for p in paths:
        rel = str(p.relative_to(root))
        if _has_lock(p):
            continue
        try:
            got = file_uses(p, rel, root, seen)
        except (ValueError, TypeError, AttributeError, RecursionError, yaml.YAMLError) as e:
            if path.is_file():
                raise ValueError(f"无法解析 {rel}：{e}") from None
            broken.append(rel)
            continue
        n += 1
        found += got
    return list(dict.fromkeys(found)), n, broken


# ---------- report ----------

def summary(use: Use, data: dict) -> Found:
    """One finding for one component. For the checks that look at more than versions (deploy-check, gateway-check)."""
    f = Found()
    if not use.component or not use.version or not (hits := match(use.component.name, use.version, data)):
        return f
    c, worst = use.component, hits[0]
    levels = "、".join(f"{NAMES[s]} {n}" for s in (4, 3, 2, 1, 0) if (n := sum(v["severity"] == s for v in hits)))
    malicious = any(v["id"].startswith("MAL-") for v in hits)
    f.add("V005" if malicious else "V001", CRIT if malicious else SEV[worst["severity"]],
          f"{c.name} {use.version} " + ("被植入恶意代码。隔离主机并更换全部密钥" if malicious else f"有 {len(hits)} 条公开漏洞（{levels}）"), use.file,
          f"{_advice(c.name, use.version, data)}。{worst['id']} {worst['summary']}", "CLD-13", use.line)
    return f


def brief(path: Path) -> tuple[Found, list[str]]:
    """For deploy-check: one finding for each vulnerable component, one note for all versions that cannot be read."""
    f, data = Found(), load()
    try:
        found, _, broken = uses(path)
    except ValueError as e:                                  # one file of a type that only the caller knows
        return f, [f"没有比较漏洞：{e}"]
    for u in found:
        f += summary(u, data)
    vague = list(dict.fromkeys(u.component.name if u.component else u.raw for u in found if not u.version or not data["by"].get(u.component.name)))
    if vague or broken:
        return f, [f"没有比较漏洞：{'、'.join(vague + broken)}（版本不固定、读不出来或没有数据）。用 adss ai-vuln check 查看"]
    return f, []


def check(path: Path, data: dict, now: datetime | None = None, limit: int | None = None) -> tuple[Found, list[str]]:
    f = Found()
    found, n, broken = uses(path)
    if not n and not broken:
        raise ValueError("没有找到 Compose、Dockerfile、Kubernetes 清单、依赖文件或锁文件")
    for rel in broken:
        f.add("V002", MED, "无法判断：文件不能解析", rel, "", "CLD-13")
    clean = []
    for u in found:
        if not u.component:
            f.add("V002", MED, "无法判断：镜像名由变量决定", u.file, u.raw, "CLD-13", u.line)
            continue
        c, name = u.component, u.component.name
        gaps = data.get("unusable", {}).get(name, [])
        if not u.version:
            f.add("V002", MED, f"无法判断 {name} 的版本：没有版本，或者版本会变", u.file, u.raw, "CLD-13", u.line)
            continue
        hits = match(name, u.version, data)
        if hits:
            clean.append(f"{name} {u.version}：{_advice(name, u.version, data)}")
        if limit and len(hits) > limit:
            clean.append(f"{name} {u.version}：只列出最严重的 {limit} 条，另有 {len(hits) - limit} 条。用 --all 或 --format json 查看全部")
        for v in hits[:limit]:                               # the worst are first, so the exit code does not change
            span, fixed = _range(v, u.version, c.order)
            bad = v["id"].startswith("MAL-")
            also = f"（{'、'.join(v['aliases'][:2])}）" if v.get("aliases") else ""
            f.add("V005" if bad else "V001", CRIT if bad else SEV[v["severity"]], f"{name} {u.version} " + ("被植入恶意代码" if bad else f"有公开漏洞，评级{NAMES[v['severity']]}"), u.file,
                  f"{v['id']}{also} 受影响 {span}；修复版本 {fixed or '公告没有写'}；" + (f"公告又写明这个分支在 {v['doubt']} 已经修复，请人工确认；" if v.get("doubt") else "")
                  + (f"两个数据库不一致：{v['disputed']} 说受影响，{v['id']} 说不受影响，请人工确认；" if v.get("disputed") else "") + v["summary"], "CLD-13", u.line)
        if not hits and not data["by"].get(name):
            f.add("V003", MED, f"无法判断 {name}：数据中没有这个组件的漏洞记录，不等于没有漏洞", u.file, u.raw, "CLD-13", u.line)
        elif not hits:
            clean.append(f"{name} {u.version}：在 {len(data['by'][name])} 条公告中没有匹配" + (f"；另有 {len(gaps)} 条没有版本信息，不能比较：{'、'.join(gaps[:4])}" if gaps else ""))
    if (age := ((now or datetime.now(timezone.utc)) - datetime.fromisoformat(data["date"])).days) > STALE_DAYS:
        f.add("V004", MED, f"漏洞数据已经 {age} 天没有更新，不能说明版本没有漏洞", "ai_vulns.json", "运行 adss ai-vuln update", "CLD-13")
    return f, [f"检查了 {n} 个文件，找到 {len(found)} 处 AI 组件。数据来源 {data['source']}，日期 {data['date'][:10]}，共 {len(data['vulns'])} 条", *dict.fromkeys(clean)]


# ---------- build the local data from the OSV export ----------

def cvss3(vector: str) -> float:
    """Base score of a CVSS 3 vector, for records that have no level in words. 0 when it cannot be computed."""
    m = dict(x.split(":", 1) for x in vector.split("/") if ":" in x)
    try:
        changed = m["S"] == "C"
        impact = 1 - (1 - (w := {"H": .56, "L": .22, "N": 0})[m["C"]]) * (1 - w[m["I"]]) * (1 - w[m["A"]])
        impact = 7.52 * (impact - .029) - 3.25 * (impact - .02) ** 15 if changed else 6.42 * impact
        ease = 8.22 * {"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]] * {"L": .77, "H": .44}[m["AC"]] * {"N": .85, "R": .62}[m["UI"]]
        ease *= {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
    except KeyError:
        return 0
    if impact <= 0:
        return 0
    n = round(min(10, (impact + ease) * (1.08 if changed else 1)) * 100000)   # the rounding of CVSS 3.1
    return n / 100000 if n % 10000 == 0 else (n // 10000 + 1) / 10


# Level of each CVSS 4.0 MacroVector for EQ1, EQ2, EQ3, EQ4, EQ6 with EQ5 = 0, from cvss_lookup.js of FIRST (BSD-2-Clause).
# The exact score is the same or lower, so this level is an upper bound.
CVSS4 = "444444444433432444443444333332444333433332322444332333222321433332333221221333222322221211"


def cvss4(vector: str) -> int:
    m = dict(x.split(":", 1) for x in vector.split("/") if ":" in x)
    try:
        easy = [m["AV"] == "N", m["PR"] == "N", m["UI"] == "N"]
        eq1 = 0 if all(easy) else 1 if any(easy) and m["AV"] != "P" else 2
        eq2 = int(not (m["AC"] == "L" and m["AT"] == "N"))
        high = "H" in (m["VC"], m["VI"], m["VA"])
        eq3 = 0 if m["VC"] == m["VI"] == "H" else 1 if high else 2
        eq4 = 1 if "H" in (m["SC"], m["SI"], m["SA"]) else 2
        if set(m[k] for k in ("VC", "VI", "VA", "SC", "SI", "SA")) == {"N"}:
            return 0
    except KeyError:
        return 0
    keys = [(a, b, c, d, e) for a in range(3) for b in range(2) for c in range(3) for d in range(3) for e in range(2) if (c, e) != (2, 0)]
    return int(CVSS4[keys.index((eq1, eq2, eq3, eq4, int(not high)))])


def _severity(d: dict) -> int:
    if level := LEVELS.get(str((d.get("database_specific") or {}).get("severity", "")).upper()):
        return level
    score = max([cvss3(str(s.get("score", ""))) for s in d.get("severity") or [] if s.get("type") == "CVSS_V3"], default=0)
    level = 4 if score >= 9 else 3 if score >= 7 else 2 if score >= 4 else 1 if score else 0
    return level or max([cvss4(str(s.get("score", ""))) for s in d.get("severity") or [] if s.get("type") == "CVSS_V4"], default=0)


def _spans(events: list[dict], order: str) -> list[list]:
    """[introduced, fixed, last affected] for each part of a range. Events that are not versions (commits) are left out."""
    points = []
    for e in events:
        for kind, v in e.items():
            if kind in ("introduced", "fixed", "last_affected") and not re.fullmatch(r"[0-9a-f]{40}", str(v)) and (v == "0" or key(str(v), order)):
                points.append((str(v), kind))
    points.sort(key=lambda p: (p[0] != "0", key(p[0], order) or (), p[1] != "fixed", p[1] == "last_affected"))
    out, low = [], None
    for v, kind in points:
        if kind == "introduced":
            low = low if low is not None else v
        elif low is not None:
            out.append([low, v, None] if kind == "fixed" else [low, None, v])
            low = None
    # An open end only counts when the record says so: no end at all. An end that is not a version means "not known".
    if low is not None and not any(k in e for e in events for k in ("fixed", "last_affected")):
        out.append([low, None, None])
    return out


def _parts(affected_: dict, eco: str, order: str) -> tuple[list[list], list[str]]:
    """(ranges, single versions) of one `affected` entry."""
    ranges, spans = affected_.get("ranges") or [], []
    if eco == "GIT":                                         # commits; the versions they came from are kept beside them
        for r in ranges:
            for x in (r.get("database_specific") or {}).get("extracted_events") or []:
                events = x.get("range") or []
                if any(e.get("introduced") == "0" for e in events) and len(events) == 1:
                    continue                                 # "from the start" without an end is a gap of the conversion, not "all versions"
                spans += _spans(events, order)
    else:
        # The Go database cannot express tags without a module path; the real versions are in custom_ranges.
        custom = (affected_.get("ecosystem_specific") or {}).get("custom_ranges")
        for r in custom or ranges:
            if r.get("type") != "GIT":
                spans += _spans(r.get("events") or [], order)
    spans = [list(s) for s in dict.fromkeys(map(tuple, spans))]
    points, wide = [s for s in spans if s[0] == s[2]], [s for s in spans if s[0] != s[2]]
    if sum(s[0].count(".") == 1 for s in points) > 2:
        # Some CVE records list release series ("0.1", "0.2", … "0.34.0"). As exact versions they would miss 0.2.3, so take the whole span.
        ends = sorted((s[0] for s in points), key=lambda v: key(v, order))
        points, wide = [], [*wide, [ends[0], None, ends[-1]]]
    spans = wide + [s for s in points if not affected(s[0], {"ranges": wide}, order)]
    # Listed versions that the ranges do not contain. For Git tags they are computed from commits, so they count only when there is nothing else.
    listed = [] if eco == "GIT" and spans else [str(v) for v in affected_.get("versions") or []]
    return spans, [v for v in dict.fromkeys(listed) if key(v, order) and not affected(v, {"ranges": spans}, order)]


def _entry(a: dict, eco: str) -> list[str]:
    """The names under which this entry could be configured."""
    if eco == "GIT":
        return [re.sub(r"^https?://github\.com/|\.git$|/$", "", str(r.get("repo", "")).lower()) for r in a.get("ranges") or []]
    p = a.get("package") or {}
    return [_norm(eco, str(p.get("name", "")))] if str(p.get("ecosystem", "")).split(":")[0] == eco else []


def build(archives: dict[str, Path]) -> dict:
    """archives: ecosystem → all.zip. Records of one vulnerability from several databases become one: reviewed sources first."""
    names = _packages()
    newest, picked = "", {}
    for eco, path in archives.items():
        words = [re.escape(("github.com/" + n if eco == "GIT" else f'"{n}"').encode()) for e, n in names if e == eco]
        quick = re.compile(b"|".join(words).replace(b"\\-", b"[-_.]"), re.I)
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                if not info.filename.endswith(".json"):
                    continue
                raw = z.read(info)
                if m := re.search(rb'"modified"\s*:\s*"([^"]+)"', raw):
                    newest = max(newest, m[1].decode("ascii", "replace")[:19])
                if not quick.search(raw):
                    continue
                d = json.loads(raw)
                if d.get("withdrawn"):
                    continue
                for a in d.get("affected") or []:
                    for c in {names[eco, n].name for n in _entry(a, eco) if (eco, n) in names}:
                        spans, versions = _parts(a, eco, components()[c].order)
                        picked.setdefault((c, d["id"]), [d, [], []])
                        picked[c, d["id"]][1] += [s for s in spans if s not in picked[c, d["id"]][1]]
                        picked[c, d["id"]][2] += versions
    rank = {"MAL": 0, "GHSA": 1, "PYSEC": 2, "GO": 3}
    vulns, unusable, taken = [], {}, {}
    for (c, vid), (d, spans, versions) in sorted(picked.items(), key=lambda x: (x[0][0], rank.get(x[0][1].split("-")[0], 4), x[0][1])):
        ids = [vid, *(d.get("aliases") or [])]
        if known := next((taken[c, i] for i in ids if (c, i) in taken), None):
            known["severity"] = known["severity"] or _severity(d)
            # Only a reviewed database can disagree. The ranges of a CVE record are converted by a program and are often too wide.
            if vid.startswith(("GHSA-", "PYSEC-", "GO-")) and (spans, versions) != (known["ranges"], known["versions"]) and (spans or versions):
                known.setdefault("others", []).append({"id": vid, "ranges": spans, **({"versions": versions} if versions else {})})
            continue
        if not spans and not versions:
            unusable.setdefault(c, []).append(ids)
            continue
        v = {"component": c, "id": vid, "aliases": sorted(i for i in ids[1:] if i.startswith(("CVE-", "GHSA-"))), "severity": _severity(d), "ranges": spans,
             "versions": list(dict.fromkeys(versions)), "summary": " ".join(str(d.get("summary") or d.get("details") or "").split())[:110]}
        vulns.append(v)
        for i in ids:
            taken[c, i] = v
    left = {c: sorted(x[0] for x in xs if not any((c, i) in taken for i in x)) for c, xs in unusable.items()}
    return {"source": SOURCE, "date": newest + "+00:00", "licence": LICENCE, "unusable": {c: x for c, x in left.items() if x},
            "vulns": [{k: x for k, x in v.items() if x or k == "severity"} for v in vulns]}


def dump(data: dict) -> str:
    """One vulnerability on each line, so that a new version of the file can be reviewed."""
    head = json.dumps({k: v for k, v in data.items() if k not in ("vulns", "by")}, ensure_ascii=False, separators=(",", ":"))
    return head[:-1] + ',"vulns":[\n' + ",\n".join(json.dumps(v, ensure_ascii=False, separators=(",", ":")) for v in data["vulns"]) + "\n]}\n"


def update(source: str, out: Path, force: bool = False, say=print) -> dict:
    """Read the export (an address, or a folder with <ecosystem>/all.zip or <ecosystem>.zip) and replace the local file only when all of it was read."""
    import httpx2
    wanted = sorted({e for c in components().values() for e in c.packages})
    with tempfile.TemporaryDirectory() as tmp:
        archives = {}
        for eco in wanted:
            if not source.startswith("https://"):
                archives[eco] = next((p for p in (Path(source) / eco / "all.zip", Path(source) / f"{eco}.zip") if p.is_file()), None)
                if not archives[eco]:
                    raise ValueError(f"缺少 {eco} 的 all.zip：{source}")
                continue
            say(f"下载 {eco}")
            archives[eco] = Path(tmp) / f"{eco}.zip"
            with httpx2.stream("GET", f"{source.rstrip('/')}/{eco}/all.zip", timeout=120) as r, archives[eco].open("wb") as w:
                r.raise_for_status()
                for part in r.iter_bytes():
                    w.write(part)
        try:
            data = build(archives)
        except zipfile.BadZipFile as e:
            raise ValueError(f"导出文件损坏，没有更新：{e}") from None
    count = lambda d: {c: sum(v["component"] == c for v in d["vulns"]) for c in components()}
    try:
        old = count(load(out if out.exists() else None))
    except ValueError:
        old = {}
    new = count(data)
    if (lost := [c for c, n in old.items() if new[c] < n / 2]) and not force:
        raise ValueError(f"这些组件的记录减少了一半以上，没有更新：{'、'.join(lost)}。确认来源正确后加 --force")
    out.parent.mkdir(parents=True, exist_ok=True)
    part = out.with_suffix(".part")
    part.write_text(dump(data), "utf-8")
    part.replace(out)
    return data


def coverage(data: dict) -> list[str]:
    rows = []
    for n, c in components().items():
        count, gaps = len(data["by"].get(n, [])), len(data.get("unusable", {}).get(n, []))
        rows.append(f"   {n}：" + (f"{count} 条" if count else "没有数据") + (f"，另有 {gaps} 条没有版本信息" if gaps else "") + f"  （{'、'.join(c.packages)}）")
    return rows


def register(sub) -> None:
    p = sub.add_parser("ai-vuln", help="K26 AI 组件的公开漏洞：按版本匹配本地的 OSV 数据")
    todo = p.add_subparsers(dest="todo", required=True)
    c = todo.add_parser("check", help="检查 Compose、Dockerfile、Kubernetes 清单、依赖文件和锁文件，不发送网络请求")
    c.add_argument("path", type=Path)
    c.add_argument("--data", type=Path, help="漏洞数据文件。默认使用自带的数据和 update 的结果中较新的一份")
    c.add_argument("--format", choices=["text", "json"], default="text")
    c.add_argument("--all", action="store_true", help="列出每个组件的全部公告，不只是最严重的 5 条")
    s = todo.add_parser("list", help="列出认识的组件和每个组件的公告数量")
    s.add_argument("--data", type=Path)
    u = todo.add_parser("update", help="从 OSV 的公开导出重新生成本地数据（约 530 MB 下载）")
    u.add_argument("--source", default=SOURCE, help="https 地址，或者放有 <生态>/all.zip 的目录")
    u.add_argument("--out", type=Path, help="默认写入 ADSS_HOME/ai_vulns.json")
    u.add_argument("--force", action="store_true", help="记录大量减少时仍然更新")

    def run_check(a) -> int:
        found, notes = check(a.path, load(a.data), limit=None if a.all or a.format == "json" else 5)
        return conclude(found, "aivuln", str(a.path), a.format, notes)

    def run_list(a) -> int:
        d = load(a.data)
        print("\n".join([f"数据日期 {d['date'][:10]}，共 {len(d['vulns'])} 条，来源 {d['source']}", *coverage(d)]))
        return 0

    def run_update(a) -> int:
        out = a.out or home() / "ai_vulns.json"
        d = _index(update(a.source, out, a.force))
        print("\n".join([f"✅ 已写入 {out}：{len(d['vulns'])} 条，数据日期 {d['date'][:10]}", *coverage(d)]))
        return 0
    c.set_defaults(fn=run_check)
    s.set_defaults(fn=run_list)
    u.set_defaults(fn=run_update)
