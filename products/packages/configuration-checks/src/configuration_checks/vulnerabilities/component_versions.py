"""K26 which AI components a repository uses, and in which version: deployment files, lock files and requirement files."""
from __future__ import annotations

import json
import os
import re
import tomllib
from pathlib import Path
from typing import NamedTuple

import yaml

from inspection_runtime import config_files
from inspection_runtime.finding_output import files, line_of, read
from configuration_checks.version_order import key, tag_version
from .vulnerability_records import Component, by_image, by_package


class Use(NamedTuple):
    component: Component | None  # None: the name of the image is not known either
    version: str | None  # None: cannot tell
    raw: str
    file: str
    line: int


VAR = re.compile(r"\$\{(\w+)(?::?-([^{}]*))?[^{}]*\}|\$(\w+)")


MAX_REF = 2000  # longer than any image name


def expand(text: str, env: dict[str, str]) -> str:
    """Compose and Dockerfile variables: the known value, then the default in the text. Anything else stays as it is and is not a version."""
    if len(text) > MAX_REF:
        return text
    out = VAR.sub(lambda m: env.get(m[1] or m[3]) or (m[2] if m[2] else m[0]), text)
    return out if len(out) <= MAX_REF else text  # ARG A=$A$A$A, repeated, doubles without end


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
        if isinstance(n, (list, dict)) and id(n) in seen:  # YAML anchors: the same object, possibly very many times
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


def dotenv(folder: Path) -> dict[str, str]:
    p = folder / ".env"
    if not p.is_file() or p.is_symlink():
        return {}
    return {m[1]: m[2].strip().strip("\"'") for m in re.finditer(r"(?m)^\s*(?:export\s+)?(\w+)=([^\n#]*)", read(p))}


def read_yaml(text: str, file: str, folder: Path) -> list[Use]:
    try:
        docs = config_files.documents(text, bounded=False)  # _images visits a repeated node once
        found = [i for d in docs for i in _images(d)]
    except (yaml.YAMLError, RecursionError):  # a template, for example a Helm chart: read the image lines as text
        found = [m[1].strip() for m in re.finditer(r"(?m)^\s*-?\s*image:\s*(\S.*)$", text)]
        return [u for i in found if (u := image_use(re.sub(r"\{\{.*?\}\}", "${X}", i), {}, file, line_of(text, i))) and u.component]
    env = dotenv(folder) if any("services" in d for d in docs) else {}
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


def dockerfile_uses(text: str, file: str) -> list[Use]:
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
    for group in ("default", "develop"):  # Pipfile.lock
        for name, p in (data.get(group) or {}).items() if isinstance(data.get(group), dict) else ():
            if by_package("PyPI", name):
                out.append(_pip(name + str((p or {}).get("version", "")), file, line_of(text, f'"{name}"')))
    for place, p in (data.get("packages") or {}).items():  # package-lock.json, version 2 and 3
        if "node_modules/" in place:
            name = str(p.get("name") or place.rpartition("node_modules/")[2])  # `name` is set for an alias
            if by_package("npm", name):  # looking for the line is slow, and a lock file is long
                out.append(_node(name, str(p.get("version", "")), file, line_of(text, f'"{place}"')))
    stack = [] if "packages" in data else [data.get("dependencies") or {}]
    while stack:  # version 1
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
    for place in (config_files.documents(text) or [{}])[-1].get("packages") or {}:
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


def has_lock(p: Path) -> bool:
    """The lock file beside it has the exact versions."""
    locks = {"package.json": NODE_LOCKS, "pyproject.toml": PY_LOCKS}.get(p.name)
    return bool(locks) and any((p.parent / x).exists() for x in locks)


def file_uses(p: Path, rel: str, root: Path, seen: set[Path]) -> list[Use]:
    """The AI components that one file names."""
    if p.suffix == ".txt":
        return [u._replace(file=os.path.relpath(u.file, root)) for u in _requirements(p, seen, root)]
    if _is_dockerfile(p):
        return dockerfile_uses(read(p), rel)
    if p.name == "package.json":
        return _package_json(read(p), rel)
    if p.name == "pyproject.toml":
        return _pyproject(read(p), rel)
    if p.name in LOCKS:
        return LOCKS[p.name](read(p), rel)
    if p.suffix in (".yml", ".yaml", ".json"):  # JSON is YAML; a manifest can be JSON
        return read_yaml(read(p), rel, p.parent)
    raise ValueError(f"不认识的文件类型：{p.name}")


def uses(path: Path) -> tuple[list[Use], int, list[str]]:
    """(every use of an AI component below this path, number of files read, files that could not be read)."""
    root = path if path.is_dir() else path.parent
    found, n, broken, seen = [], 0, [], set()
    paths = files(path, *PATTERNS)
    if path.is_dir():  # requirements/base.txt
        paths += [p for p in files(path, "*.txt") if p.parent.name == "requirements" and p not in paths]
    for p in paths:
        rel = str(p.relative_to(root))
        if has_lock(p):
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
