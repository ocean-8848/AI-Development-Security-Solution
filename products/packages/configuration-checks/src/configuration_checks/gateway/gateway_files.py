"""What LiteLLM takes from files beside the one at hand: `include`, `env_file` and a ConfigMap. A helper of the gateway check.
Nothing outside the checked folder is read and no link is followed. What cannot be read comes back with its name, so that a person looks."""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import NamedTuple

import yaml

from inspection_runtime.finding_output import yaml_docs
from configuration_checks.compose_environment import environment
from configuration_checks.deployment.deployment_boundary import ODD, kube_env, manifests
from configuration_checks.untrusted_files import YAML, Other, read_text
from configuration_checks.vulnerabilities.component_versions import dotenv, expand

NAMES = ("STORE_MODEL_IN_DB", "DATABASE_URL", "DATABASE_HOST")  # the variables that decide whether a part of the settings is in a database


class Place(NamedTuple):
    path: Path  # the file at hand
    root: Path  # the checked folder
    alone: bool = False  # only this file is checked, so nobody else reads the files that it names


def _find(name: str, folder: Path, root: Path) -> Path | None:
    try:
        top, p = root.resolve(), Path(os.path.normpath(folder.resolve() / name))
        return p if p.is_relative_to(top) and p.resolve() == p and p.is_file() else None
    except (OSError, ValueError):
        return None


def _text(p: Path | None) -> str | None:
    try:
        return read_text(p) if p else None
    except (OSError, ValueError, Other):
        return None


def compose_variables(svc: dict, place: Place) -> tuple[dict[str, str], list[str]]:
    """(the NAMES that this service gets, the env files that could not be read). `environment` wins over `env_file`, and a later file over an earlier one.
    A name without a value takes the one of the host or of .env, as ${NAME} does."""
    folder, out, unread = place.path.parent, {}, []
    host, given = dotenv(folder), svc.get("env_file") or []
    for x in given if isinstance(given, list) else [given]:
        name = expand(str(x.get("path") if isinstance(x, dict) else x), host)
        if (text := _text(_find(name, folder, place.root))) is None:
            unread.append(name)
            continue
        for n in NAMES:
            for m in re.finditer(rf"(?m)^[ \t]*(?:export[ \t]+)?{n}[ \t]*(?:$|[=:]([^\n#]*))", text):
                out[n] = f"${{{n}}}" if m[1] is None else m[1].strip().strip("\"'")
    own, raw = environment(svc), svc.get("environment") or {}
    for n in NAMES:
        if n in own:
            out[n] = f"${{{n}}}" if (raw[n] is None if isinstance(raw, dict) else n in raw) else own[n]
    return {n: expand(v, host) for n, v in out.items()}, unread


def _config_maps(name: str, place: Place) -> list[dict]:
    out = []
    for p in sorted(place.path.parent.iterdir()):
        text = _text(_find(p.name, p.parent, place.root)) if p.suffix in YAML else None
        if text and "ConfigMap" in text and name in text:
            try:
                out += [d.get("data") or {} for d in manifests(yaml_docs(text)) if d.get("kind") == "ConfigMap" and (d.get("metadata") or {}).get("name") == name]
            except (yaml.YAMLError, *ODD):
                continue
    return out


def kube_variables(c: dict, place: Place) -> tuple[dict[str, str], list[str]]:
    """The same for a container in Kubernetes: `env` wins over `envFrom`. A ConfigMap is looked for in the folder of the manifest. The values of a Secret are never read."""
    out, unread = {}, []
    for source in c.get("envFrom") or []:
        prefix, ref = str(source.get("prefix") or ""), source.get("configMapRef")
        maps = _config_maps(str(ref.get("name")), place) if ref else []
        if not maps:
            unread.append(f"ConfigMap {ref.get('name')}" if ref else f"Secret {(source.get('secretRef') or {}).get('name')}")
        for n in NAMES:
            values = {str(m[n[len(prefix):]]) for m in maps if n.startswith(prefix) and n[len(prefix):] in m}
            if values:
                out[n] = values.pop() if len(values) == 1 else "$ref"  # maps of the same name for several environments
    own = kube_env(c)
    return out | {n: own[n] for n in NAMES if n in own}, unread


def _entries(d: dict) -> list:
    v = d.get("include") or []
    return v if isinstance(v, list) else [{"include": v}]  # LiteLLM does not start with anything but a list


def included(d: dict, place: Place | None) -> tuple[list[tuple[dict, str, str]], list[str]]:
    """(content, text and name of each file that a LiteLLM configuration includes, also through another one; the entries that could not be read).
    litellm 1.115.1, config_includes.py: an entry is looked for beside the file that names it, then beside the first one."""
    out, missed = [], []
    first = place.path.parent if place else None
    seen, todo = {place.path.resolve()} if place else set(), [(x, first) for x in _entries(d)]
    while todo:
        name, folder = todo.pop(0)
        p = (_find(name, folder, place.root) or _find(name, first, place.root)) if place and isinstance(name, str) else None
        if p in seen:
            continue
        try:
            docs = yaml_docs(text) if (text := _text(p)) is not None else []
        except (yaml.YAMLError, ValueError):
            docs = []
        if not docs:
            missed.append(str(name["include"] if isinstance(name, dict) and "include" in name else name))
            continue
        seen.add(p)
        out.append((docs[0], text, str(p.relative_to(place.root.resolve()))))
        todo += [(x, p.parent) for x in _entries(docs[0])]
    return out, missed


def merged(d: dict, parts: list[dict]) -> dict:
    """One configuration, as LiteLLM puts it together: lists grow, and anything else of a later file replaces the earlier one."""
    for part in parts:
        d = d | {k: [*d[k], *v] if isinstance(v, list) and isinstance(d.get(k), list) else v for k, v in part.items()}
    return d
