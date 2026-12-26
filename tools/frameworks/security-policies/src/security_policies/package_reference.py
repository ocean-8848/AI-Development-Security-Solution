"""K02 and K03 read the same thing from an MCP definition: which package it starts, from which registry, in which version.

Standard library only: the collector on a computer carries this file with it."""
from __future__ import annotations

import re
from pathlib import Path

RUNNERS = {"npx": "npm", "bunx": "npm", "pnpx": "npm", "uvx": "pypi", "pipx": "pypi"}
EXACT = re.compile(r"\d+(\.\d+)*([.+-]?[A-Za-z0-9.+-]+)?")


def package_of(server: dict) -> tuple[str, str, str | None] | None:
    """Return (ecosystem, name, exact version or None) when the server starts through a package runner."""
    runner = Path(str(server.get("command", ""))).name
    args = [str(a) for a in server.get("args") or []]
    if runner in ("pnpm", "yarn", "npm") and args and args[0] in ("dlx", "exec"):
        runner, args = "npx", args[1:]
    eco = RUNNERS.get(runner)
    if not eco:
        return None
    if runner == "pipx" and args[:1] == ["run"]:
        args = args[1:]
    spec, take = None, False
    for a in args:
        if take:
            spec = a
            break
        if a in ("-p", "--package", "--from", "--spec"):
            take = True
        elif a.startswith(("--package=", "--from=", "--spec=")):
            spec = a.split("=", 1)[1]
            break
        elif not a.startswith("-"):
            spec = a
            break
    if not spec:
        return None
    return (eco, *split_spec(eco, spec))


def split_spec(eco: str, spec: str) -> tuple[str, str | None]:
    """(name, exact version or None) of `name@1.2.3`, `@scope/name@1.2.3` or `name==1.2.3`. A range or a tag such as latest is not a version."""
    m = re.fullmatch(r"(@?[^@\s]+)(?:@(.+))?" if eco == "npm" else r"([A-Za-z0-9._-]+)(?:\[[^\]]*\])?(?:(?:==|@)(.+))?", spec)
    name, version = (m[1], m[2]) if m else (spec, None)
    return name, version if version and EXACT.fullmatch(version) else None


def published(name: str) -> bool:
    """Whether this can be a name in a registry. A runner also takes an address or a path, and an address can have a token in it: do not use that as a name."""
    return bool(re.fullmatch(r"(@[\w.-]+/)?[\w.-]+", name))


def package_name(eco: str, name: str) -> str:
    """One spelling of one package. PyPI treats upper case, `_`, `.` and `-` as the same name (PEP 503). npm has lower case names, with a scope or without; a few old ones have capitals. They get
    the lower case key too: then a refusal counts for both spellings, and a good result belongs to a digest anyway. To download one, use the name as it was written."""
    return f"{eco}:{re.sub(r'[-_.]+', '-', name).lower() if eco == 'pypi' else name.lower() if eco == 'npm' else name}"
