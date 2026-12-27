"""K02 and K03 read the same thing from an MCP definition: which package it starts, from which registry, in which version.

Standard library only: the collector on a computer carries this file with it."""
from __future__ import annotations

import re
import shlex
from urllib.parse import urlsplit

RUNNERS = {"npx": "npm", "bunx": "npm", "pnpx": "npm", "uvx": "pypi", "pipx": "pypi"}
_SUBCOMMANDS = {("npm", "exec"): "npx", ("npm", "x"): "npx", ("pnpm", "dlx"): "npx", ("pnpm", "exec"): "npx", ("yarn", "dlx"): "npx", ("yarn", "exec"): "npx", ("bun", "x"): "npx",
                ("uv", "tool", "run"): "uvx", ("uv", "x"): "uvx"}
# Options that name a package to install, and options that take another value. The value of --python is not a package.
_PACKAGE_OPTIONS = {"npx": {"-p", "--package"}, "uvx": {"--from"}, "pipx": {"--spec"}}
_EXTRA_OPTIONS = {"npx": set(), "uvx": {"--with", "-w"}, "pipx": {"--with"}}
_FILE_OPTIONS = {"--with-editable", "--with-requirements"}  # packages that the command does not name
_SOURCE_OPTIONS = {"--registry", "--index-url", "-i", "--default-index", "--index", "--extra-index-url", "--find-links", "-f"}
_VALUE_OPTIONS = {"npx": {"-c", "--call", "--script-shell", "--include", "--omit", "-C", "--dir", "--cache", "--userconfig", "--globalconfig", "--prefix", "-w", "--workspace", "--loglevel", "--node-options"},
                  "uvx": {"--python", "-p", "--cache-dir", "--config-file", "--env-file", "--directory", "--project", "--color", "--exclude-newer", "--link-mode",
                          "--index-strategy", "--keyring-provider", "--prerelease", "--resolution", "--constraints", "-c", "--overrides", "--build-constraints", "-b",
                          "--allow-insecure-host", "--trusted-host", "--no-build-package", "--no-binary-package", "--no-sources-package", "--no-build-isolation-package", "--exclude-newer-package",
                          "--fork-strategy", "--torch-backend", "--upgrade-package", "-P", "--refresh-package", "--python-platform", "--config-setting", "-C"},
                  "pipx": {"--python", "--pip-args"}}
# Options without a value. After any other option nobody can say whether the next word is its value, which can be a key, or the package
_FLAGS = {"--yes", "--no", "--quiet", "--silent", "--verbose", "--debug", "--offline", "--prefer-offline", "--prefer-online", "--ignore-existing", "--ignore-scripts", "--legacy-peer-deps", "--force", "--bun", "--shell-mode",
          "--isolated", "--refresh", "--reinstall", "--upgrade", "--native-tls", "--system-certs", "--managed-python", "--pre", "--lfs", "--pypackages", "--system-site-packages", "--fetch-missing-python",
          *(f"--no-{x}" for x in ("audit", "bin-links", "binary", "build", "build-isolation", "cache", "color", "config", "env-file", "fund", "index", "install", "managed-python", "optional", "package-lock", "progress",
                                 "python-downloads", "save", "sources", "update-notifier"))}
_SHORT_FLAGS = set("yqsdvnUb")
# Variables that make a runner take packages from another place
_OTHER_SOURCE = re.compile(r"npm_config_(.*:)?registry|(uv|pip)_((default|extra)_)?index(_url)?|uv_find_links|pip_find_links", re.I)
OFFICIAL = {"registry.npmjs.org", "pypi.org", "files.pythonhosted.org"}
# npm: x@1 and x@1.x are ranges, the newest 1.* is installed. PyPI: ==1 is one version
_EXACT = {"npm": re.compile(r"v?\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]+)?"), "pypi": re.compile(r"\d+(\.\d+)*([.+-]?[A-Za-z0-9.+-]+)?")}


def arguments_of(server: dict) -> list[str]:
    a = server.get("args")
    return [str(x) for x in a] if isinstance(a, list) else [str(a)] if a else []


def program_name(token: str) -> str:
    """npx for npx, /usr/bin/npx and npx.cmd."""
    return re.sub(r"\.(cmd|exe|bat|ps1)$", "", token.replace("\\", "/").rsplit("/", 1)[-1].lower())


def host_of(url: str) -> str:
    try:
        return (urlsplit(url.strip()).hostname or "").rstrip(".").lower()
    except ValueError:
        return ""


def _launches(server: dict, depth: int = 0) -> list[tuple[str, list[str]]]:
    """(runner, its arguments) for each package runner in the start command, also behind env, cmd /c, sudo or a shell."""
    line = [str(server.get("command") or ""), *arguments_of(server)]
    if re.search(r"\s", line[0]):
        try:
            line = shlex.split(line[0]) + line[1:]
        except ValueError:
            pass
    out = []
    for i, t in enumerate(line):
        prog = program_name(t)
        for sub, runner in _SUBCOMMANDS.items():
            if prog == sub[0] and tuple(line[i + 1:i + len(sub)]) == sub[1:]:
                return [*out, (runner, line[i + len(sub):])]
        if prog in RUNNERS:
            return [*out, ("npx" if RUNNERS[prog] == "npm" else prog, line[i + 1:])]
        if depth < 5 and i and re.search(r"\s", t) and re.search(r"\b(npx|bunx|pnpx|uvx|pipx|dlx|exec|uv|bun)\b", t):  # sh -c "npx -y x"
            for part in re.split(r"&&|\|\||[;|&\n]", t):
                try:
                    if words := shlex.split(part):
                        out += _launches({"command": words[0], "args": words[1:]}, depth + 1)
                except ValueError:
                    continue
    return out


def _named(runner: str, args: list[str]) -> tuple[list[str], list[str]]:
    """(packages, sources) in the arguments of one runner. The first package is the one whose program starts. "": there is one, and nobody can say which."""
    main, extra, sources, i, first = [], [], [], 0, None
    known = _PACKAGE_OPTIONS[runner] | _EXTRA_OPTIONS[runner] | _SOURCE_OPTIONS | _VALUE_OPTIONS[runner] | (_FILE_OPTIONS if runner == "uvx" else set())
    while i < len(args):
        key, eq, val = args[i].partition("=") if args[i].startswith("--") else (args[i], "", "")
        if not key.startswith("--") and len(key) > 2 and key[:2] in known:  # -ppackage
            key, eq, val = key[:2], "=", key[2:]
        if key in known:
            if not eq:
                i += 1
                val = args[i] if i < len(args) else ""
            if key in _PACKAGE_OPTIONS[runner]:
                main.append(val)
            elif key in _EXTRA_OPTIONS[runner]:
                extra += [v for v in val.split(",") if v]
            elif key in _FILE_OPTIONS:
                extra.append("")
            elif key in _SOURCE_OPTIONS:
                sources.append(val)
        elif key != "--" and not key.startswith("-"):
            first = args[i]
            break
        elif not (eq or key == "--" or key in _FLAGS or not key.startswith("--") and set(key[1:]) <= _SHORT_FLAGS):
            return [*main, "", *extra], sources
        i += 1
    return (main or [first or ""]) + extra, sources


def packages_of(server: dict) -> tuple[list[tuple[str, str, str | None]], list[str]]:
    """(packages, sources): every package the start command installs, the main one first, and every registry it names. A package without a name: there is one, and nobody can say which."""
    packages, sources = [], []
    for runner, args in _launches(server):
        eco = "npm" if runner == "npx" else "pypi"
        specs, more = _named(runner, args[1:] if runner == "pipx" and args[:1] == ["run"] else args)
        packages += [(eco, *split_spec(eco, s)) for s in specs]
        sources += more
    env = server.get("env")
    sources += [str(v) for k, v in env.items() if _OTHER_SOURCE.fullmatch(str(k))] if isinstance(env, dict) else []
    return packages, sources


def package_of(server: dict) -> tuple[str, str, str | None] | None:
    """Return (ecosystem, name, exact version or None) when the server starts through a package runner."""
    return next(iter(packages_of(server)[0]), None)


def exact(eco: str, version: str) -> bool:
    return bool(_EXACT.get(eco, _EXACT["pypi"]).fullmatch(version))


def split_spec(eco: str, spec: str) -> tuple[str, str | None]:
    """(name, exact version or None) of `name@1.2.3`, `@scope/name@1.2.3` or `name==1.2.3`. In `other@npm:name` the last one is installed. A range or a tag such as latest is not a version."""
    m = re.fullmatch(r"(?:(?:@?[^@\s]+@)?npm:)?(@?[^@\s]+)(?:@(.+))?" if eco == "npm" else r"([A-Za-z0-9._-]+)(?:\[[^\]]*\])?(?:(?:==|@)(.+))?", spec)
    name, version = (m[1], m[2]) if m else (spec, None)
    return name, version if version and exact(eco, version) else None


def published(name: str) -> bool:
    """Whether this can be a name in a registry. A runner also takes an address or a path, and an address can have a token in it: do not use that as a name."""
    return bool(re.fullmatch(r"(@[\w.-]+/)?[\w.-]+", name))


def package_name(eco: str, name: str) -> str:
    """One spelling of one package. PyPI treats upper case, `_`, `.` and `-` as the same name (PEP 503). npm has lower case names, with a scope or without; a few old ones have capitals. They get
    the lower case key too: then a refusal counts for both spellings, and a good result belongs to a digest anyway. To download one, use the name as it was written."""
    return f"{eco}:{re.sub(r'[-_.]+', '-', name).lower() if eco == 'pypi' else name.lower() if eco == 'npm' else name}"
