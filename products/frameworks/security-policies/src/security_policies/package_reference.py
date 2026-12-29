"""K02 and K03 read the same thing from an MCP definition: which package it starts, from which registry, in which version.

Standard library only: the collector on a computer carries this file with it."""
from __future__ import annotations

import re
import shlex
from typing import Iterable, Iterator
from urllib.parse import urlsplit

RUNNERS = {"npx": "npm", "bunx": "npm", "pnpx": "npm", "uvx": "pypi", "pipx": "pypi"}
_SUBCOMMANDS = {("npm", "exec"): "npx", ("npm", "x"): "npx", ("pnpm", "dlx"): "npx", ("pnpm", "exec"): "npx", ("yarn", "dlx"): "npx", ("yarn", "exec"): "npx", ("bun", "x"): "npx",
                ("uv", "tool", "run"): "uvx", ("uv", "x"): "uvx"}
# Options that name a package to install, and options that take another value. The value of --python is not a package.
_PACKAGE_OPTIONS = {"npx": {"-p", "--package"}, "uvx": {"--from"}, "pipx": {"--spec"}}
_EXTRA_OPTIONS = {"npx": set(), "uvx": {"--with", "-w"}, "pipx": {"--with"}}
_FILE_OPTIONS = {"--with-editable", "--with-requirements"}  # packages that the command does not name
_SOURCE_OPTIONS = {"--registry", "--index-url", "-i", "--default-index", "--index", "--extra-index-url", "--find-links", "-f"}
_VALUE_OPTIONS = {"npx": {"-c", "--call", "--script-shell", "--include", "--omit", "-C", "--dir", "--cache", "--userconfig", "--globalconfig", "--prefix", "-w", "--workspace", "--loglevel", "--node-options",
                          "--reporter", "--allow-build", "--filter", "--shell", "--node-arg", "--npm", "-L", "-m",
                          *(f"--{x}" for x in ("_auth access allow-directory allow-file allow-git allow-remote allow-scripts also audit-level auth-type before ca cache-max cache-min cafile cert cidr cpu depth diff diff-dst-prefix diff-src-prefix diff-unified editor expect-result-count expires fetch-retries "
                                               "fetch-retry-factor fetch-retry-maxtimeout fetch-retry-mintimeout fetch-timeout git heading https-proxy init-author-email init-author-name init-author-url init-license init-module init-type init-version install-strategy key libc local-address location lockfile-version logs-dir "
                                               "logs-max maxsockets message min-release-age min-release-age-exclude name node-gyp noproxy only orgs orgs-permission os otp pack-destination packages packages-and-scopes-permission password preid provenance-file proxy replace-registry-host save-prefix sbom-format sbom-type scope scopes searchexclude searchlimit searchopts searchstaleness tag tag-version-prefix token-description umask user-agent viewer which").split())},
                  "uvx": {"--python", "-p", "--cache-dir", "--config-file", "--env-file", "--directory", "--project", "--color", "--exclude-newer", "--link-mode",
                          "--index-strategy", "--keyring-provider", "--prerelease", "--resolution", "--constraints", "-c", "--overrides", "--build-constraints", "-b",
                          "--allow-insecure-host", "--trusted-host", "--no-build-package", "--no-binary-package", "--no-sources-package", "--no-build-isolation-package", "--exclude-newer-package",
                          "--fork-strategy", "--torch-backend", "--upgrade-package", "-P", "--refresh-package", "--python-platform", "--config-setting", "-C",
                          "--config-settings", "--config-setting-package", "--config-settings-package", "--constraint", "--override", "--build-constraint", "--reinstall-package", "--python-preference", "--preview-features",
                          "--preview-feature", "--tls-ca-store", "--variants-target", "--upgrade-group", "--generate-shell-completion"},
                  "pipx": {"--python", "--pip-args"}}
# Options without a value, from `uvx --help` with the hidden ones, the definitions of npm, and pnpm, bunx and pipx. After any other option nobody can say whether the next word is its value, which can be a key, or the package
_FLAGS = {"--yes", "--no", "--quiet", "--silent", "--verbose", "--debug", "--offline", "--prefer-offline", "--prefer-online", "--ignore-existing", "--ignore-scripts", "--legacy-peer-deps", "--force", "--bun", "--shell-mode",
          "--isolated", "--refresh", "--reinstall", "--upgrade", "--native-tls", "--system-certs", "--managed-python", "--pre", "--lfs", "--pypackages", "--system-site-packages", "--fetch-missing-python",
          "--compile-bytecode", "--preview", "--verify-hashes", "--require-build-hashes", "--allow-python-downloads", "--show-settings", "--show-resolution", "--installer-metadata", "--no-cache-dir", "--ignore-engines", "--ignore-workspace",
          "--ignore-pnpmfile", "--recursive", "--stream", "--parallel", "--aggregate-output", "--use-stderr", "--revision", "--path", "--always-spawn", "--shell-auto-fallback", "--help", "--desc", "--local", "--porcelain", "--readonly",
          *(f"--{x}" for x in ("all allow-same-version allow-scripts-pending allow-scripts-pin audit bin-links bypass-2fa commit-hooks dangerously-allow-all-scripts description dev diff-ignore-all-space diff-name-only diff-no-prefix diff-text dry-run engine-strict expect-results foreground-scripts format-package-lock fund git-tag-version global global-style "
                               "if-present include-attestations include-staged include-workspace-root init-private install-links json legacy-bundling link long omit-lockfile-registry-resolved optional package-lock package-lock-only packages-all parseable prefer-dedupe production progress provenance read-only rebuild-bundle save "
                               "save-bundle save-dev save-exact save-optional save-peer save-prod shrinkwrap sign-git-commit sign-git-tag strict-allow-scripts strict-peer-deps strict-ssl timing unicode update-notifier usage version versions workspaces "
                               "workspaces-update").split()),
          *(f"--no-{x}" for x in ("audit", "bin-links", "binary", "build", "build-isolation", "cache", "color", "config", "env-file", "fund", "index", "install", "managed-python", "optional", "package-lock", "progress",
                                 "python-downloads", "save", "sources", "update-notifier"))}
_SHORT_FLAGS = set("yqsdvnUbaghlSBDEOV")
# After an option that is not in these lists a word is named only when it reads like a package: the report of a computer must not carry a key
_CAN_BE_SECRET = re.compile(r"\A-[tku]\Z|token|key|auth|pass|pwd|secret|cred|header|cookie|bearer|login|user|otp", re.I)
# Each word matches in one way only: with two, a long name from a file of somebody else takes 2^n steps
_PLAIN = r"(?:(?:[A-Z][a-z]{1,20}|[a-z]{1,21})\d{0,2}|[a-z]{1,3}\d{1,2}[a-z]{1,3}|\d{1,2})"
_LIKE_A_NAME = re.compile(rf"(?=.*[a-z])(@[\w.-]+/[\w.-]+|{_PLAIN}([._-]{_PLAIN})*)")
# Variables that make a runner take packages from another place
_OTHER_SOURCE = re.compile(r"npm_config_(.*:)?registry|(uv|pip)_((default|extra)_)?index(_url)?|uv_find_links|pip_find_links", re.I)
OFFICIAL = {"registry.npmjs.org", "pypi.org", "files.pythonhosted.org"}
# npm: x@1 and x@1.x are ranges, the newest 1.* is installed. PyPI: ==1 is one version
_EXACT = {"npm": re.compile(r"v?\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]+)?"), "pypi": re.compile(r"\d[A-Za-z0-9.+-]*")}

# The time to compare the candidates of a start command grows with the square of their number, and somebody else can write the file. Real start commands have some dozens of arguments,
# and a real file has some hundreds of servers. What is over a limit is not read, and a person has to look
MAX_ARGUMENTS = 256  # of one start command, and also the packages that it names
MAX_IN_FILE = 50_000  # arguments and packages of all start commands of one file
Packages = tuple[list[tuple[str, str, str | None]], list[str], list[tuple[str, str, str | None]]]
UNREAD: Packages = ([("", "", None)], [], [("", "", None)])  # there can be a package, and nobody can say which


class _TooLong(ValueError):
    pass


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
                rest = line[i + len(sub):]
                return [*out, (runner, ["--shell-mode" if x == "-c" else x for x in rest] if prog == "pnpm" else rest)]  # -c is --call for npm only
        if prog in RUNNERS:
            return [*out, ("npx" if RUNNERS[prog] == "npm" else prog, ["--shell-mode" if x == "-c" and prog == "pnpx" else x for x in line[i + 1:]])]
        if depth < 5 and i and re.search(r"\s", t) and re.search(r"\b(npx|bunx|pnpx|uvx|pipx|dlx|exec|uv|bun)\b", t):  # sh -c "npx -y x"
            for part in re.split(r"&&|\|\||[;|&\n]", t):
                try:
                    if words := shlex.split(part):
                        out += _launches({"command": words[0], "args": words[1:]}, depth + 1)
                except ValueError:
                    continue
    return out


def _flag(key: str) -> bool:
    return key in _FLAGS or key.startswith("--no-") and f"--{key[5:]}" in _FLAGS or not key.startswith("--") and set(key[1:]) <= _SHORT_FLAGS


def _candidate(eco: str, spec: str, option: str) -> str:
    """The word when it can be named, else "". `option`: the unknown one before the first such word. Without it the word needs an exact version."""
    name, version = split_spec(eco, spec)
    return spec if published(name) and (version or option and not _CAN_BE_SECRET.search(option) and _LIKE_A_NAME.fullmatch(name)) else ""


def _argument(eco: str, spec: str, option: str) -> str:
    """The same for a word that can be an argument of the program, such as a password after `option`. Admin@123 is a common form of a password, so for PyPI only == is a version here."""
    return "" if _CAN_BE_SECRET.search(option) or eco == "pypi" and "==" not in spec else _candidate(eco, spec, "")


def _named(runner: str, args: list[str]) -> tuple[list[str], list[str], list[str]]:
    """(packages, sources, candidates) in the arguments of one runner. The first package is the one whose program starts. "": there is one, and nobody can say which.
    The candidates are among the packages: a word after an option that is not in the lists, and what stands behind it."""
    main, extra, sources, i, first = [], [], [], 0, None
    words, sure = [], None  # (unknown option, the word after it), and how much was found before the first one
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
        elif not (eq or key == "--" or _flag(key)) and i + 1 < len(args) and not args[i + 1].startswith("-"):  # an option has no option as its value
            sure = sure or (len(main), len(extra), len(sources))
            words.append((key, args[i + 1]))
            i += 1
        i += 1
    if len(main) + len(extra) > MAX_ARGUMENTS:  # one argument of --with can name many
        raise _TooLong
    if sure is None:
        return (main or [first or ""]) + extra, sources, []
    eco, (m, e, s) = "npm" if runner == "npx" else "pypi", sure
    later = [_argument(eco, w, o) for o, w in words[1:]] + [_candidate(eco, w, "") for w in main[m:] + extra[e:]] + ([_argument(eco, first, "")] if first and not main else [])
    option, word = words[0]
    if m:  # the package is known, so this word is none
        named = [_argument(eco, word, option), *later]
    elif later and _CAN_BE_SECRET.search(option):  # what has the form of a password is not named, but name==1.0 is a package
        named = [_argument(eco, word, ""), *later]
    else:
        named = [_candidate(eco, word, option), *later]
    if not m and not later:  # the only word: when it is a value, nothing starts
        return named + extra, sources[:s], []
    perhaps = [x for x in dict.fromkeys(named) if x and x not in main[:m] + extra[:e]] + [""] * ("" in named)
    return main[:m] + perhaps + extra[:e], sources, perhaps


def _read(server: dict) -> tuple[Packages, int]:
    """(what packages_of() returns, how much of MAX_IN_FILE it takes). One that is too long takes no more than one that is just short enough, so the servers after it are still read."""
    unread = UNREAD, MAX_ARGUMENTS
    if (size := len(arguments_of(server))) > MAX_ARGUMENTS:
        return unread
    launches = _launches(server)
    if (words := sum(len(args) for _, args in launches)) > MAX_ARGUMENTS:  # a command for a shell is one argument with many words
        return unread
    packages, sources, candidates = [], [], []
    for runner, args in launches:
        eco = "npm" if runner == "npx" else "pypi"
        try:
            specs, more, perhaps = _named(runner, args[1:] if runner == "pipx" and args[:1] == ["run"] else args)
        except _TooLong:
            return unread
        packages += [(eco, *split_spec(eco, s)) for s in specs]
        candidates += [(eco, *split_spec(eco, s)) for s in perhaps]
        sources += more
        if len(packages) > MAX_ARGUMENTS:
            return unread
    env = server.get("env")
    sources += [str(v) for k, v in env.items() if _OTHER_SOURCE.fullmatch(str(k))] if isinstance(env, dict) else []
    return (packages, sources, candidates), 1 + size + words + len(packages)


def packages_of(server: dict) -> Packages:
    """(packages, sources, candidates): every package the start command installs, the main one first, and every registry it names. A package without a name: there is one, and nobody can say which.
    The candidates are the packages of which nobody can say whether they are installed: a person has to look. UNREAD when the command is too long."""
    return _read(server)[0]


def packages_in_file(servers: Iterable[dict]) -> Iterator[Packages]:
    """packages_of() for each server of one file. After MAX_IN_FILE the servers that start a program are UNREAD."""
    left = MAX_IN_FILE
    for server in servers:
        if left <= 0 and (server.get("command") or server.get("args")):  # a runner can also stand first in the arguments
            yield UNREAD
            continue
        found, size = _read(server)
        left -= size
        yield found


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
