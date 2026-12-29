"""K02 and K30 share one list of model providers: the variables that hold an address or a key, the API hosts, and the places in which people set them.

Standard library only: the collector on a computer carries this file with it."""
from __future__ import annotations

import re

from .redaction import SECRETS

BASE_VARS = {"OPENAI_BASE_URL", "OPENAI_API_BASE", "ANTHROPIC_BASE_URL", "GOOGLE_GEMINI_BASE_URL", "AZURE_OPENAI_ENDPOINT"}
PROVIDER_HOSTS = ["api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com", "api.deepseek.com",
                  "dashscope.aliyuncs.com", "api.moonshot.cn", "open.bigmodel.cn", "openrouter.ai"]
KEY_VARS = {"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "GEMINI_API_KEY", "GOOGLE_API_KEY", "DEEPSEEK_API_KEY",
            "DASHSCOPE_API_KEY", "MOONSHOT_API_KEY", "ZHIPUAI_API_KEY", "MISTRAL_API_KEY", "GROQ_API_KEY", "XAI_API_KEY",
            "OPENROUTER_API_KEY", "AZURE_OPENAI_API_KEY"}
PROVIDER_SECRETS = {"anthropic_key", "openai_key", "google_api_key", "bedrock_key", "zhipu_key"}
RC_FILES = [".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile", ".zshenv", ".config/fish/config.fish"]
_ASSIGN = re.compile(r"^\s*(?:export\s+|set\s+-gx\s+|set\s+-x\s+)?([A-Z][A-Z0-9_]*)[=\s]\s*[\"']?([^\"'\s#]*)", re.M)


# Files in which other tools keep a credential in readable text: place below the home directory -> (what it is, what a stored one looks like). `value` is only looked at to tell a stored
# credential from a reference such as ${NPM_TOKEN}; nobody may return it. `host`: for which server, where the file says so.
_IN_URL = r"""https?://[^\s@/"']*:(?P<value>[^\s@/"']+)@(?P<host>[\w.-]+)"""
CREDENTIAL_FILES = {place: (name, re.compile(pattern, re.M | re.I)) for places, name, pattern in (
    ((".npmrc",), "npm-token", r"^[ \t]*(?://(?P<host>[\w.-]+)[^\s=]*:)?_(?:authToken|auth|password)[ \t]*=[ \t]*[\"']?(?P<value>[^\s\"']+)"),
    ((".pypirc",), "pypi-password", r"^[ \t]*password[ \t]*[:=][ \t]*(?P<value>\S+)"),
    ((".netrc",), "netrc-password", r"\bpassword\s+(?P<value>\S+)"),
    ((".git-credentials", ".config/git/credentials"), "git-password", _IN_URL),
    ((".gitconfig", ".config/git/config"), "git-config-credential", _IN_URL + r"|^[ \t]*extraheader[ \t]*=.*?authorization:[ \t]*(?:\w+[ \t]+)?(?P<header>\S+)"),
    ((".docker/config.json",), "docker-login", r'"(?:auth|identitytoken)"\s*:\s*"(?P<value>[^"]+)"'),
    ((".aws/credentials",), "aws-secret-key", r"^[ \t]*aws_secret_access_key[ \t]*=[ \t]*(?P<value>\S+)"),
    ((".config/gh/hosts.yml",), "github-token", r"^[ \t]*oauth_token:[ \t]*(?P<value>\S+)"),
    ((".cargo/credentials.toml", ".cargo/credentials"), "cargo-token", r"^[ \t]*token[ \t]*=[ \t]*[\"']?(?P<value>[^\s\"']+)"),
    ((".config/pip/pip.conf", ".pip/pip.conf", "Library/Application Support/pip/pip.conf"), "pip-index-password", _IN_URL)) for place in places}
GIT_CONFIG = (".gitconfig", ".config/git/config")
_HELPER = re.compile(r"^[ \t]*helper[ \t]*=[ \t]*[\"']?(!?)[ \t]*([^\s\"']+)", re.M)


def stored_credentials(place: str, text: str) -> set[tuple[str, str]]:
    """(what it is, for which host or "") of the credentials that this file holds, and of the credential helpers of git. Never a value."""
    name, pattern = CREDENTIAL_FILES[place]
    out = set()
    for m in pattern.finditer(text):
        d = m.groupdict()
        if not (d.get("value") or d.get("header") or "$").startswith("$"):
            out.add((name, (d.get("host") or "").lower()))
    if place in GIT_CONFIG:
        for command, helper in _HELPER.findall(text):
            last = helper.rsplit("/", 1)[-1]
            out.add(("git-credential-helper", "" if command or not re.fullmatch(r"[a-z-]{1,40}", last) else last))
    return out


def provider_key(value: str) -> str | None:
    """The name of the provider key format the value has, or None. A company gateway token must not look like a provider key."""
    return next((n for n, p in SECRETS if n in PROVIDER_SECRETS and p.search(value or "")), None)


def assignments(text: str) -> dict[str, str]:
    """The variables that a start-up file of a shell sets."""
    return dict(_ASSIGN.findall(text))
