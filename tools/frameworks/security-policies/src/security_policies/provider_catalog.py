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


def provider_key(value: str) -> str | None:
    """The name of the provider key format the value has, or None. A company gateway token must not look like a provider key."""
    return next((n for n, p in SECRETS if n in PROVIDER_SECRETS and p.search(value or "")), None)


def assignments(text: str) -> dict[str, str]:
    """The variables that a start-up file of a shell sets."""
    return dict(_ASSIGN.findall(text))
