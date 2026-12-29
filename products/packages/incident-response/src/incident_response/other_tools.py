"""The other tools that this one uses, only through what they offer for it. They load at the first use. Under `optional`, the tool may be missing: then the command that needs it says so.
pyproject.toml of this tool says for each one what it is needed for."""
from inspection_runtime.tool_links import optional


def assets():
    with optional("ai-asset-registry"):
        from ai_asset_registry import api
    return api


def components():
    with optional("component-trust"):
        from component_trust import api
    return api


def protection():
    with optional("content-protection"):
        from content_protection import api
    return api


def vault():
    with optional("credential-management"):
        from credential_management import api
    return api


def model_gateway():
    with optional("model-gateway"):
        from model_gateway import api
    return api


def identities():
    with optional("nonhuman-identity"):
        from nonhuman_identity import api
    return api
