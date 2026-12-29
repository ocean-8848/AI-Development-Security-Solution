"""The other tools that this one uses, only through what they offer for it. They load at the first use. Under `optional`, the tool may be missing: then the command that needs it says so.
pyproject.toml of this tool says for each one what it is needed for."""
from inspection_runtime.tool_links import optional


def assets():
    with optional("ai-asset-registry"):
        from ai_asset_registry import api
    return api


def protection():
    with optional("content-protection"):
        from content_protection import api
    return api
