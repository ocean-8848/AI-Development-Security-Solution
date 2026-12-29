"""The other tools that this one uses, only through what they offer for it. They load at the first use. Under `optional`, the tool may be missing: then the command that needs it says so.
pyproject.toml of this tool says for each one what it is needed for."""
from inspection_runtime.tool_links import optional


def vault():
    with optional("credential-management"):
        from credential_management import api
    return api


def identities():
    with optional("nonhuman-identity"):
        from nonhuman_identity import api
    return api
