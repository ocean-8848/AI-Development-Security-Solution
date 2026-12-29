"""The other tools that this one uses, only through what they offer for it. They load at the first use. Under `optional`, the tool may be missing: then the command that needs it says so.
pyproject.toml of this tool says for each one what it is needed for."""


def assets():
    from ai_asset_registry import api
    return api


def protection():
    from content_protection import api
    return api


def vault():
    from credential_management import api
    return api


def identities():
    from nonhuman_identity import api
    return api
