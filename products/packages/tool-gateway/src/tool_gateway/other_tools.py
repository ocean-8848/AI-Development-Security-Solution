"""The other tools that this one uses, only through what they offer for it. They load at the first use. Under `optional`, the tool may be missing: then the command that needs it says so.
pyproject.toml of this tool says for each one what it is needed for."""
from inspection_runtime.tool_links import optional


def components():
    from component_trust import api
    return api


def vault():
    from credential_management import api
    return api


def identities():
    with optional("nonhuman-identity"):
        from nonhuman_identity import api
    return api


def company_login():
    """Login with the identity provider of the company, or None when nonhuman-identity or this part of it is not there: then nobody can log in that way."""
    try:
        from nonhuman_identity import company_login_api
    except ImportError as e:
        if e.name != "nonhuman_identity":  # an error inside the tool stays what it is
            raise
        return None
    return company_login_api
