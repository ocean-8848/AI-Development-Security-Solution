"""The other tools that this one uses, only through their api.py. They load at the first use, so a tool that is not needed cannot stop this one."""


def assets():
    from ai_asset_registry import api
    return api


def components():
    from component_trust import api
    return api


def protection():
    from content_protection import api
    return api


def vault():
    from credential_management import api
    return api


def model_gateway():
    from model_gateway import api
    return api


def identities():
    from nonhuman_identity import api
    return api


def people():
    from reviewer_directory import api
    return api


def tool_gateway():
    from tool_gateway import api
    return api
