"""The other tools that this one uses, only through their api.py. They load at the first use, so a tool that is not needed cannot stop this one."""


def assets():
    from ai_asset_registry import api
    return api


def components():
    from component_trust import api
    return api


def dashboard():
    from security_dashboard import api
    return api
