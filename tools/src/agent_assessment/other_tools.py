"""The other tools that this one uses, only through their api.py. They load at the first use, so a tool that is not needed cannot stop this one."""


def components():
    from component_trust import api
    return api


def isolation():
    from execution_isolation import api
    return api


def tool_gateway():
    from tool_gateway import api
    return api
