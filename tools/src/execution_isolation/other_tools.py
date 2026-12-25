"""The other tools that this one uses, only through their api.py. They load at the first use, so a tool that is not needed cannot stop this one."""


def tool_gateway():
    from tool_gateway import api
    return api
