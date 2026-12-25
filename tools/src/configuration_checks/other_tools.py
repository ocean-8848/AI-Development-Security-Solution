"""The other tools that this one uses, only through their api.py. They load at the first use, so a tool that is not needed cannot stop this one."""


def development():
    from development_review import api
    return api


def isolation():
    from execution_isolation import api
    return api
