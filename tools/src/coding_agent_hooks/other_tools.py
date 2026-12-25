"""The other tools that this one uses, only through their api.py. They load at the first use, so a tool that is not needed cannot stop this one."""


def components():
    from component_trust import api
    return api


def development():
    from development_review import api
    return api
