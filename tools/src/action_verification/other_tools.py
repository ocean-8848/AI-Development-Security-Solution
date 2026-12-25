"""The other tools that this one uses, only through their api.py. They load at the first use, so a tool that is not needed cannot stop this one."""


def identities():
    from nonhuman_identity import api
    return api


def people():
    from reviewer_directory import api
    return api
