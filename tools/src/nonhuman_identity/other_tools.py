"""The other tools that this one uses, only through their api.py. They load at the first use, so a tool that is not needed cannot stop this one."""


def verification():
    from action_verification import api
    return api


def assets():
    from ai_asset_registry import api
    return api


def vault():
    from credential_management import api
    return api


def decisions():
    from decision_review import api
    return api


def incidents():
    from incident_response import api
    return api


def people():
    from reviewer_directory import api
    return api
