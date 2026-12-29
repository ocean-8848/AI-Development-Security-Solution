"""The other tools that this one uses, only through what they offer for it. They load at the first use. Under `optional`, the tool may be missing: then the command that needs it says so.
pyproject.toml of this tool says for each one what it is needed for."""
from inspection_runtime.tool_links import optional


def assets():
    with optional("ai-asset-registry"):
        from ai_asset_registry import api
    return api


def components():
    with optional("component-trust"):
        from component_trust import api
    return api


def vault():
    with optional("credential-management"):
        from credential_management import api
    return api


def decisions():
    with optional("decision-review"):
        from decision_review import api
    return api


def endpoints():
    with optional("endpoint-inventory"):
        from endpoint_inventory import api
    return api


def incidents():
    with optional("incident-response"):
        from incident_response import api
    return api


def identities():
    with optional("nonhuman-identity"):
        from nonhuman_identity import api
    return api


def tool_gateway():
    with optional("tool-gateway"):
        from tool_gateway import api
    return api
