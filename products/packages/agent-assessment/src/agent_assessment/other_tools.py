"""The other tools that this one uses, only through what they offer for it. They load at the first use. Under `optional`, the tool may be missing: then the command that needs it says so.
pyproject.toml of this tool says for each one what it is needed for."""
from inspection_runtime.tool_links import optional


def components():
    with optional("component-trust"):
        from component_trust import api
    return api


def isolation():
    with optional("execution-isolation"):
        from execution_isolation import api
    return api


def tool_gateway():
    with optional("tool-gateway"):
        from tool_gateway import api
    return api
