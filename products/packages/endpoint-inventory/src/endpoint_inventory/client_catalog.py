"""K02 names of AI clients, and the files in a home directory that show that one was used."""
from security_policies.client_settings import CLIENTS

LOCAL_MARKERS = {c.name: list(c.markers) for c in CLIENTS}
# The files in a home directory in which client_settings.servers() finds MCP servers. The file of Continue is read for its model address only, and Aider has no MCP servers
MCP_FILES = {c.name: [p for p in c.user if not p.endswith(".env")] for c in CLIENTS if c.user and c.name not in ("Continue", "Aider")}
