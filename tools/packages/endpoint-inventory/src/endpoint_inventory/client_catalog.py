"""K02 names of AI clients, and the files in a home directory that show that one was used."""
from security_policies.client_settings import CLIENTS

LOCAL_MARKERS = {c.name: list(c.markers) for c in CLIENTS}
MCP_READ = {c.name.replace(" ", "-") for c in CLIENTS if c.user}  # the collector reads the MCP servers of these
