"""K07 shared MCP gateway: company login, tools by role, a token per call, no business token on the laptop."""
import pytest

from tool_gateway import shared_mcp_gateway
from tool_testing.places import TOOLS

EXAMPLE = TOOLS / "examples/shared-mcp-gateway.yaml"


@pytest.mark.parametrize("change,error", [
    ({"tools": {"analytics.drop": {"server": "analytics", "risk": "R2"}}}, "只读"),
    ({"tools": {"jira.delete": {"server": "jira", "risk": "R3"}}}, "令牌交换"),
    ({"tools": {"release.x": {"server": "release", "risk": "R0"}}}, "scope"),
    ({"servers": {"jira": {"url": "https://j", "auth": "personal", "token": "jira-pat"}}}, "{user}"),
    ({"servers": {"jira": {"url": "http://jira.corp", "auth": "personal", "token": "p/{user}"}}}, "https"),
])
def test_catalog_refuses_unsafe_designs(tmp_path, change, error):
    import yaml
    raw = yaml.safe_load(EXAMPLE.read_text("utf-8"))
    for k, v in change.items():
        raw[k] = {**raw[k], **v}
    (tmp_path / "c.yaml").write_text(yaml.safe_dump(raw, allow_unicode=True), "utf-8")
    with pytest.raises(shared_mcp_gateway.HubError, match=error.replace("{", r"\{").replace("}", r"\}")):
        shared_mcp_gateway.Catalog.load(tmp_path / "c.yaml")


def test_a_catalog_can_name_hosts_whose_pictures_stay(tmp_path):
    (tmp_path / "c.yaml").write_text("servers: {}\ntools: {}\nresource_hosts: [example.com]\n")
    assert shared_mcp_gateway.Catalog.load(tmp_path / "c.yaml").resource_hosts == ["example.com"]
