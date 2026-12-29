"""One state directory, several components and several reasons: what one of them writes must not undo or change what another one relies on."""
import pytest

from inspection_runtime.state_store import Audit
from security_policies import tool_call_policy
from tool_gateway import call_gateway, shared_mcp_gateway
from tool_testing.places import TOOLS
from tool_testing.people import somebody

EXAMPLE = TOOLS / "examples/shared-mcp-gateway.yaml"
events = lambda name: [e for e in Audit().read() if e["event"] == name]


# ---------- a question changes nothing ----------

def test_asking_about_an_agent_that_runs_changes_nothing(person):
    e = call_gateway.Engine(tool_call_policy.Policy("a", {}, {"x": tool_call_policy.ToolPolicy("R3")}))
    rid = e.decide("x", {}).approval
    code, out = person("tool-gateway", "policy", "stop-status", "a")
    assert code == 1 and "没有对它生效的停止命令" in out and not events("kill_effect")
    assert [p[0] for p in e.state.pending()] == [rid] and e.state.resolve(rid, True, somebody())
    assert e.decide("x", {}).action == "allow_log"


# ---------- the level of this call decides which credential is enough ----------

@pytest.mark.parametrize("server,tool", [("jira", {"risk": "R2", "external": False, "change": "none"}), ("analytics", {"risk": "R1", "external": False, "writes": True})])
def test_a_catalog_with_an_undeclared_fact_is_judged_by_the_level_it_leads_to(tmp_path, server, tool):
    import yaml
    raw = yaml.safe_load((TOOLS / "examples/shared-mcp-gateway.yaml").read_text("utf-8"))
    raw["tools"][f"{server}.x"] = {"server": server, **tool}
    (tmp_path / "c.yaml").write_text(yaml.safe_dump(raw, allow_unicode=True), "utf-8")
    with pytest.raises(shared_mcp_gateway.HubError):
        shared_mcp_gateway.Catalog.load(tmp_path / "c.yaml")
