import pytest

from model_gateway import model_routing
from security_policies import tool_call_policy
from security_policies.content_inspection import check


@pytest.mark.parametrize("load", [tool_call_policy.Policy.load, model_routing.Config.load])
def test_resource_hosts_is_the_only_key_for_hosts(load, tmp_path):
    other = "egress_allowlist" if load == tool_call_policy.Policy.load else "allow_hosts"
    base = "agent: a\nservers: {}\n" if load == tool_call_policy.Policy.load else "models: {m: [{id: x-2025-01-01, base_url: 'http://127.0.0.1:1/v1'}]}\ncallers: {}\n"

    def kept(line, url):
        (tmp_path / "p.yaml").write_text(base + line)
        return check(f"![a]({url})", "output", load(tmp_path / "p.yaml").resource_hosts).action == "allow"
    sub, top = "https://cdn.example.com/x", "https://example.com/x"
    assert kept("resource_hosts: [example.com]", top) and not kept("resource_hosts: [example.com]", sub)
    assert kept("resource_hosts: ['*.example.com']", sub) and not kept("resource_hosts: ['*.example.com']", top)
    with pytest.raises((ValueError, tool_call_policy.PolicyError), match=f"未知.*{other}.*可以写的字段.*resource_hosts"):  # not ignored: the hosts would be blocked without a reason
        kept(f"{other}: [example.com]", top)
