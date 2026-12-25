import pytest

from model_gateway import model_routing
from security_policies import tool_call_policy
from security_policies.content_inspection import check


@pytest.mark.parametrize("load", [tool_call_policy.Policy.load, model_routing.Config.load])
def test_old_allowlist_keys_keep_their_meaning(load, tmp_path):
    old = "egress_allowlist" if load == tool_call_policy.Policy.load else "allow_hosts"
    base = "agent: a\nservers: {}\n" if load == tool_call_policy.Policy.load else "models: {m: [{id: x-2025-01-01, base_url: 'http://127.0.0.1:1/v1'}]}\ncallers: {}\n"

    def kept(line, url):
        (tmp_path / "p.yaml").write_text(base + line)
        return check(f"![a]({url})", "output", load(tmp_path / "p.yaml").resource_hosts).action == "allow"
    sub, top = "https://cdn.example.com/x", "https://example.com/x"
    assert kept(f"{old}: [example.com]", top) and kept(f"{old}: [example.com]", sub)
    assert not kept(f"{old}: ['*.example.com']", sub)  # it never matched, so an upgrade must not open it
    assert kept("resource_hosts: [example.com]", top) and not kept("resource_hosts: [example.com]", sub)
    assert kept("resource_hosts: ['*.example.com']", sub) and not kept("resource_hosts: ['*.example.com']", top)
    with pytest.raises(ValueError):
        kept(f"{old}: [a.example]\nresource_hosts: [a.example]", top)
