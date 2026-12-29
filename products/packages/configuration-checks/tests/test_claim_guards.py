"""Guards for controls that a product page lists under 完全做到的控制. Each test breaks when one requirement of the control is taken out of the code.

tests/claims.json says which tests guard which control. handbook/site/checks/check.mjs compares it with the product pages."""
import pytest

from configuration_checks.agent_runtime import environment_probe, runtime_assessment


def _reach(tmp_path, monkeypatch, open_hosts, network=True):
    monkeypatch.setattr(environment_probe, "reachable", lambda host, port, timeout=1.5: host in open_hosts)
    r = environment_probe.probe(network, env={}, home=str(tmp_path / "h"), root=str(tmp_path / "r"))
    return {x.rule for x in runtime_assessment.judge({**r, "uid": 1000}, "x")}


# ---------- K31 ----------

def test_cld15_the_probe_measures_where_the_environment_can_connect_to(tmp_path, monkeypatch):
    assert _reach(tmp_path, monkeypatch, ()) == set()
    assert _reach(tmp_path, monkeypatch, ("1.1.1.1",)) == {"E012"}
    assert _reach(tmp_path, monkeypatch, ("169.254.169.254",)) == _reach(tmp_path, monkeypatch, ("100.100.100.200",)) == {"E011"}
    assert _reach(tmp_path, monkeypatch, ("1.1.1.1",), network=False) == {"E013"}  # not measured is said, and is not "no connection"


@pytest.mark.parametrize("file,rule", [("r/var/run/docker.sock", "E001"), ("r/var/run/secrets/kubernetes.io/serviceaccount/token", "E005"),
                                       ("h/.ssh/id_rsa", "E002"), ("h/.claude/settings.json", "E009")])
def test_cld15_the_probe_finds_credentials_and_ways_to_the_host(tmp_path, monkeypatch, file, rule):
    (tmp_path / file).parent.mkdir(parents=True)
    (tmp_path / file).write_text("x")
    assert _reach(tmp_path, monkeypatch, ()) == {rule}
