"""More guards for the controls that a product page lists under 完全做到的控制. A guard that only sees the whole function disappear misses the loss of a part:
a field that is asked for and not stored, a rule that holds in one of two places. Every test here failed when one such part was taken out."""
import pytest

from configuration_checks.agent_runtime import runtime_assessment

QUIET = {"sockets": [], "credential_files": [], "env_secrets": [], "ssh_agent": False, "k8s_token": False, "caps": [], "uid": 1000, "container": False, "seccomp": "2",
         "home_writable_startup": [], "listeners": [], "network": {"metadata": False, "internet": False}}


# ---------- K31 ----------

@pytest.mark.parametrize("fact,rule", [
    ({"sockets": ["/run/docker.sock"]}, "E001"), ({"credential_files": [".npmrc"]}, "E002"), ({"env_secrets": ["API_KEY"]}, "E003"), ({"ssh_agent": True}, "E004"), ({"k8s_token": True}, "E005"),
    ({"caps": ["SYS_ADMIN"]}, "E006"), ({"uid": 0}, "E007"), ({"container": True, "seccomp": "0"}, "E008"), ({"home_writable_startup": [".zshrc"]}, "E009"), ({"listeners": [8080]}, "E010"),
    ({"network": {"metadata": True, "internet": False}}, "E011"), ({"network": {"metadata": False, "internet": True}}, "E012"), ({"network": None}, "E013")])
def test_cld15_every_fact_of_the_probe_has_its_finding(fact, rule):
    assert not list(runtime_assessment.judge(QUIET, "x")) and [x.rule for x in runtime_assessment.judge({**QUIET, **fact}, "x")] == [rule]


def test_cld15_the_probe_measures_the_facts_itself(tmp_path):
    from configuration_checks.agent_runtime import environment_probe
    root, home = tmp_path / "r", tmp_path / "h"
    (root / "proc/self").mkdir(parents=True), (root / "proc/net").mkdir()
    (root / "proc/self/status").write_text("CapEff:\t0000000000200000\nSeccomp:\t0\n")
    (root / "proc/net/tcp").write_text("  sl  local_address rem_address   st\n   0: 00000000:1F90 00000000:0000 0A\n   1: 0100007F:1F91 00000000:0000 0A\n")
    agent = tmp_path / "agent.sock"
    agent.write_text("")
    for c in environment_probe.CREDENTIALS:
        (home / c).parent.mkdir(parents=True, exist_ok=True)
        (home / c).write_text("x") if not (home / c).exists() else None
    r = environment_probe.probe(False, env={"SSH_AUTH_SOCK": str(agent), "OPENAI_API_KEY": "x", "MAX_TOKENS": "5"}, home=str(home), root=str(root))
    assert r["caps"] == ["SYS_ADMIN"] and r["seccomp"] == "0" and r["listeners"] == [8080] and r["ssh_agent"] and r["env_secrets"] == ["OPENAI_API_KEY"]
    assert r["credential_files"] == environment_probe.CREDENTIALS
    known = {".ssh/id_rsa", ".ssh/id_ed25519", ".aws/credentials", ".kube/config", ".docker/config.json", ".npmrc", ".netrc", ".git-credentials", ".claude/.credentials.json"}
    assert known <= set(environment_probe.CREDENTIALS)
