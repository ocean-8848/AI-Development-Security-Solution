"""K07 trial: record first, then block. What a trial must never let through, and that it ends by itself."""
from datetime import date, timedelta

import pytest
import yaml

from adss import gate, mcphub
from adss.store import Audit

TODAY = date.today()
TOOLS = {"mail.read": ("R0", "T4"), "mail.send": ("R2", "T1"), "crm.read": ("R1", "T2"), "pay.send": ("R3", "T1")}


def engine(until=TODAY, **kw):
    tools = {n: gate.ToolPolicy(r, t) for n, (r, t) in TOOLS.items()}
    return gate.Engine(gate.Policy("bot", {}, tools, "T1", trial_until=until, **kw))


def tainted(**kw):
    e = engine(**kw)
    e.observe("mail.read", True, [])
    assert e.trust == "T4"
    return e


def test_trial_records_what_enforcement_would_do():
    e = tainted()
    assert [(d.action, d.would, d.approval) for d in (e.decide("mail.send", {"to": "a"}), e.decide("crm.read", {}))] == \
        [("allow_log", "deny", None), ("allow_log", "needs_approval", None)]
    assert not gate.State().pending()  # nobody is asked for something that already ran
    total, found = gate.trial_report(Audit().read())
    assert total == 2 and {f[1:5] for f in found} == {("mail.send", "T4", "R2", "deny"), ("crm.read", "T4", "R1", "needs_approval")}


def test_the_same_calls_stop_when_the_trial_is_over():
    e = tainted(until=TODAY - timedelta(days=1))
    assert [e.decide("mail.send", {"to": "a"}).action, e.decide("crm.read", {}).action] == ["deny", "needs_approval"]


def test_what_a_trial_does_not_open():
    assert engine().decide("pay.send", {}).action == "needs_approval" and tainted().decide("pay.send", {}).action == "deny"  # R3
    assert engine().decide("other.tool", {}).action == "deny"                                                               # allow list
    e = engine(calls_per_session=1)
    assert [e.decide("mail.send", {}).action for _ in range(2)] == ["allow_log", "deny"]                                    # limits
    e = engine()
    e.policy.tools["mail.send"].max_level = "L1"
    e.policy.tools["crm.read"].result_level = "L3"
    e.observe("crm.read", False, [], "x")
    assert e.decide("mail.send", {"to": "a"}).action == "needs_approval"                                                    # data that would leave
    e.policy.tools["mail.send"].over_level = "deny"
    assert e.decide("mail.send", {"to": "a"}).action == "deny"
    e.policy.tools["mail.send"].daily_sum = {"arg": "n", "max": 5}
    e.policy.tools["mail.send"].max_level = None
    assert e.decide("mail.send", {"n": 9}).action == "deny"                                                                 # amounts
    e.state.kill("bot", "x")
    assert e.decide("mail.read", {}).action == "deny"                                                                       # kill switch


@pytest.mark.parametrize("v, why", [(TODAY + timedelta(days=61), "60 天"), ("always", "日期"), (True, "日期")])
def test_a_trial_needs_a_near_end(v, why, tmp_path):
    with pytest.raises(gate.PolicyError, match=why):
        gate.trial_end(v)
    (tmp_path / "p.yaml").write_text(yaml.safe_dump({"agent": "a", "servers": {}, "tools": {}, "trial_until": v}))
    with pytest.raises(gate.PolicyError):
        gate.Policy.load(tmp_path / "p.yaml")


def test_both_files_carry_the_date(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text(yaml.safe_dump({"agent": "a", "servers": {}, "tools": {}, "trial_until": TODAY}))
    assert gate.Policy.load(p).trial_until == mcphub.Catalog.load(p).trial_until == TODAY
    hub = mcphub.Hub(mcphub.Catalog.load(p), "s")
    assert hub._engine({"id": "ann", "role": "employee"}).policy.trial_until == TODAY
