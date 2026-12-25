"""Red-blue round 3: each attack the red team reproduced, and the normal use the fix must still let through."""
from execution_isolation import network_egress


# ---------- 5. Shared state, SIEM grouping and ingest, egress header bytes ----------

def test_hourly_limit_is_shared_by_proxy_instances():
    cfg = network_egress.Config({"ag": network_egress.Rule(["ok.example.com"])}, {"a-long-random-token-1": "ag"})
    a, b = network_egress.Proxy(cfg), network_egress.Proxy(cfg)
    assert a._sent("ag", 600_000, 1)
    assert not b._sent("ag", 600_000, 1)  # the second instance sees what the first one sent


def test_hourly_limit_fails_closed_without_the_database(monkeypatch):
    px = network_egress.Proxy(network_egress.Config({"ag": network_egress.Rule(["ok.example.com"])}, {"a-long-random-token-1": "ag"}))

    def broken(*a, **k):
        raise RuntimeError("down")
    monkeypatch.setattr(network_egress, "db", broken)
    assert not px._sent("ag", network_egress.HOUR_FLUSH, 1)
