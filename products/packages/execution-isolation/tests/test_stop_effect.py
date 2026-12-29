"""AGT-23, DET-16: a command that was issued is not an effect that was confirmed. IAM-01: an approval that ended also ends its identity."""
from execution_control import agent_stop
from execution_isolation import network_egress


# ---------- the stop command and its effect ----------

def test_a_proxy_that_cannot_register_a_connection_refuses_it(monkeypatch):
    import sqlite3

    def broken(self, *a):
        raise sqlite3.OperationalError("disk")
    monkeypatch.setattr(agent_stop.StopControl, "begin", broken)
    assert network_egress.Proxy._begin("bot") == ""
