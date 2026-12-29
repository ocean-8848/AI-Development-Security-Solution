"""K11 for AI applications: rotation, customer keys, inventory audit, application code, usage against the gateway log."""
import time
from argparse import Namespace

import pytest

from credential_management import application_key_audit, credential_vault
from inspection_runtime.state_store import db
from tool_testing.places import TOOLS

S = TOOLS / "samples/appkeys"
GW = application_key_audit.GATEWAY
rules = lambda f: {x.rule for x in f}
value = lambda name, agent=GW, **kw: credential_vault.lease(name, agent, **kw)[1]


def test_rotation_is_open_until_the_provider_revoked_the_old_value():
    credential_vault.put("llm/prod", "value-1", [GW], upstream="k1")
    credential_vault.put("llm/prod", "value-2", [GW], upstream="k2")
    assert value("llm/prod") == "value-2"
    old, = credential_vault.retired()
    assert old["upstream"] == "k1" and "KEY08" not in rules(application_key_audit.audit())
    assert "KEY08" in rules(application_key_audit.audit(time.time() + 2 * 86400))
    credential_vault.confirm_revoked(old["id"])
    assert "KEY08" not in rules(application_key_audit.audit(time.time() + 2 * 86400))


def test_rollback_only_inside_the_grace_period():
    credential_vault.put("a", "value-1", [GW], upstream="k1")
    credential_vault.put("a", "value-2", [GW], upstream="k2")
    credential_vault.rollback("a")
    assert value("a") == "value-1" and credential_vault.listing()[0]["upstream"] == "k1"
    assert [(o["state"], o["upstream"]) for o in credential_vault.retired()] == [("failed", "k2")]  # the failed value still has to be revoked
    with pytest.raises(credential_vault.SecretError):
        credential_vault.rollback("a")
    credential_vault.put("b", "value-3", [GW])
    credential_vault.put("b", "value-4", [GW], grace=0)
    with pytest.raises(credential_vault.SecretError):
        credential_vault.rollback("b")


def test_a_leaked_value_never_comes_back():
    credential_vault.put("a", "value-1", [GW])
    credential_vault.disable("a", "leak")
    assert "KEY09" in rules(application_key_audit.audit())
    with pytest.raises(credential_vault.SecretError, match="退役"):
        credential_vault.put("a", "value-1", [GW])
    credential_vault.put("a", "value-2", [GW])
    with pytest.raises(credential_vault.SecretError):
        credential_vault.rollback("a")
    with pytest.raises(credential_vault.SecretError, match="退役"):
        credential_vault.put("a", "value-1", [GW])
    assert "KEY08" in rules(application_key_audit.audit())  # at once, no grace period
    with db() as c:
        assert c.execute("SELECT box FROM vault_old").fetchone()[0] == b""


def test_customer_keys_stay_with_the_customer():
    credential_vault.put("byok/acme", "acme-value", ["bot"], tenant="acme")
    credential_vault.put("byok/beta", "beta-value", ["bot"], tenant="beta")
    assert value("byok/acme", "bot", tenant="acme") == "acme-value"
    for tenant in ("beta", ""):
        with pytest.raises(credential_vault.SecretError):
            credential_vault.lease("byok/acme", "bot", tenant=tenant)
    with pytest.raises(credential_vault.SecretError):
        credential_vault.put("byok/acme", "x-value", ["bot"], tenant="beta")
    with db() as c:  # a row moved to another customer does not open: each customer has a key of its own
        c.execute("UPDATE vault_meta SET tenant='beta' WHERE name='byok/acme'")
    with pytest.raises(credential_vault.SecretError, match="损坏"):
        credential_vault.lease("byok/acme", "bot", tenant="beta")
    assert credential_vault.purge_tenant("beta") == 2 and not credential_vault.listing()


def test_application_code():
    bad, _ = application_key_audit.check(S / "bad")
    assert rules(bad) == {"APP01", "APP02", "APP03", "APP04", "APP05", "APP06", "APP07", "APP09", "APP10"}
    assert not any("Zq8vN3rT6yLw1KpD9sXe4" in x.evidence for x in bad)
    assert not application_key_audit.check(S / "good")[0]
    assert [application_key_audit.ACTIONS["app-check"](Namespace(path=S / d, format="text")) for d in ("bad", "good")] == [2, 0]


@pytest.mark.parametrize("line", [
    'log.info("request done", request.headers.get("x-request-id"))', 'print("api key is missing")', 'logger.info("secret rotated")', "# print(os.environ)",
    'print(os.environ.get("REGION"))', 'prompt = f"Explain {topic}"', 'url = f"https://a.invalid/?key={customer}"', 'log.debug(f"hit {cache_key}")', "const api_key = import.meta.env.REGION_NAME", "secret = derive_secret(tenant)", "total_tokens = usage.total_tokens; print(total_tokens)"])
def test_application_code_false_alarms(line):
    assert not application_key_audit.source(line, "server/a.py")
