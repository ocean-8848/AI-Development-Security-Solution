"""K11 for AI applications: rotation, customer keys, inventory audit, application code, usage against the gateway log."""
import time
from argparse import Namespace
from datetime import datetime, timezone
from pathlib import Path

import pytest
from conftest import REASONS

from adss import appsecrets, assets, offboarding, people, playbook, secretstore, siem
from adss.store import Audit, db, emit

S = Path(__file__).parent.parent / "samples/appkeys"
GW = appsecrets.GATEWAY
rules = lambda f: {x.rule for x in f}
value = lambda name, agent=GW, **kw: secretstore.lease(name, agent, **kw)[1]


def test_rotation_is_open_until_the_provider_revoked_the_old_value():
    secretstore.put("llm/prod", "value-1", [GW], upstream="k1")
    secretstore.put("llm/prod", "value-2", [GW], upstream="k2")
    assert value("llm/prod") == "value-2"
    old, = secretstore.retired()
    assert old["upstream"] == "k1" and "KEY08" not in rules(appsecrets.audit())
    assert "KEY08" in rules(appsecrets.audit(time.time() + 2 * 86400))
    secretstore.confirm_revoked(old["id"])
    assert "KEY08" not in rules(appsecrets.audit(time.time() + 2 * 86400))


def test_rollback_only_inside_the_grace_period():
    secretstore.put("a", "value-1", [GW], upstream="k1")
    secretstore.put("a", "value-2", [GW], upstream="k2")
    secretstore.rollback("a")
    assert value("a") == "value-1" and secretstore.listing()[0]["upstream"] == "k1"
    assert [(o["state"], o["upstream"]) for o in secretstore.retired()] == [("failed", "k2")]  # the failed value still has to be revoked
    with pytest.raises(secretstore.SecretError):
        secretstore.rollback("a")
    secretstore.put("b", "value-3", [GW])
    secretstore.put("b", "value-4", [GW], grace=0)
    with pytest.raises(secretstore.SecretError):
        secretstore.rollback("b")


def test_a_leaked_value_never_comes_back():
    secretstore.put("a", "value-1", [GW])
    secretstore.disable("a", "leak")
    assert "KEY09" in rules(appsecrets.audit())
    with pytest.raises(secretstore.SecretError, match="退役"):
        secretstore.put("a", "value-1", [GW])
    secretstore.put("a", "value-2", [GW])
    with pytest.raises(secretstore.SecretError):
        secretstore.rollback("a")
    with pytest.raises(secretstore.SecretError, match="退役"):
        secretstore.put("a", "value-1", [GW])
    assert "KEY08" in rules(appsecrets.audit())  # at once, no grace period
    with db() as c:
        assert c.execute("SELECT box FROM vault_old").fetchone()[0] == b""


def test_customer_keys_stay_with_the_customer():
    secretstore.put("byok/acme", "acme-value", ["bot"], tenant="acme")
    secretstore.put("byok/beta", "beta-value", ["bot"], tenant="beta")
    assert value("byok/acme", "bot", tenant="acme") == "acme-value"
    for tenant in ("beta", ""):
        with pytest.raises(secretstore.SecretError):
            secretstore.lease("byok/acme", "bot", tenant=tenant)
    with pytest.raises(secretstore.SecretError):
        secretstore.put("byok/acme", "x-value", ["bot"], tenant="beta")
    with db() as c:  # a row moved to another customer does not open: each customer has a key of its own
        c.execute("UPDATE vault_meta SET tenant='beta' WHERE name='byok/acme'")
    with pytest.raises(secretstore.SecretError, match="损坏"):
        secretstore.lease("byok/acme", "bot", tenant="beta")
    assert secretstore.purge_tenant("beta") == 2 and not secretstore.listing()


def test_inventory_audit():
    people.add("ann", "ann", "employee", "1", "correct horse battery")
    people.add("sec", "sec", "security", "1", "correct horse battery")
    assets.approve(assets.add({"type": "app", "name": "qa", "owners": {"business": "x", "technical": "y"}, "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": False,
                               "max_operation_level": "R0", "max_data_level": "L2", "reads_t4": False, "kill_switch": "x"}), "sec")
    good = {"asset": "qa", "owner": "ann", "provider": "x", "revoke": "https://console.invalid", "cap": "100"}
    secretstore.put("qa/prod", "value-prod", [GW], env="prod", **good)
    assert not appsecrets.audit()
    secretstore.put("qa/dev", "value-prod", [GW], env="dev", **good)
    secretstore.put("shared", "value-3", ["a", "b"])
    assert rules(appsecrets.audit()) == {"KEY07", "KEY01", "KEY03"}
    assert rules(appsecrets.audit(time.time() + 100 * 86400)) >= {"KEY05", "KEY06"}
    offboarding.deactivate("ann")
    assert "KEY02" in rules(appsecrets.audit())
    raw = Audit().path.read_bytes() + Audit().path.with_name("adss.db").read_bytes()
    assert b"value-prod" not in raw


def test_application_code():
    bad, _ = appsecrets.check(S / "bad")
    assert rules(bad) == {"APP01", "APP02", "APP03", "APP04", "APP05", "APP06", "APP07", "APP09", "APP10"}
    assert not any("Zq8vN3rT6yLw1KpD9sXe4" in x.evidence for x in bad)
    assert not appsecrets.check(S / "good")[0]
    assert [appsecrets.ACTIONS["app-check"](Namespace(path=S / d, format="text")) for d in ("bad", "good")] == [2, 0]


@pytest.mark.parametrize("line", [
    'log.info("request done", request.headers.get("x-request-id"))', 'print("api key is missing")', 'logger.info("secret rotated")', "# print(os.environ)",
    'print(os.environ.get("REGION"))', 'prompt = f"Explain {topic}"', 'url = f"https://a.invalid/?key={customer}"', 'log.debug(f"hit {cache_key}")', "const api_key = import.meta.env.REGION_NAME", "secret = derive_secret(tenant)", "total_tokens = usage.total_tokens; print(total_tokens)"])
def test_application_code_false_alarms(line):
    assert not appsecrets.source(line, "server/a.py")


def test_usage_outside_the_gateway(tmp_path):
    people.add("sec", "sec", "security", "1", "correct horse battery")
    secretstore.put("llm/prod", "value-1", [GW], upstream="key_1")
    emit("model_call", "modelgw", key="llm/prod", tokens_in=40_000, tokens_out=10_000, agent="qa", model="m")
    day, usage = datetime.now(timezone.utc).date().isoformat(), tmp_path / "u.csv"
    usage.write_text(f"day,key,tokens\n{day},key_1,51000\n")
    assert not appsecrets.reconcile(usage)
    usage.write_text(f"day,key,tokens\n{day},key_1,30000\n{day},key_1,90000\n{day},other,10\n")
    gaps = appsecrets.reconcile(usage)
    assert [(g["key"], g["billed"], g["registered"]) for g in gaps] == [("llm/prod", 120_000, True), ("other", 10, False)]
    alert = next(a for a in map(siem.get, (x["id"] for x in siem.run())) if a["rule"] == "UC-17" and playbook.params_of(a)["key"] == "llm/prod")
    case = playbook.run("leaked-provider-key", playbook.params_of(alert), "sec", alert["id"])
    with pytest.raises(secretstore.SecretError):
        secretstore.lease("llm/prod", GW)
    assert case.startswith("CASE")
    usage.write_text("date,key\n")
    with pytest.raises(ValueError, match="缺少列"):
        appsecrets.reconcile(usage)
