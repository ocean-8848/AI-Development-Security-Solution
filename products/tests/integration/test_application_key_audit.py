"""K11 for AI applications: rotation, customer keys, inventory audit, application code, usage against the gateway log."""
import time
from datetime import datetime, timezone

import pytest

from ai_asset_registry import asset_intake
from credential_management import application_key_audit, credential_vault
from human_approval import reviewers
from incident_response import containment, event_detection
from inspection_runtime.state_store import Audit, emit
from nonhuman_identity import offboarding
from tool_testing.answers import REASONS
from tool_testing.people import seed, somebody

GW = application_key_audit.GATEWAY
rules = lambda f: {x.rule for x in f}


def test_inventory_audit():
    seed("ann", "ann", "employee", "1", "correct horse battery")
    seed("sec", "sec", "security", "1", "correct horse battery")
    asset_intake.approve(asset_intake.add({"type": "app", "name": "qa", "owners": {"business": "x", "technical": "y"}, "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": False,
                               "max_operation_level": "R0", "max_data_level": "L2", "reads_t4": False, "kill_switch": "x"}), "sec")
    good = {"asset": "qa", "owner": "ann", "provider": "x", "revoke": "https://console.invalid", "cap": "100"}
    credential_vault.put("qa/prod", "value-prod", [GW], env="prod", **good)
    assert not application_key_audit.audit()
    credential_vault.put("qa/dev", "value-prod", [GW], env="dev", **good)
    credential_vault.put("shared", "value-3", ["a", "b"])
    assert rules(application_key_audit.audit()) == {"KEY07", "KEY01", "KEY03"}
    assert rules(application_key_audit.audit(time.time() + 100 * 86400)) >= {"KEY05", "KEY06"}
    offboarding.deactivate("ann", somebody("admin"))
    assert "KEY02" in rules(application_key_audit.audit())
    raw = Audit().path.read_bytes() + Audit().path.with_name("adss.db").read_bytes()
    assert b"value-prod" not in raw


def test_usage_outside_the_gateway(tmp_path):
    seed("sec", "sec", "security", "1", "correct horse battery")
    credential_vault.put("llm/prod", "value-1", [GW], upstream="key_1")
    emit("model_call", "modelgw", key="llm/prod", tokens_in=40_000, tokens_out=10_000, agent="qa", model="m")
    day, usage = datetime.now(timezone.utc).date().isoformat(), tmp_path / "u.csv"
    usage.write_text(f"day,key,tokens\n{day},key_1,51000\n")
    assert not application_key_audit.reconcile(usage)
    usage.write_text(f"day,key,tokens\n{day},key_1,30000\n{day},key_1,90000\n{day},other,10\n")
    gaps = application_key_audit.reconcile(usage)
    assert [(g["key"], g["billed"], g["registered"]) for g in gaps] == [("llm/prod", 120_000, True), ("other", 10, False)]
    alert = next(a for a in map(event_detection.get, (x["id"] for x in event_detection.run())) if a["rule"] == "UC-17" and containment.params_of(a)["key"] == "llm/prod")
    case = containment.run("leaked-provider-key", containment.params_of(alert), "sec", alert["id"])
    with pytest.raises(credential_vault.SecretError):
        credential_vault.lease("llm/prod", GW)
    assert case.startswith("CASE")
    usage.write_text("date,key\n")
    with pytest.raises(ValueError, match="缺少列"):
        application_key_audit.reconcile(usage)
