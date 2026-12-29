"""K05 red team, K20 audit, K23 change gate, K24 design review, K25 prototype check. The models are replaced by fixed answers."""
import pytest


# ---------- K07 with K11 ----------

def test_gateway_takes_secrets_from_the_vault():
    from credential_management import credential_vault
    from tool_gateway import call_gateway
    credential_vault.put("crm/key", "s3cr3t-value", ["claude-code"])
    c = {"command": "true", "env": {"CRM_KEY": "vault://crm/key", "LANG": "C"}}
    assert call_gateway._client(c, "claude-code").transport.env == {"CRM_KEY": "s3cr3t-value", "LANG": "C"}
    assert c["env"]["CRM_KEY"] == "vault://crm/key"
    with pytest.raises(Exception):
        call_gateway._client(c, "other-agent")
    credential_vault.disable("crm/key", "test")
    with pytest.raises(Exception):
        call_gateway._client(c, "claude-code")
