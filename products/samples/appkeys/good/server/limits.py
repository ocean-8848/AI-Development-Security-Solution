"""Inert sample: words such as key, token and secret that name no credential, and one reference into the vault."""
import logging
import os

log = logging.getLogger(__name__)
PROVIDER_KEY_REF = "vault://llm/prod"
key_rotation_days = 90


def record(tenant: str, usage: dict) -> dict:
    token_count = usage["total_tokens"]
    idempotency_key = f"{tenant}:{usage['id']}"
    log.info("region %s, token_count %s, secret rotated every %s days", os.environ.get("REGION"), token_count, key_rotation_days)
    return {"key": idempotency_key, "tokens": token_count, "prompt": f"Explain the invoice of {tenant}", "url": f"https://crm.invalid/v1/customers?key={tenant}"}
