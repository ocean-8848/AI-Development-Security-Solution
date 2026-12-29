"""Inert sample: the application holds no provider key. It presents a short token to the model gateway."""
import logging
import subprocess

from openai import OpenAI

log = logging.getLogger(__name__)
SYSTEM = {"role": "system", "content": "You can look up customers with the crm_lookup tool."}


def client_for(gateway_token: str) -> OpenAI:
    return OpenAI(base_url="https://model-gateway.internal/v1", api_key=gateway_token)


def run_tool(cmd: list[str]) -> bytes:
    log.info("tool started")
    return subprocess.run(cmd, capture_output=True, env={"PATH": "/usr/bin:/bin"}).stdout
