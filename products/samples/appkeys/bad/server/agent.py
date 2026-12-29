"""Inert sample: an AI application that handles its keys badly."""
import logging
import os
import subprocess

from openai import OpenAI

client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])
CRM_KEY = os.environ["CRM_API_KEY"]
logging.info("starting with %s", os.environ)
SYSTEM = {"role": "system", "content": f"You can call the CRM. Use the key {CRM_KEY} in the header."}


def run_tool(cmd: list[str]) -> bytes:
    return subprocess.run(cmd, capture_output=True).stdout


def lookup(customer: str) -> str:
    return f"https://crm.invalid/v1/customers/{customer}?api_key={CRM_KEY}"
