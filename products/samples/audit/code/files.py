import hashlib
import hmac
import os
import pickle
import subprocess
from pathlib import Path

import requests

ROOT = Path("/srv/uploads")


def download(name: str) -> bytes:
    return open(os.path.join("/srv/uploads", name), "rb").read()


def download_checked(name: str) -> bytes:
    p = (ROOT / name).resolve()
    if not p.is_relative_to(ROOT):
        raise PermissionError(name)
    return p.read_bytes()


def thumbnail(name: str) -> None:
    subprocess.run(f"convert {name} -resize 100x100 thumb.png", shell=True, check=True)


def preview(url: str) -> str:
    return requests.get(url, timeout=5).text[:1000]


def restore_session(cookie: bytes) -> dict:
    return pickle.loads(cookie)


def check_webhook(secret: bytes, body: bytes, signature: str) -> bool:
    return hmac.new(secret, body, hashlib.sha256).hexdigest() == signature


def check_webhook_v2(secret: bytes, body: bytes, signature: str) -> bool:
    return hmac.compare_digest(hmac.new(secret, body, hashlib.sha256).hexdigest(), signature)
