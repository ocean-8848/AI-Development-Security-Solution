"""Local key material: one Ed25519 signing key and derived symmetric keys. Files are readable by the owner only."""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .data_types import home


def _file(name: str, make) -> bytes:
    """Create the file once, also when two processes start together."""
    d = home() / "keys"
    d.mkdir(exist_ok=True, mode=0o700)
    p: Path = d / name
    if not p.exists():
        tmp = d / f".{name}.{secrets.token_hex(4)}"
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(make())
        try:
            os.link(tmp, p)
        except FileExistsError:
            pass
        finally:
            tmp.unlink()
    return p.read_bytes()


def signing_key() -> Ed25519PrivateKey:
    raw = _file("signing.key", lambda: Ed25519PrivateKey.generate().private_bytes(
        ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption()))
    return Ed25519PrivateKey.from_private_bytes(raw)


def public_key() -> Ed25519PublicKey:
    return signing_key().public_key()


def derive(purpose: str) -> bytes:
    """A separate 32-byte key for each purpose, so that a leak of one does not expose the others."""
    master = os.environ.get("ADSS_MASTER_KEY", "").encode() or _file("master.key", lambda: secrets.token_bytes(32))
    return hmac.new(hashlib.sha256(master).digest(), purpose.encode(), hashlib.sha256).digest()
