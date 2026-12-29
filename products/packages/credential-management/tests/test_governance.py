import subprocess
from pathlib import Path

import pytest

from credential_management import credential_vault
from inspection_runtime.state_store import Audit, db


def test_vault():
    credential_vault.put("crm/key", "s3cr3t-value", ["refund"])
    assert credential_vault.resolve({"h": ["Bearer vault://crm/key"]}, "refund") == {"h": ["Bearer s3cr3t-value"]}
    with pytest.raises(credential_vault.SecretError):
        credential_vault.lease("crm/key", "other")
    raw = (Audit().path.read_bytes()) + Audit().path.with_name("adss.db").read_bytes()
    assert b"s3cr3t-value" not in raw
    credential_vault.put("b", "other-value", ["refund"])
    with db() as c:  # swapped boxes do not open
        c.execute("UPDATE vault SET box=(SELECT box FROM vault WHERE name='b') WHERE name='crm/key'")
    with pytest.raises(credential_vault.SecretError, match="损坏"):
        credential_vault.lease("crm/key", "refund")
    assert credential_vault.disable("b", "leak") == []
    with pytest.raises(credential_vault.SecretError):
        credential_vault.lease("b", "refund")


def test_secret_scan_tree_and_history(tmp_path):
    key = "ghp_" + "a1B2" * 9
    git = lambda *a: subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@t.invalid", *a], check=True, capture_output=True)
    git("init", "-q")
    (tmp_path / "a.py").write_text(f"x = 1\nt = '{key}'\napi_key = 'your-key-goes-here-123456'\n")
    git("add", "."), git("commit", "-qm", "1")
    found = credential_vault.scan_tree(tmp_path)
    assert [(f.rule, f.line) for f, _ in found] == [("SEC-github_token", 2)] and key not in found[0][0].evidence
    (tmp_path / "a.py").write_text("x = 1\n")
    git("commit", "-qam", "2")
    assert not credential_vault.scan_tree(tmp_path) and len(credential_vault.scan_history(tmp_path)) == 1
    (tmp_path / "b.py").write_text(f"t = '{key}'  # adss:allow-secret\n")
    assert not credential_vault.scan_tree(tmp_path)
    (tmp_path / "big.log").write_text("x" * 2_000_001), (tmp_path / "c.docx").write_bytes(b"PK\0\0")
    skipped = []
    assert not credential_vault.scan_tree(tmp_path, skipped) and {Path(x).name for x in skipped} == {"big.log", "c.docx"}
