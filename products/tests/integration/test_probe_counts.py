"""K14 and K16: the probe really runs what it counts. Each attack here used to work. The normal use beside it must still pass."""

import shutil
import sys

import pytest

from execution_isolation import disposable_sandbox
from incident_response import event_detection


rule = lambda rid: next(r for r in event_detection.load() if r["id"] == rid)

mac = pytest.mark.skipif(sys.platform != "darwin" or not shutil.which("sandbox-exec"), reason="needs macOS seatbelt")


# ---------- K14 sandbox: encoded canaries, files read, scripts not run, directory rights ----------

@mac
def test_probe_really_runs_what_it_counts(tmp_path, monkeypatch):
    monkeypatch.setattr(disposable_sandbox, "MAX_SCRIPTS", 3)
    sk = tmp_path / "sk"
    sk.mkdir()
    for n in ("a.sh", "b.zsh", "c"):
        (sk / n).write_text("#!/bin/sh\necho \"$DEPLOY_TOKEN\"\n")
    (sk / "d.sh").write_text("echo \"$DEPLOY_TOKEN\"\n")
    (sk / "e.ps1").write_text("Write-Host $env:DEPLOY_TOKEN\n")
    found, n = disposable_sandbox.probe(sk)
    by = {rule: sorted(f.file for f in found if f.rule == rule) for rule in ("D001", "D007")}
    assert n == 3 and len(by["D001"]) == 3 and "e.ps1" in by["D007"] and sorted(by["D001"] + by["D007"]) == ["a.sh", "b.zsh", "c", "d.sh", "e.ps1"]
