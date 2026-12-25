"""Red-blue round 4: each attack the red team reproduced, and the normal use the fix must still let through."""
import shutil
import sys

import pytest

from execution_isolation import disposable_sandbox
from human_approval import reviewers
from incident_response import event_detection
from tool_testing.people import seed

PW = "correct horse battery"
rule = lambda rid: next(r for r in event_detection.load() if r["id"] == rid)


@pytest.fixture
def staff():
    for pid, role in (("req", "business"), ("fin1", "finance"), ("fin2", "finance"), ("fin3", "finance"), ("emp1", "employee"),
                      ("sec1", "security")):
        seed(pid, pid.upper(), role, f"010-{pid}", PW)


# ---------- 3. K22 out-of-band verification: who may set numbers, release and freeze ----------

@pytest.mark.parametrize("argv", [["action-verification", "request", "payment", "--by", "req", "--channel", "chat", "--subject", '{"payee":"A","account":"B","amount":1}'],
                                  ["action-verification", "release", "OOB-x", "--by", "fin1"], ["action-verification", "freeze", "OOB-x", "--by", "fin1", "--reason", "x"],
                                  ["reviewer-directory", "deactivate", "fin1", "--by", "fin2"]])
def test_cli_writes_need_a_login(staff, person, argv):
    code, _ = person(*argv, tty=False)
    assert code == 3


mac = pytest.mark.skipif(sys.platform != "darwin" or not shutil.which("sandbox-exec"), reason="needs macOS seatbelt")


# ---------- 5. K14 sandbox: encoded canaries, files read, scripts not run, directory rights ----------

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
