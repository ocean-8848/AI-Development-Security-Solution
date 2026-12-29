import getpass

import pytest

from component_trust import quarantined_install
from tool_testing.answers import approvals
from tool_testing.places import TOOLS

S = TOOLS / "samples"


def test_accepted_risk_names_the_person(person, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    cmd = ("component-trust", "install", "skill", str(S / "malicious/env-exfil"), "--scope", "project", "--llm", "off", "--accept-risk")
    assert person(*cmd, types=[""])[0] == 2 and approvals() == []
    name = "env-exfil"
    assert person(*cmd, types=[name])[0] == 0
    me = getpass.getuser()
    assert approvals() == [("install", name, me)] and [v["approved_by"] for v in quarantined_install.lock_load().values()] == [me]


def test_install_refuses(tmp_path):
    for accept in (False, True):  # --accept-risk has no effect without a terminal
        with pytest.raises(quarantined_install.InstallError):
            quarantined_install.install_skill(str(S / "malicious/env-exfil"), "codex", "project", "off", accept, tmp_path)
    assert not (tmp_path / ".agents").exists()
    for src in ("git@x:y", "http://x/y", "ext::sh -c id", "file:///etc"):
        with pytest.raises(quarantined_install.InstallError):
            quarantined_install.install_skill(src, "claude", "project", "off", False, tmp_path)
