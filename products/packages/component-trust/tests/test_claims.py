"""Controls that a product page lists under 完全做到的控制 and that no other test covers. Remove the feature and the test must fail."""
import json

import pytest

from component_trust import artifact_registry
from human_approval import reviewers
from inspection_runtime.state_store import db
from tool_testing.people import seed

PW = "correct horse battery"


@pytest.fixture
def staff():
    for pid, role in (("sec", "security"), ("biz", "business"), ("dev", "employee"), ("rev", "reviewer"), ("help", "helpdesk"), ("sec2", "security")):
        seed(pid, pid, role, f"010-{pid}", PW)


def test_scm06_a_manifest_that_was_not_signed_here_is_refused(tmp_path, staff):
    (tmp_path / "s").mkdir()
    (tmp_path / "s/SKILL.md").write_text("---\nname: notes\ndescription: 整理会议记录\n---\n整理会议记录。\n")
    artifact_registry.submit(tmp_path / "s", "1.0.0", "dev", llm="off", dynamic=False)
    artifact_registry.publish("notes", "1.0.0", "rev")
    with db() as c:
        m = json.loads(c.execute("SELECT manifest FROM reg").fetchone()[0])
        c.execute("UPDATE reg SET manifest=?", (json.dumps({**m, "reviewer": "eve"}),))
    with pytest.raises(artifact_registry.RegistryError, match="签名"):
        artifact_registry.install("notes", None, "claude", tmp_path / "p")
