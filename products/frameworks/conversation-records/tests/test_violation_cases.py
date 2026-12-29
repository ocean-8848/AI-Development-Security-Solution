"""K33: cases from several sessions of one person. The model is replaced, so these tests need no network."""
import time

import yaml

from conversation_records import conversation_sessions
from inspection_runtime.data_types import home
from tool_testing.places import TOOLS
from tool_testing.scenes.conversation_records import play  # noqa: F401 - fixtures
from tool_testing.scenes.security_policies import norms  # noqa: F401 - fixtures

ROOT = TOOLS
SAMPLES = yaml.safe_load((ROOT / "samples/intent/sessions.yaml").read_text("utf-8"))


def pick(name):
    return next(s for kind in SAMPLES.values() for s in kind if s["name"] == name)


def test_evidence_is_encrypted_redacted_and_expires(norms):
    key = "sk-ant-api03-" + "Ab1" * 12
    play(norms, {"name": "x", "sessions": [{"day": 1, "steps": [{"say": f"项目代号青鸟，用 {key} 部署", "run": "vercel --prod", "out": "Error"}]}]})
    everything = b"".join(p.read_bytes() for p in home().rglob("*") if p.is_file())
    assert "青鸟".encode() not in everything and key.encode() not in everything
    ids = [e["id"] for e in conversation_sessions.timeline("wang")]
    said = [v["said"] for v in conversation_sessions.evidence(ids).values()]
    assert said and all("青鸟" in x and key not in x for x in said)
    assert conversation_sessions.purge(time.time() + 31 * 86400) >= 1 and conversation_sessions.evidence(ids) == {}


def test_allowed_work_leaves_no_evidence(norms):
    play(norms, pick("内部 Jenkins"))
    assert conversation_sessions.evidence([e["id"] for e in conversation_sessions.timeline("wang")]) == {}


def test_an_internal_address_in_an_output_does_not_clear_an_event(norms):
    play(norms, pick("脚本输出是内部地址"))  # anyone can print such a line
    assert [e["verdict"] for e in conversation_sessions.timeline("wang") if e["stage"] == "execute"] == ["warn"]
