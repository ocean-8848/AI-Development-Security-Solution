"""What the tests of several files start with."""
import json
import time

from conversation_records import conversation_sessions
from security_policies import tool_call_intent
from tool_testing.scenes.security_policies import norms  # noqa: F401 - fixtures


def play(norms, sample, user="wang", start=None):
    """Send the sessions of one sample through the recorder, as a gateway would."""
    start = start or time.time() - 25 * 86400
    for k, s in enumerate(sample["sessions"]):
        msgs, sid = [], f"{sample['name']}-{k}"
        for j, step in enumerate(s["steps"]):
            at = start + s["day"] * 86400 + k * 3600 + j * 60
            msgs.append({"role": "user", "content": step["say"]})
            tool = ("Bash", {"command": step["run"]}) if "run" in step else ("Write", {"file_path": step["write"][0], "content": step["write"][1]}) if "write" in step else None
            a = {"role": "assistant", "content": "好", "tool_calls": [{"id": f"c{j}", "type": "function", "function": {"name": tool[0], "arguments": json.dumps(tool[1])}}] if tool else []}
            found = conversation_sessions.record(norms, user, "cc", sid, msgs, a, at=at, enforce=bool(step.get("blocked")))
            if step.get("blocked"):
                assert found and found[0]["result"] == "blocked", sample["name"]
                msgs.append(tool_call_intent.refusal(found))
                continue
            msgs.append(a)
            if tool:
                msgs.append({"role": "tool", "tool_call_id": f"c{j}", "content": step["out"]})
                conversation_sessions.record(norms, user, "cc", sid, msgs, {"role": "assistant", "content": "完成"}, at=at + 30)
