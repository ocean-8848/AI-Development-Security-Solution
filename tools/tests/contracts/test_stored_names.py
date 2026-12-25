"""Data and settings of an older version still fit: the names in them did not change when the tools were renamed."""
import json
from datetime import datetime, timedelta, timezone

import pytest
import stored_names
from development_review import coding_standard
from incident_response import event_detection
from security_policies import coding_rules
from tool_testing.places import source_files

WANT = json.loads(stored_names.FILE.read_text("utf-8"))
HAVE = json.loads(json.dumps(stored_names.read(f for _, f in source_files())))


@pytest.mark.parametrize("kind", WANT)
def test_every_stored_name_is_the_same(kind):
    assert HAVE[kind] == WANT[kind] and WANT[kind]


def test_a_changed_name_is_found(tmp_path):
    (tmp_path / "tool").mkdir()
    f = tmp_path / "tool/a.py"
    text = 'S = "CREATE TABLE IF NOT EXISTS t(id TEXT)"\nMARK = "adss:x"\nHEAD = "由 adss baseline 生成"\ndef f(component="llm"):\n    emit("e", "siem", v=os.environ["ADSS_HOME"])\n'
    f.write_text(text)
    before = stored_names.read(tmp_path.rglob("*.py"))
    assert before == {"tables": ["t(id TEXT)"], "events": [["e", "siem"]], "sources": ["llm"], "variables": ["ADSS_HOME"], "texts with adss": ["adss:x"], "first lines of generated files": ["由 adss baseline 生成"]}
    for old, new, kind in (("t(id", "t(id2", "tables"), ('"siem"', '"incident-response"', "events"), ('"llm"', '"model"', "sources"), ("ADSS_HOME", "ADSS_STATE", "variables"),
                           ("adss:x", "tool:x adss", "texts with adss"), ("adss baseline", "tool baseline", "first lines of generated files")):
        f.write_text(text.replace(old, new))
        assert [k for k, v in stored_names.read(tmp_path.rglob("*.py")).items() if v != before[k]] == [kind]


def test_a_log_that_two_versions_wrote_is_not_a_silent_source():
    """UC-12 counts events for each source. With a new name for a source, the old one would be silent on the day of the update."""
    def log(pairs, days, version=lambda c: c):
        now = datetime.now(timezone.utc)
        return [{"event": e, "component": version(c), "time": (now - timedelta(days=d, minutes=i + 1)).isoformat()} for d in days for e, c in pairs for i in range(12)]
    silent = lambda events: {a["rule"] for a in event_detection.run(events=events)} & {"UC-12"}
    pairs = lambda names: [("probe", c) for c in sorted({c for _, c in names["events"]} | set(names["sources"]))]
    old = log(pairs(WANT), range(1, 8))
    assert not silent(old + log(pairs(HAVE), [0]))
    assert silent(old + log(pairs(HAVE), [0], lambda c: "incident-response" if c == "siem" else c))


def test_files_of_the_standard_from_an_older_version_are_current(tmp_path):
    d = coding_rules.load()
    coding_standard.sync(d, tmp_path)
    f = tmp_path / "AGENTS.md"
    old = f"<!-- adss:code-standard begin -->\n<!-- 由 adss code-standard 生成，不要手工修改 -->\n{coding_rules.core(d)}<!-- adss:code-standard end -->\n"
    assert f.read_text("utf-8") == old and not coding_standard.sync(d, tmp_path)
    found = lambda: {x.rule for x in coding_standard.check_repo(d, tmp_path)}
    assert "H031" not in found()
    f.write_text(old.replace("由 adss code-standard", "由 development-review coding-standard"), "utf-8")
    assert "H031" in found()
