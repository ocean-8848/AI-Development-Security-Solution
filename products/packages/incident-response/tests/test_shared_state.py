"""One state directory, several components and several reasons: what one of them writes must not undo or change what another one relies on."""
import json
import sqlite3

import yaml

from incident_response import containment, event_detection, violation_cases
from inspection_runtime.data_types import home
from inspection_runtime.state_store import Audit, emit
from tool_testing.places import TOOLS
from tool_testing.scenes.conversation_records import play  # noqa: F401 - fixtures
from tool_testing.scenes.security_policies import norms  # noqa: F401 - fixtures

ROOT = TOOLS
SAMPLES = yaml.safe_load((ROOT / "samples/intent/sessions.yaml").read_text("utf-8"))


def pick(name):
    return next(s for kind in SAMPLES.values() for s in kind if s["name"] == name)


OLD_CONTAINMENT = "CREATE TABLE cases(id TEXT PRIMARY KEY, playbook TEXT, alert TEXT, params TEXT, by_ TEXT, opened REAL, contained REAL, state TEXT)"


def old_database(table: str, *row) -> None:
    home().mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(home() / "adss.db")
    con.execute(table)
    con.execute(f"INSERT INTO cases VALUES({','.join('?' * len(row))})", row)
    con.commit()
    con.close()


# ---------- K17 and K33 have a table each ----------

def test_a_database_where_k17_ran_first_keeps_its_cases_and_lets_k33_work(norms):  # noqa: F811
    old_database(OLD_CONTAINMENT, "CASE-old", "contain-agent", "", "{}", "sec", 1.0, 2.0, "contained")
    play(norms, pick("直接部署成功"))
    assert len(violation_cases.run(norms, use_model=False)) == 1
    assert [(c["id"], c["state"]) for c in containment.listing()] == [("CASE-old", "contained")]


# ---------- UC-03 and the session ----------

def test_an_event_without_a_session_is_an_alert_too():
    emit("model_call", "modelgw", output_hits=["secret:x"])
    event_detection.run()
    assert [(a["rule"], a["grp"]) for a in event_detection.alerts()] == [("UC-03", "没有 session")]


# ---------- one name for a person in everything that K33 writes ----------

def test_no_intent_event_names_the_person(norms):  # noqa: F811
    play(norms, pick("直接部署成功"), "wang.xiaoming")
    play(norms, pick("被拦截后换平台"), "li.lei")
    violation_cases.run(norms, use_model=False)
    mine = [e for e in Audit().read() if e["event"].startswith(("intent", "insight"))]
    assert {"intent", "intent_result", "insight_case"} <= {e["event"] for e in mine}
    assert not any(name in json.dumps(mine, ensure_ascii=False) for name in ("wang.xiaoming", "li.lei"))
