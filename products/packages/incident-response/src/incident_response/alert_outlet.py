"""K16 The alerts on their way out of this computer, through the same outlet as the results of the checks (inspection_runtime/result_outlet.py).

An envelope holds every alert that somebody still has to work on, so the outlet can tell what is new and what is over, and a run that could not hand over its alerts is made up for by the next one.
It says which rule, how serious and how many events. Who it was and what they wrote stays here: a ticket system has other readers than the audit log."""
from __future__ import annotations

import os

from inspection_runtime import result_outlet
from inspection_runtime.state_store import new_id

TOOL = "incident-response"
OBJECT = "alerts"


def _finding(a: dict) -> dict:
    return {"id": result_outlet.finding_id(TOOL, OBJECT, a["id"]), "rule": a["rule"], "severity": a["severity"].upper(),
            "title": f"{a['title']}（{a['count']} 条事件）。查看：incident-response detection show {a['id']}", "file": a["id"], "line": 0, "control": "",
            "owner": "", "owner_from": "", "source": "rule"}


def publish(unresolved: list[dict], news: bool) -> None:
    """`news`: an alert is new, open again or more serious. Without it something is sent only when the receivers know another list than this one."""
    if not os.environ.get("RESULT_OUTLET"):
        return
    found = [_finding(a) for a in unresolved]
    if news or {f["id"] for f in found} != result_outlet.open_findings(TOOL, OBJECT):
        result_outlet.publish(lambda: result_outlet.envelope(new_id("RUN"), TOOL, OBJECT, "review" if found else "pass", found))
    else:
        result_outlet.catch_up()
