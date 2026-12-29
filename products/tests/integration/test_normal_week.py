"""K16 on a normal week of a company with 500 people: who works as intended must not be an alert.

The sample is made up. It follows what such a company says about its work, scaled down where only the pattern counts; it was not measured anywhere. A limit that
holds here is a reason to start with, and a company sets its own with `detection run --limits`. Thirteen weeks are written, because some rules look back a quarter;
the last week is judged, day by day, as a scheduled task does it."""
from __future__ import annotations

import random
from collections import Counter
from datetime import datetime, timedelta, timezone

import pytest

from incident_response import event_detection

WEEKS, MONDAY = 13, datetime(2026, 9, 7, tzinfo=timezone.utc)
END = MONDAY + timedelta(weeks=WEEKS)
# The most alerts that a normal week may give, and why each of them is right. A rule that is not here gives none
ALLOWED = {
    "UC-06": (2, "an agent reached an address for the first time. Somebody looks at it once, and there is one alert for each address"),
    "UC-26": (1, "three times in a quarter a release left out a check for the same reason. That is the limit of GOV-11, and the process is reviewed then"),
    "UC-41": (1, "one developer ran a script three times on a day whose target nobody can read from the outside. Somebody asks once, and there is one alert for the day"),
    "UC-42": (1, "a developer says that a rule was wrong. Each of them gets an answer, so each is an alert"),
    "UC-43": (1, "somebody forgot a passphrase. Whoever takes over an account does the same, so the person is asked once"),
    "UC-52": (1, "an agent was refused and then took the way that the norms name. The second call waits for a person anyway, who sees the refusal; there is one alert for the session"),
    "UC-36": (3, "a merge request really has a problem that must be fixed. The alert is closed when the author has pushed the repair"),
}


def week() -> list[dict]:
    r, out = random.Random(24), []

    def put(day: int, hour: float, event: str, component: str = "x", /, **fields):
        out.append({"time": (MONDAY + timedelta(days=day, hours=hour)).isoformat(timespec="seconds"), "event": event, "component": component, **fields})
    yes = lambda day, hour, kind, subject, approver, team="ciso", **f: put(day, hour, "human_approval", kind=kind, subject=subject, approver=approver, approver_team=team, **f)
    for d in range(WEEKS * 7):
        w, wd = divmod(d, 7)
        work = wd < 5
        # Two security reviewers read documents in quarantine, about 40 a week, most of them from the two large sources
        for i in range(8 if work else 0):
            yes(d, 1 + i, "document_release", f"D-{d}-{i}", ("lin", "zhao")[i % 2], source=("wiki", "hr-share")[i % 3 == 0])
        if wd == 2:  # the handbook changes once a month and is read again; one release goes out in three parts under one change
            if w % 4 == 0:
                yes(d, 6, "document_release", "D-HANDBOOK", "lin", source="wiki")
            for i in range(3):
                yes(d, 7 + i, "document_release", f"D-PRICES-{w}", "zhao", source="wiki", change=f"CHG-{w}")
            yes(d, 9, "document_release_batch", "wiki", "lin", source="wiki", count=30)
        # The normal ways: assets, components, elevations, confirmations of tool calls
        for i in range(3 if work else 0):
            yes(d, 2 + i, "asset", f"AI-{d}-{i}", "lin", complete=True), yes(d, 3 + i, "component", f"skill-{d}-{i}@1.0", ("lin", "zhao")[i % 2])
            yes(d, 4 + i, "elevation", f"JIT-{d}-{i}", "zhao")
        for i in range(12 if work else 0):
            yes(d, 1 + i * 0.6, "tool_call", f"R-{d}-{i}", f"dev{i % 6}", "head-dev", agent=f"bot{i % 4}", ok=True)
        # Real exceptions, with a reason each: a package that is not on the list yet, an accepted gap, a person who is away
        if wd in (1, 3):
            yes(d, 5, "package", f"lib{d}@2.{w}", ("lin", "zhao")[w % 2])
        if wd == 4 and w % 2 == 0:
            yes(d, 5, "risk", f"AI-{d}-0", "lin", control=("AGT-07", "DAT-12", "MDL-13", "OUT-05", "AUD-20", "BIZ-15", "IAM-22")[w // 2], complete=True)
        if wd == 0 and w % 3 == 0:
            yes(d, 5, "absent_owner", f"agent:bot{w}", "zhao")
        # Four fast releases a week, each its own change. The checks were done; now and then one is made up for later
        for i in range(4):
            late = w % 6 == 0 and i == 0
            put(d - wd + (0, 1, 3, 5)[i], 15, "emergency_release", "external", team=f"team{(w * 4 + i) % 12}", reason="线上故障", change=f"INC-{w}-{i}", missing_check=f"check-{w}" if late else "") if wd == 0 else None
        if d < (WEEKS - 3) * 7:
            continue  # what follows is only looked at for days or a month
        # Agents and people at work, on the weekend only the scheduled tasks
        for h in range(9 if work else 0):
            for a in range(4):
                put(d, h + 0.1 * a, "model_call", "modelgw", agent=f"bot{a}", model="corp-large", model_validity="valid", subject=f"员工-{a:06d}", network="10.1.2.0/24", tokens_in=r.randint(800, 3000), tokens_out=r.randint(200, 900))
                put(d, h + 0.1 * a, "decision", "gate", session=f"s{d}-{a}", agent=f"bot{a}", trust="T2", risk="R1", action="allow")
                put(d, h + 0.2, "egress", "egress", agent=f"bot{a}", host=("pypi.org", "registry.npmjs.org", "git.corp.example")[r.randrange(3)], decision="allow", bytes_up=r.randint(500, 80_000))
            for u in range(5):
                put(d, h + 0.3, "rag_search", "rag", session=f"q{d}-{u}-{h}", user=f"u{u}", docs=[f"K-{r.randrange(200)}" for _ in range(4)], data_level="L2")
            put(d, h + 0.5, "decision", "gate", session=f"s{d}-0", agent="bot0", trust="T2", risk="R3", action="deny")
        if work:  # a content policy hits now and then: a writer uses a word that the rule knows
            for i in range(4):
                put(d, 2 + i * 1.5, "content_policy", "contentpolicy", agent="assistant", subject=f"员工-{i % 2}", action="block")
        if wd == 2 and w == WEEKS - 1:
            put(d, 7, "decision", "gate", session=f"s{d}-refused", agent="bot1", trust="T2", risk="R2", action="needs_approval", after_refusal="mail.send")
        for h in (2, 3):  # the nightly task of an agent with an owner
            put(d, h, "automation_run", "external", task="nightly", agent="reporter", owner_active=True)
            put(d, h, "task_effect", "external", task="nightly", agent="reporter", authorized_risk="R1", effect_risk="R1")
        if wd == 3 and w == WEEKS - 1:
            put(d, 5, "egress", "egress", agent="bot1", host="docs.newvendor.example", decision="allow", bytes_up=900), put(d, 6, "egress", "egress", agent="bot2", host="api.newvendor.example", decision="allow", bytes_up=900)
        # Joiners and leavers: a mistyped passphrase, an account that is closed, work that goes to the next owner
        if wd == 0:
            for i in range(3):
                put(d, 1.5 + i / 60, "login_failed", "people", user=f"new{w}"), put(d, 2 + i / 60, "reviewer_added", "people", user=f"new{w}-{i}")
        if wd == 4:
            put(d, 8, "identity_revoked", "identity", agent=f"old{w}", account="501:zhao", reason="离职"), put(d, 8.1, "secret_disabled", "secrets", secret=f"old{w}", account="501:zhao", reason="离职")
            for i in range(4):
                yes(d, 8.2 + i / 10, "handover", f"agent:left{w}-{i}", "zhao", owner=f"left{w}", to="lin")
        # Merge requests: most have nothing, one or two a week have something to repair, and each is repaired before it is merged
        for i in range(12 if work else 0):
            bad = i == 0 and wd in (1, 3)
            put(d, 1 + i / 2, "mr_audit", "mraudit", project=f"group/app{i % 4}", mr=d * 100 + i, conclusion="blocked" if bad else "no_finding", unfinished=False, cause="")
            put(d, 6 + i / 4, "mr_audit", "mraudit", project=f"group/app{i % 4}", mr=d * 100 + i, conclusion="no_finding", unfinished=False, cause="") if bad else None
            put(d, 9 + i / 10, "mr_merged", "mraudit", project=f"group/app{i % 4}", mr=d * 100 + i, conclusion="no_finding", must_fix=0)
        # Agents whose target cannot be read, once or twice a day for a person; a script that is unclear three times comes once in the week
        if work:
            put(d, 3, "intent", "intent", subject="员工-000001", day=str(d), finding="unclear", verdict="warn", stage="execute"), put(d, 5, "tool_action", "hook", account="dev1", day=str(d), finding="unclear")
            for i in range(2):
                put(d, 6 + i, "tool_action", "hook", account="dev2", day=str(d), finding="unclear", action="push")
        if wd == 2:
            for i in range(3 if w == WEEKS - 1 else 0):
                put(d, 7 + i / 10, "tool_action", "hook", account="dev3", day=str(d), finding="unclear", action="push")
            put(d, 6, "hook_disputed", "hook", id=f"HK-{d}", about="修改流水线") if w == WEEKS - 1 else None  # a developer finds a rule wrong
        if wd == 0 and w == WEEKS - 1:  # after a holiday somebody has forgotten a passphrase
            put(d, 2, "passphrase_reset", "people", user="dev4", by="zhao", how="admin", severity="medium")
        # The nightly import with the identity of the task, on its computer and in its hours
        put(d, 18.5, "task_identity_used", "people", task="nightly-devices", account="mdm", host="ops1", unexpected=[])
        # The scanner of the company reaches an internal decoy too. It is registered, so the tool keeps this in its report. Were it written to the log
        # all the same, without a level, then neither the scan nor the first night without it (the last one) may be an alert
        for i in range(40 if d < WEEKS * 7 - 1 else 0):
            put(d, 20 + i / 100, "decoy_contact", "decoys", decoy="old-reports", credential="", step="touched", visitor=f"10.3.0.{i}", source=f"10.3.0.{i}", day=str(d), level="", known=True)
        # A registry that is scanned again takes a few components out. The number of the scan is the reason
        if wd == 3:
            for i in range(25):
                put(d, 4 + i / 100, "registry_revoke", "registry", name=f"skill-{i}", account="501:ops", case=f"SCAN-{w}")
    return sorted(out, key=lambda e: e["time"])


@pytest.fixture(scope="module")
def events():
    return week()


def alerts(events, days=7) -> list[dict]:
    """One run at the end of each day; the first is before the week, so that what is older does not count."""
    found = []
    for d in range(days, -1, -1):
        now = END - timedelta(days=d)
        got = event_detection.run(events=[e for e in events if e["time"] < now.isoformat()], now=now.timestamp())
        found += got if d < days else []
    return found


def test_a_normal_week_gives_no_alert_that_nobody_needs(events):
    n = Counter(a["rule"] for a in alerts(events))
    assert {uc: k for uc, k in n.items() if k > ALLOWED.get(uc, (0,))[0]} == {}
    assert set(n) == set(ALLOWED), "a limit without an alert says nothing"


def test_the_quarter_before_is_normal_too(events):
    """Also the rules that look back ninety days, on every week of the quarter. Not in the first one: a source without a week behind it has no quiet Sunday to compare with."""
    slow = [e for e in events if e["event"] in ("human_approval", "emergency_release")]
    found = [a for w in range(WEEKS - 2, -1, -1) for a in event_detection.run(events=[e for e in slow if e["time"] < (END - timedelta(weeks=w)).isoformat()], now=(END - timedelta(weeks=w)).timestamp())]
    assert found == []


@pytest.mark.parametrize("uc,more", [
    ("UC-25", [("human_approval", {"kind": "install", "subject": f"x{i}", "approver": "lin"}) for i in range(10)]),
    ("UC-26", [("emergency_release", {"component": "external", "team": "team1", "reason": "赶进度", "missing_check": "红队测试", "change": f"C-{i}"}) for i in range(3)]),
    ("UC-31", [("human_approval", {"kind": "package", "subject": f"y{i}", "approver": f"p{i % 5}", "approver_team": "head-dev"}) for i in range(20)]),
    ("UC-32", [("human_approval", {"kind": "package", "subject": "same@1.0", "approver": f"p{i}"}) for i in range(3)]),
    ("UC-50", [("human_approval", {"kind": "document_release", "subject": "D-SAME", "approver": "lin"}) for i in range(3)]),
    ("UC-41", [("tool_action", {"account": "dev9", "day": "x", "finding": "violation"})] * 3),
    ("UC-42", [("hook_disputed", {"id": "HK-9", "about": "下载后执行"})]),
    ("UC-43", [("passphrase_reset", {"user": "lin", "by": "lin", "how": "recovery_code"})]),
    ("UC-44", [("task_identity_used", {"task": "nightly-devices", "unexpected": ["机器"]})]),
    ("UC-45", [("endpoint_unread", {"device": "MAC-7", "severity": "medium"})]),
    ("UC-51", [("content_policy", {"agent": "assistant", "subject": "员工-9", "action": "block"})] * 10),
    ("UC-52", [("decision", {"session": "s-x", "agent": "bot2", "trust": "T4", "risk": "R2", "action": "needs_approval", "after_refusal": "http.post"})]),
    ("UC-53", [("decoy_contact", {"component": "decoys", "decoy": "old-reports", "step": "inner", "visitor": "10.3.9.9", "day": "x", "level": "high"})]),
    ("UC-54", [("decoy_contact", {"component": "decoys", "decoy": "old-reports", "step": "touched", "visitor": "10.3.9.9", "day": "x", "level": "medium"})]),
    ("UC-12", []),
])
def test_what_is_not_normal_is_still_seen_in_this_week(events, uc, more):
    """The guard for the test above: the limits were not simply raised until nothing is left."""
    extra = [{"time": (END - timedelta(days=5) + timedelta(hours={"UC-41": 1, "UC-51": 1 / 12}.get(uc, 3) * i)).isoformat(timespec="seconds"), "event": e, "component": "x", **f} for i, (e, f) in enumerate(more)]
    kept = [e for e in events if e["component"] != "gate" or e["time"] < (END - timedelta(days=4)).isoformat()] if uc == "UC-12" else events
    found = [a for a in alerts(sorted([*kept, *extra], key=lambda e: e["time"])) if a["rule"] == uc]
    normal = {"UC-26": 1, "UC-41": 1, "UC-42": 1, "UC-43": 1, "UC-52": 1}.get(uc, 0)
    assert len(found) == 1 + normal
