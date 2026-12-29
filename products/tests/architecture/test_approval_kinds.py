"""Every kind of approval that the code writes is counted over a week, or stands here with the reason why it is ordinary work. A new kind is in neither, so it fails.

UC-09 counts each kind too, but only 20 within ten minutes: it sees a tired person and not a habit."""
import ast

import code_map
import yaml

from tool_testing.places import TOOLS

RULES = yaml.safe_load((TOOLS / "packages/incident-response/src/incident_response/resources/event_detection_rules.yaml").read_text("utf-8"))
RULES = {r["id"]: r for r in (RULES if isinstance(RULES, list) else RULES["rules"])}
WEEKLY = ("UC-25", "UC-31")
ORDINARY = {
    "asset": "the normal way of an asset; a gap in it is a `risk`", "audit_report": "the normal end of an audit; a gap in it is `audit_gaps`", "component": "the normal way into the registry",
    "document_release": "to read a document in quarantine is the check, and the daily work of a security reviewer. UC-50 sees the same one again and again", "source_release": "the same for a source",
    "verified_request": "called back over the registered number", "handover": "work goes to the next owner", "elevation": "asked for by one person, given by another, ends by itself",
    "tool_call": "the confirmation that a rule asks for", "tool_list": "a new list of tools was read", "triage_level": "set for a rule after a trial, not for one case",
    "intent_timeline": "two people looked at one person's timeline, and the log names them", "insight_reveal": "two people looked at one case", "payment_address": "the finance team keeps its list",
    "person_right": "the normal way in which a person or a role gets a right; nobody gives one to themselves", "workload_binding": "the normal way in which a workload becomes an agent",
    "audit_log": "a rotation or a restore of the log, with its reason; UC-00 already told that lines are missing",
}


def kinds(sources: dict[str, str]) -> set[str]:
    """The first argument of each record_approval(). One that cannot be read as text is reported as "?"."""
    out = set()
    for text in sources.values():
        for n in ast.walk(ast.parse(text)):
            if isinstance(n, ast.Call) and getattr(n.func, "attr", getattr(n.func, "id", "")) == "record_approval":
                a = n.args[0] if n.args else next((k.value for k in n.keywords if k.arg == "kind"), None)
                values = [a.body, a.orelse] if isinstance(a, ast.IfExp) else [a]
                out |= {v.value if isinstance(v, ast.Constant) and isinstance(v.value, str) else "?" for v in values}
    return out


def counted(rule: str) -> set[str]:
    out = set()
    for w in RULES[rule]["where"]["any"]:
        if w["event"] == "human_approval":
            out |= {w["kind"]} if isinstance(w["kind"], str) else set(w["kind"])
    return out


def test_every_kind_of_approval_is_counted_or_is_ordinary():
    found = kinds(code_map.sources())
    assert "?" not in found and {"package", "document_release"} <= found
    for rule in WEEKLY:
        assert not found - counted(rule) - ORDINARY.keys(), rule
        assert not counted(rule) - found, f"{rule} counts a kind that nobody writes"
    assert not ORDINARY.keys() - found and not ORDINARY.keys() & counted("UC-25")


def test_a_new_kind_is_noticed():
    assert kinds({"x": "reviewers.record_approval('brand_new', 1, 2, 3)\nrecord_approval('a' if x else 'b', 1)\nrecord_approval(k, 1)"}) == {"brand_new", "a", "b", "?"}
    assert "brand_new" not in counted("UC-25") | ORDINARY.keys()
