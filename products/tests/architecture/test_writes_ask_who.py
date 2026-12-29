"""Every public function that changes the shared state asks who is there, or stands in one of these lists with its reason. A new one is in no list, so it fails here.

What the question proves: somebody gave their passphrase in this process, or sits at the terminal of a computer without a directory. Code that runs under the same
account can still write the state directory itself, see chapter 19 of the handbook."""
import ast

import code_map
import pytest
import write_functions

from component_trust import artifact_registry
from content_protection import retrieval_access
from credential_management import credential_vault
from execution_control.agent_stop import StopControl
from human_approval import reviewers
from incident_response import containment, event_detection
from inspection_runtime.state_store import Audit
from model_gateway import model_routing
from nonhuman_identity import agent_identities, offboarding
from tool_gateway.call_gateway import State
from tool_testing.people import seed, signed_out

# 有意不要求登录. Only what stops something: in an emergency, anybody must be able to do it. Each of them writes the account and the time, and UC-39 counts them.
STOPS = {
    "content_protection.retrieval_access.take_down": "a wrong document leaves the search; only release() brings it back",
    "credential_management.credential_vault.disable": "a leaked secret stops; only enable() or a new value starts it again",
    "execution_control.agent_stop.StopControl.kill": "an agent stops; only resume() starts it again",
    "tool_gateway.call_gateway.State.kill": "the same, and closes the requests of the agent that wait",
    "model_gateway.model_routing.disable_model": "a model stops; only enable_model() starts it again",
    "nonhuman_identity.agent_identities.revoke_agent": "an identity stops; only end_revocation() starts it again",
    "ai_asset_registry.asset_intake.close_risk": "takes back an acceptance, the gap is open again",
    "component_trust.artifact_registry.revoke": "a component stops; the same version never comes back, and only rollback() puts an older one on a device",
    "decision_review.decision_records.drop_reviews": "discards what people who left began; the decision waits for somebody else",
    "endpoint_inventory.device_registry.end_batch": "no more computers can join; only issue_batch() makes a new passphrase",
    "human_approval.task_identity.revoke": "a job stops; only issue() gives it a new credential",
    "incident_response.alert_triage.lower": "takes back the leave to close alerts; only set_level() gives it",
}
# Nobody can ask at this place, and nothing is granted or resumed here. The value says why
NO_DECISION = {
    # a program proves itself with a secret or a token of its own
    "action_verification.budget_ledger.reserve": "token of the agent, inside what a person granted", "action_verification.budget_ledger.submit": "token and one-time ticket",
    "action_verification.out_of_band.redeem": "one-time ticket of a released request", "nonhuman_identity.agent_identities.issue": "client secret, or the token of a workload that a person bound",
    "nonhuman_identity.company_login.finish": "a code of the identity provider and the state of this browser, once",
    "endpoint_inventory.report_store.receive": "signature of the device", "endpoint_inventory.report_store.receive_events": "signature of the device",
    "endpoint_inventory.device_registry.join": "a token that an admin made; the computer must be in the list and not have joined before",
    "endpoint_inventory.collector_health.reported": "after the signature was checked", "endpoint_inventory.collector_health.failed": "after the signature was checked",
    "endpoint_inventory.collector_health.refused": "keeps that a signature was wrong, and changes nothing else",
    "endpoint_inventory.device_registry.seen": "after the signature was checked", "human_approval.reviewers.authenticate": "this is the question",
    "human_approval.reviewers.recover": "the code that only this admin has, once",
    # somebody asks for something, another person decides
    "action_verification.out_of_band.request": "a request", "ai_asset_registry.asset_intake.add": "a declaration, approve() decides",
    "ai_asset_registry.asset_intake.change": "a declaration; every change that matters ends the approval", "ai_asset_registry.asset_intake.record_check": "a result, the approver sees where it is from",
    "decision_review.decision_records.appeal": "a request", "nonhuman_identity.agent_identities.request_jit": "a request", "nonhuman_identity.company_login.begin": "somebody wants to log in, finish() decides", "phishing_response.mail_reports.report": "anybody reports",
    "phishing_response.mail_reports.fell": "signed mark of the drill", "tool_gateway.call_gateway.State.request": "a request", "component_trust.package_check.check": "a result of the check",
    "component_trust.imported_verdicts.take": "signature of the key that the caller names; it only refuses more, and forget() asks a person",
    "component_trust.component_scan.scan_path": "the result of a scan, to use it again", "component_trust.quarantined_install.lock_put": "what stands where, after the scan or a person let it in",
    # does part of its work without a person, and that part only makes things stricter: the tests below
    "content_protection.retrieval_access.ingest": "new content waits in quarantine", "content_protection.retrieval_access.sync_acl": "only takes readers away",
    "component_trust.artifact_registry.sync": "takes from a device what was revoked, and puts back only what a person who logged in named in rollback()",
    # what the products write down while they run
    "content_protection.retrieval_access.answer": "where an answer came from", "content_protection.retrieval_access.remember": "memory of one person", "content_protection.retrieval_access.forget": "memory of one person",
    "configuration_checks.vulnerabilities.vulnerability_update.update": "public data, not a decision: the log has the source and who ran it, and a loss of half of the records is refused without --force and then named in the log",
    "content_protection.retrieval_access.waiting": "moves marks of an older version",
    **{f"conversation_records.conversation_sessions.{x}": "what happened in a conversation" for x in ("follow", "record", "release")},
    "conversation_records.conversation_sessions.purge": "deletes what is past its date", "credential_management.credential_vault.grant": "the list of agents was given with put()",
    "credential_management.credential_vault.look_external": "the fingerprint of what the external vault holds, as a lease writes it down; a value that was replaced becomes open work",
    "decision_review.decision_records.monitor": "goes to manual by itself", "decision_review.decision_records.seed": "test cases for the reviewers", "decision_review.decision_records.submit": "a result of the model",
    "coding_agent_hooks.client_events.before_stop": "what the hook saw", "development_review.code_audit.run": "a result", "development_review.coding_standard.record": "a result",
    "development_review.merge_request_audit.audit": "a result", **{f"development_review.gitlab_adapter.{x}": "the queue" for x in ("again", "claim", "enqueue", "serve", "step")},
    "development_review.unfinished_audit.keep": "a result: an audit that did not finish is run again", "development_review.unfinished_audit.step": "runs the audit again; whether the change may be merged says the policy of the administrator",
    "development_review.finding_objections.add": "a request of a developer, answer() decides", **{f"development_review.finding_objections.{x}": "which comments were written" for x in ("told", "untold")},
    "endpoint_inventory.endpoint_alerts.update": "an alert", "endpoint_inventory.snapshot_history.save": "a snapshot", "execution_isolation.network_egress.Proxy.serve_client": "a connection",
    "credential_proxy.proxy_service.charge": "counts the requests of an agent whose token was checked",
    **{f"execution_control.agent_stop.StopControl.{x}": "order and effect of a stop" for x in ("begin", "end", "number", "stop_effect")}, "execution_control.agent_stop.import_old_stops": "an older version",
    **{f"incident_response.{x}": "an alert or a suggestion" for x in ("alert_triage.replay", "alert_triage.run", "alert_triage.sample", "event_detection.run", "event_detection.reopen", "violation_cases.run")},
    "incident_response.containment._snapshot": "a copy of the entries of the log for a case that a person opened",
    "incident_response.event_detection.auto_close": "only for rules that set_level() allowed", "inspection_runtime.result_outlet.keep": "a result", "inspection_runtime.result_outlet.send": "a result",
    "intrusion_decoys.contact_alerts.collect": "what a decoy counted; the login was asked for when the decoy was made", "intrusion_decoys.contact_events.record": "what a decoy counted, or a use of a decoy credential in a log",
    "inspection_runtime.state_store.Audit.verify": "how far the audit log went at a good verification",
    "inspection_runtime.state_store.db": "the transaction itself", "inspection_runtime.state_files.update": "the way for files itself",
    "tool_gateway.call_gateway.import_old_state": "an older version", "model_gateway.model_routing.handle": "a call",
    **{f"tool_gateway.call_gateway.State.{x}": "a call uses what a person approved" for x in ("allow_repeats", "consume", "repeat", "reserve", "end_repeats", "finish_drill")},
    "tool_gateway.call_gateway.State.lower_source": "only downwards", "tool_gateway.call_gateway.State.lower": "which call lowered the trust, for the approver",
    "tool_gateway.approval_notices.Notifier.once": "which notices were sent",
    **{f"tool_gateway.platform_decisions.PlatformGate.{x}": "the state of a session on another platform; the platform signs who it is" for x in ("decide", "observe")},
    "tool_gateway.call_gateway.State.stop_effect": "the effect of a stop",
}
# Part of a step of another function. The test looks at every caller: it asks, or it is a stop.
BEHIND = {"action_verification.out_of_band.cancel_for_budget", "action_verification.out_of_band.redeem_for_budget", "execution_control.stop_reasons.add",
          "execution_control.stop_reasons.clear", "execution_control.stop_reasons.lift", "inspection_runtime.state_store.start_audit_again"}

# Where a function opens a database or writes a file without state_store.db() and state_files. None of them writes into the state directory.
ELSEWHERE = {
    # a file that the person named on the command line
    **dict.fromkeys(("agent_assessment.safety_regression.arguments", "component_trust.package_proxy_rules.save", "configuration_checks.workstation.managed_baseline.arguments", "configuration_checks.repository.repository_reports.write", "configuration_checks.vulnerabilities.vulnerability_update.update", "content_labeling.labels.mark", "credential_management.credential_command._scan",
                     "development_review.coding_standard.arguments", "development_review.coding_standard.sync", "development_review.design_review.arguments", "development_review.merge_request_audit.write",
                     "human_approval.task_identity.issue", "endpoint_inventory.collector_package.build", "endpoint_inventory.device_registry.write_private", "phishing_response.mail_reports.drill",
                     "intrusion_decoys.decoy_credentials.write_private"), "an output that was asked for"),
    "inspection_runtime.result_outlet._to_file": "the file in the configuration of the administrator",
    # a folder that is thrown away afterwards
    **dict.fromkeys(("agent_assessment.external_agent_review.decoy", "agent_assessment.external_agent_review.trial", "component_trust.package_fetch._unpack", "component_trust.quarantined_install._checkout",
                     "configuration_checks.agent_runtime.runtime_assessment.in_sandbox", "execution_isolation.disposable_sandbox._canaries", "execution_isolation.disposable_sandbox._delete", "execution_isolation.disposable_sandbox._run",
                     "execution_isolation.disposable_sandbox._close"), "a temporary folder"),
    "execution_isolation.disposable_sandbox._read": "reads a file, and does not follow a link", "execution_isolation.disposable_sandbox._wait": "asks how much room the disk has",
    "credential_proxy.proxy_service.listen": "removes the old socket at the place that the person named",
    "component_trust.artifact_registry.pack": "an archive in memory", "component_trust.artifact_registry._add": "the same archive", "component_trust.artifact_registry.unpack": "a temporary folder beside the place of the component",
    "component_trust.plugin_marketplace.export": "the checkout that the person named, and a temporary folder in it",
    "component_trust.artifact_registry._place": "the folder of the client", "component_trust.quarantined_install.install_skill": "the folder of the client",
    **{f"endpoint_inventory.endpoint_collector.{x}": "the folder of the collector: it runs alone on a device, without this product" for x in ("enroll", "note")},
    **{f"intrusion_decoys.decoy_service.{x}": "the event folder of the decoy: it runs alone, without this product" for x in ("Counts.write", "Decoy._end", "Decoy.tick")},
    # no file at all, the words only look like it
    "component_trust.model_file_scan.archive": "reads a part of an archive", "content_protection.data_classification.office_text": "reads a part of an archive", "endpoint_inventory.endpoint_collector.post": "opens an address",
    "intrusion_decoys.decoy_probe.probe": "opens an address",
    "model_gateway.model_routing._Inspection.one": "replace() of the pseudonyms",
    "nonhuman_identity.gateway_login._open_browser": "opens the browser of the person",
}
# These do write state without the common way.
OLDER = {"execution_control.agent_stop.import_old_stops", "tool_gateway.call_gateway.import_old_state"}  # gate.db, the file of an older version; its rows go into adss.db

FOUND = write_functions.read(code_map.sources())


def unasked(found: dict[str, dict]) -> set[str]:
    return {k for k, v in found.items() if not v["asks"]} - STOPS.keys() - NO_DECISION.keys() - BEHIND


def test_every_function_that_writes_asks_who_or_says_why_not():
    assert not unasked(FOUND), "ask with reviewers.require() or reviewers.here()"


def test_no_list_names_a_function_that_asks_or_is_gone():
    lists = [STOPS.keys(), NO_DECISION.keys(), BEHIND]
    assert not {k for names in lists for k in names if k not in FOUND or FOUND[k]["asks"]}
    assert sum(map(len, lists)) == len(set().union(*lists))


@pytest.mark.parametrize("name", sorted(BEHIND))
def test_whoever_calls_a_part_asks(name):
    assert FOUND[name]["callers"]
    for c in FOUND[name]["callers"]:
        assert c in STOPS or c in ("action_verification.budget_ledger.submit",) or c not in FOUND[name]["callers that do not ask"], c


@pytest.mark.parametrize("name", ["add_source", "set_groups", "release", "release_batch"])
def test_what_brings_something_online_is_in_no_list(name):
    assert FOUND[f"content_protection.retrieval_access.{name}"]["asks"]


def test_a_new_function_without_a_question_is_found():
    head = "from human_approval import reviewers\nfrom inspection_runtime.state_store import db\n"
    write = "    with db('') as c:\n        c.execute('UPDATE t SET on=1')\n"
    extra = {"human_approval": "", "human_approval.reviewers": "", "inspection_runtime": "", "inspection_runtime.state_store": "", "x_tool": ""}
    body = f"{head}def bare(by):\n{write}def looks(by):\n    reviewers.get(by)\n{write}def asks(by):\n    reviewers.require(by, 'x')\n{write}def helped(by):\n    _w()\ndef _w():\n{write}"
    found = write_functions.read({**extra, "x_tool.a": body})
    assert unasked(found) == {"x_tool.a.bare", "x_tool.a.looks", "x_tool.a.helped"} and found["x_tool.a.asks"]["asks"]


# ---------- there is no other way to write ----------

DIRECT, STATE = write_functions.direct(code_map.sources()), write_functions.opens_state(code_map.sources())


def test_nothing_writes_a_file_or_opens_a_database_without_a_reason():
    assert not DIRECT.keys() - ELSEWHERE.keys() - OLDER, "state goes through state_store.db() or state_files; for another place write the reason into ELSEWHERE"
    assert not (ELSEWHERE.keys() | OLDER) - DIRECT.keys(), "gone"


def test_what_writes_elsewhere_has_no_path_in_the_state_directory():
    assert not STATE & ELSEWHERE.keys() and all(DIRECT[k] == {"sqlite3.connect"} for k in OLDER)


HEAD = """import os, shutil, sqlite3, json
from pathlib import Path
from human_approval import reviewers
from inspection_runtime import state_store, state_files
from inspection_runtime.state_store import db
from inspection_runtime.data_types import home
Q = "UPDATE state SET x=1"
VERB = "DELETE"
"""
STUBS = {"human_approval": "", "human_approval.reviewers": "", "inspection_runtime": "", "inspection_runtime.data_types": "def home(): ...", "x_tool": "", "x_tool.sql": "DROP = 'DELETE FROM t'\n",
         "inspection_runtime.state_store": "def db(s='', write=True): ...", "inspection_runtime.state_files": "def write(d, *p): ...\ndef update(f, *p): ...\ndef move_in(s, *p): ...\ndef path(*p): ..."}
with_db = lambda *lines: "def f(by, t):\n    with db('') as c:\n" + "".join(f"        {x}\n" for x in lines)
ROWS = {
    "constant": with_db("c.execute(Q)"), "variable": with_db("q = 'UPDATE t SET x=1'", "c.execute(q)"), "imported": "from .sql import DROP\n" + with_db("c.execute(DROP)"),
    "other module": "from . import sql\n" + with_db("c.execute(sql.DROP)"), "f-string": with_db("c.execute(f'{VERB} FROM {t}')"), "percent": with_db("c.execute('%s FROM t' % VERB)"),
    "format": with_db("c.execute('{} FROM t'.format(VERB))"), "join": with_db("c.execute(' '.join([VERB, 'FROM t']))"), "plus": with_db("c.execute(VERB + ' FROM t')"),
    "script": with_db("c.executescript('SELECT 1; DELETE FROM t')"), "keyword": with_db("c.execute(sql=Q)"), "one of two": with_db("c.execute('SELECT 1' if t else Q)"),
    "with": with_db("c.execute('WITH a AS (SELECT 1) DELETE FROM t')"), "comment": with_db("c.execute('-- note' + chr(10) + Q)"), "from a call": with_db("c.execute(t.sql())"), "loop": with_db("for q in ('SELECT 1', Q):", "    c.execute(q)"),
    "cursor": with_db("c.cursor().execute(Q)"), "bound method": with_db("run = c.execute", "run('SELECT 1')"), "getattr": with_db("getattr(c, 'execute')(Q)"), "drop": with_db("c.execute('DROP TABLE t')"),
    "pragma": with_db("c.execute('PRAGMA user_version=3')"), "database under another name": "def f():\n    with state_store.db() as c:\n        c.execute(Q)\n",
    "lambda": "f = lambda c: c.execute(Q)\n", "under if": "if Q:\n    def f(c):\n        c.execute(Q)\n", "class in a class": "class A:\n    class B:\n        def f(self, c):\n            c.execute(Q)\n",
    "nobody calls the private one": "def _f(c):\n    c.execute(Q)\n", "state file": "def f():\n    state_files.write('x', 'a.json')\n", "state file, named": "from inspection_runtime.state_files import update as f2\ndef f():\n    f2(str, 'a')\n",
}


@pytest.mark.parametrize("name", ROWS)
def test_every_way_to_write_a_row_is_seen(name):
    found = write_functions.read({**STUBS, "x_tool.a": HEAD + ROWS[name]})
    assert [k for k in unasked(found) if k.startswith("x_tool.a.")], name


@pytest.mark.parametrize("body", [with_db("c.execute('SELECT 1')"), with_db("q, a = 'SELECT x FROM t', []", "if t:", "    q, a = f'{q} WHERE y=?', [t]", "c.execute(f'{q} ORDER BY x', a)"),
                                  with_db("c.execute('WITH a AS (SELECT 1) SELECT * FROM a')"), with_db("c.execute('PRAGMA table_info(t)')"), "def f():\n    return state_files.path('a').read_text()\n"])
def test_reading_is_not_writing(body):
    assert not {k for k in write_functions.read({**STUBS, "x_tool.a": HEAD + body}) if k.startswith("x_tool")}


def test_a_write_through_a_helper_of_another_module_is_seen():
    """The first sample of the reviewer, and a helper that runs what it is given: then the functions that give it something write."""
    found = write_functions.read({**STUBS, "x_tool.a": HEAD + "from . import other\ndef public():\n    other.mutate()\n", "x_tool.other": HEAD + "def mutate():\n    with db('') as c:\n        c.execute('UPDATE state SET x=1')\n"})
    assert unasked(found) == {"x_tool.other.mutate"} and found["x_tool.other.mutate"]["callers"] == ["x_tool.a.public"]
    found = write_functions.read({**STUBS, "x_tool.a": HEAD + "from . import other\ndef public():\n    other.run(Q)\n", "x_tool.other": HEAD + "def run(sql):\n    with db('') as c:\n        c.execute(sql)\n"})
    assert unasked(found) == {"x_tool.other.run", "x_tool.a.public"}


FILES = {
    "write_text": "Path('state.json').write_text('x')", "in the state directory": "(home() / 'x').write_bytes(b'x')", "open": "open('x', 'w')", "open mode": "open('x', mode='a')", "open unknown mode": "open('x', m)",
    "open plus": "open('x', 'r+')", "Path.open": "Path('x').open('w')", "io": "__import__\n    import io\n    io.open('x', 'w')", "os.open": "os.open('x', os.O_WRONLY)", "os.replace": "os.replace('a', 'b')", "os from": "from os import replace as put\n    put('a', 'b')",
    "Path.replace": "Path('a').replace(Path('b'))", "unlink": "Path('a').unlink()", "bound": "w = Path('a').write_text\n    w('x')", "getattr": "getattr(Path('a'), 'write_text')('x')", "shutil": "shutil.copy('a', 'b')", "shutil as": "import shutil as s\n    s.move('a', 'b')",
    "database": "sqlite3.connect('x.db')", "database from": "from sqlite3 import connect\n    connect('x')", "database as": "import sqlite3 as d\n    d.connect('x')", "shelve": "import shelve\n    shelve.open('x')", "dbm": "import dbm\n    dbm.open('x', 'c')", "json": "json.dump({}, open('x', 'w'))",
}


@pytest.mark.parametrize("name", FILES)
def test_every_other_way_to_write_is_seen(name):
    assert write_functions.direct({**STUBS, "x_tool.a": HEAD + f"def f(m):\n    {FILES[name]}\n"}).get("x_tool.a.f"), name


@pytest.mark.parametrize("body", ["open('x').read()", "open('x', 'rb')", "Path('x').open('rb')", "os.open('x', os.O_RDONLY | os.O_NOFOLLOW)", "'a b'.replace('a', 'b')", "shutil.which('git')", "Path('x').read_text()", "os.path.join('a', 'b')"])
def test_reading_a_file_is_no_other_way(body):
    assert not write_functions.direct({**STUBS, "x_tool.a": HEAD + f"def f(m):\n    {body}\n"})


def test_a_reason_for_another_place_does_not_cover_the_state_directory():
    body = "def _at() -> Path:\n    return home() / 'x'\ndef f():\n    _at().write_text('x')\ndef g():\n    state_files.path('x').write_text('y')\ndef h():\n    Path(os.environ['ADSS_HOME'], 'x').write_text('y')\n"
    assert {"x_tool.a.f", "x_tool.a.g", "x_tool.a.h"} <= write_functions.opens_state({**STUBS, "x_tool.a": HEAD + body})


# ---------- the same while it runs ----------

@pytest.fixture
def alone(monkeypatch):
    for pid, role in (("sec", "security"), ("ann", "employee")):
        seed(pid, pid, role, "1", "correct horse battery")
    credential_vault.put("k", "value-of-k", ["bot"])
    retrieval_access.add_source("wiki", "main", "T2", "ann")
    retrieval_access.set_groups("ann", "main", ["all"])
    retrieval_access.ingest("wiki", "a", "annual leave is ten days", ["group:all"], "D-1")
    signed_out(monkeypatch)


STARTS = {
    "put": lambda: credential_vault.put("k2", "x", ["bot"]), "rollback": lambda: credential_vault.rollback("k"), "enable": lambda: credential_vault.enable("k", "sec"),
    "confirm": lambda: credential_vault.confirm_revoked("x"), "purge": lambda: credential_vault.purge_tenant("x"), "revocation": lambda: credential_vault.begin_revocation("k"), "vault owner": lambda: credential_vault.change_owner("k", "ann"),
    "identity": lambda: agent_identities.create("a", "x", "ann", {}), "identity owner": lambda: agent_identities.change_owner("a", "ann"), "task": lambda: offboarding.add_task("t", "a", "ann", "x"),
    "source": lambda: retrieval_access.add_source("web", "main", "T1", "ann"), "more trust": lambda: retrieval_access.add_source("wiki", "main", "T1", "ann"),
    "groups": lambda: retrieval_access.set_groups("ann", "main", ["all", "board"]), "model": lambda: model_routing.enable_model("m", "sec"), "agent": lambda: StopControl().resume("bot", "sec"),
    "release": lambda: retrieval_access.release("D-1", "sec"), "close": lambda: event_detection.close("x", "sec", "x"),
}


@pytest.mark.parametrize("name", STARTS)
def test_a_name_without_a_login_starts_nothing(alone, name):
    with pytest.raises(reviewers.PeopleError, match="登录"):
        STARTS[name]()


def test_a_login_counts_for_an_hour_in_this_state_directory_only(alone, monkeypatch, tmp_path):
    with pytest.raises(reviewers.PeopleError, match="口令错误"):
        reviewers.sign_in("sec", "wrong")
    assert not reviewers.logged_in("sec")
    reviewers.sign_in("sec", "correct horse battery")
    assert reviewers.require("sec", "x", "security")["id"] == "sec" == reviewers.here("x", "admin", "security")
    with pytest.raises(reviewers.PeopleError, match="ann 没有在这里登录"):
        reviewers.require("ann", "x")
    with pytest.raises(reviewers.PeopleError, match="角色是 finance"):
        reviewers.here("x", "finance")
    now = reviewers.time.time()
    monkeypatch.setattr(reviewers.time, "time", lambda: now + reviewers.LOGIN_SECONDS + 1)
    assert not reviewers.logged_in("sec") and not reviewers.present()
    monkeypatch.setattr(reviewers.time, "time", lambda: now)
    monkeypatch.setenv("ADSS_HOME", str(tmp_path / "other"))
    assert not reviewers.logged_in("sec")


def test_the_terminal_counts_only_while_there_is_no_directory(monkeypatch):
    signed_out(monkeypatch)
    monkeypatch.setattr(reviewers, "at_terminal", lambda: True)
    assert reviewers.here("x") == reviewers.account()
    seed("sec", "sec", "security", "1", "correct horse battery")
    reviewers.sign_out()
    with pytest.raises(reviewers.PeopleError, match="需要先登录"):
        reviewers.here("x")


def test_an_import_without_a_person_puts_nothing_online_and_widens_nothing(alone, monkeypatch):
    state = lambda: {d["id"]: (d["state"], d["acl"]) for d in retrieval_access.docs()}
    same = lambda **kw: retrieval_access.ingest(**{"source": "wiki", "title": "a", "text": "annual leave is ten days", "acl": ["group:all"], "doc_id": "D-1"} | kw)["state"]
    retrieval_access.add_source("wiki", "main", "T2", "ann")  # the nightly import says the same again
    retrieval_access.set_groups("ann", "main", ["all"])
    assert same() == "online" and same(doc_id="D-2", text="another text about travel") == "quarantine"
    r = retrieval_access.sync_acl("wiki", {"D-1": ["group:all", "group:guests"], "D-2": ["group:all"]})
    assert r["wider"] == ["D-1"] and state()["D-1"] == ("online", '["group:all"]')
    assert same(acl=["group:all", "group:guests"]) == "quarantine"
    retrieval_access.set_groups("ann", "main", [])
    reviewers.sign_in("sec", "correct horse battery")
    assert same(doc_id="D-3", text="a third text about lunch") == "online"


# ---------- stops ----------

ORDERS = {
    "content_protection.retrieval_access.take_down": lambda i: retrieval_access.take_down("D-1", "x"), "credential_management.credential_vault.disable": lambda i: credential_vault.disable("k", "x"),
    "execution_control.agent_stop.StopControl.kill": lambda i: StopControl().kill(f"bot{i}", "x"), "tool_gateway.call_gateway.State.kill": lambda i: State().kill(f"bot{i}", "x"),
    "model_gateway.model_routing.disable_model": lambda i: model_routing.disable_model(f"m{i}", "x"),
    "component_trust.artifact_registry.revoke": lambda i: artifact_registry.revoke(f"c{i}", None, "x"),
}


@pytest.mark.parametrize("name", sorted(ORDERS))
def test_a_stop_needs_nobody_and_says_which_account_did_it(alone, name):
    ORDERS[name](1)
    e = Audit().read()[-1]
    assert e["account"] == reviewers.account() and e["time"] and e["reason"] == "x"


def test_every_stop_writes_the_account():
    trees = code_map.read(code_map.sources())
    for name in STOPS.keys() - {"tool_gateway.call_gateway.State.kill"}:  # it calls the one of StopControl
        module, function = next((name[:len(m)], name[len(m) + 1:].split(".")[-1]) for m in sorted(trees, key=len, reverse=True) if name.startswith(m + "."))
        f = next(n for n in ast.walk(trees[module].tree) if isinstance(n, ast.FunctionDef) and n.name == function)
        assert "account=reviewers.account()" in ast.unparse(f), name


def test_many_stops_in_a_few_minutes_are_an_alert_and_a_containment_case_is_not(alone):
    def alerts():
        return [a for a in event_detection.run() if a["rule"] == "UC-39"]
    for i in range(4):
        model_routing.disable_model(f"m{i}", "x")
    for i in range(6):
        model_routing.disable_model(f"c{i}", "CASE-1", case="CASE-1")
    assert not alerts()
    State().kill("bot", "x")
    assert [(a["group"], a["count"]) for a in alerts()] == [(reviewers.account(), 5)]


def test_components_revoked_in_containment_cases_do_not_count_and_others_do(alone, monkeypatch):
    def alerts():
        return [(a["group"], a["count"]) for a in event_detection.run() if a["rule"] == "UC-39"]
    monkeypatch.setattr(containment, "_in_registry", lambda name: True)
    reviewers.sign_in("sec", "correct horse battery")
    for i in range(6):
        containment.run("bad-component", {"component": f"c{i}"}, "sec")
    revoked = [e for e in Audit().read() if e["event"] == "registry_revoke"]
    assert len(revoked) == 6 and all(e["case"].startswith("CASE") for e in revoked) and not alerts()
    for i in range(5):
        artifact_registry.revoke(f"d{i}", None, "x")
    assert alerts() == [(reviewers.account(), 5)]
