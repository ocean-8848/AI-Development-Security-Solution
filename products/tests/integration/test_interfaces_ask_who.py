"""Every step for which a command asks who somebody is: the function behind it asks too, so code that skips the command gets the same answer.
What this does not stop is code that writes the state directory itself, see chapter 19 of the handbook."""
import pytest

from action_verification import budget_ledger, out_of_band
from ai_asset_registry import asset_intake
from component_trust import artifact_registry, imported_verdicts, package_check, plugin_marketplace, verdict_exchange
from content_protection import retrieval_access
from credential_management import credential_vault
from decision_review import decision_records
from development_review import code_audit, finding_objections, gitlab_adapter, merge_request_audit
from endpoint_inventory import approved_standard, collector_health, device_registry, removal_cases, snapshot_history
from execution_control.agent_stop import StopControl
from human_approval import result_retry, reviewers, task_identity
from incident_response import alert_triage, containment, event_detection, violation_cases
from inspection_runtime.state_store import Audit
from model_gateway import gateway_keys, model_routing
from nonhuman_identity import agent_identities, application_grants, offboarding, person_rights
from phishing_response import mail_reports
from security_policies import generated_code_inspection, tool_call_policy
from tool_gateway import call_gateway, shared_mcp_gateway
from tool_testing import commands
from tool_testing.people import seed, signed_out
from tool_testing.places import TOOLS

EXAMPLE = TOOLS / "examples/shared-mcp-gateway.yaml"
nothing = lambda _: []

# The command, and the function behind it with the id of the caller. Nothing that these name exists: who asks is checked first
ANYBODY = {
    "action-verification approve": lambda who: out_of_band.approve("x", who),
    "action-verification callback": lambda who: out_of_band.callback("x", who, "phone", "confirmed"),
    "action-verification freeze": lambda who: out_of_band.freeze("x", who, "x"),
    "action-verification release": lambda who: out_of_band.release("x", who),
    "ai-asset-registry accept-risk": lambda who: asset_intake.accept_risk("x", "x", "x", "x", who, 1),
    "ai-asset-registry approve": lambda who: asset_intake.approve("x", who),
    "ai-asset-registry reject": lambda who: asset_intake.set_state("x", "rejected", who),
    "ai-asset-registry retire": lambda who: asset_intake.set_state("x", "retired", who),
    "ai-asset-registry sign-risk": lambda who: asset_intake.sign_risk("x", who),
    "decision-review review": lambda who: decision_records.open_case("x", who),
    "decision-review stop": lambda who: decision_records.switch("x", False, who, "x"),
    "incident-response detection affected": lambda who: event_detection.affect("x", ["x"], who),
    "incident-response detection close": lambda who: event_detection.close("x", who, "x"),
    "incident-response detection settle": lambda who: event_detection.settle("x", "x", who, "x", "x"),
    "incident-response detection improve": lambda who: event_detection.improve("x", who, "x", "x"),
    "incident-response detection improved": lambda who: event_detection.improved("x", who, "x"),
    "nonhuman-identity offboarding stop": lambda who: offboarding.stop("task", "x", who, "x"),
    "nonhuman-identity agent approve-jit": lambda who: agent_identities.approve_jit("x", who),  # the roles: test_governance.py
    "nonhuman-identity offboarding transfer": lambda who: offboarding.transfer("task", "x", "sec", who),  # also the owner
    "phishing-response close": lambda who: mail_reports.close("x", who, "benign"),
    "tool-gateway policy approve": lambda who: call_gateway.State().resolve("x", True, who),
    "tool-gateway policy pin": lambda who: call_gateway.write_pins(tool_call_policy.Policy.load(TOOLS / "examples/tool-call-policy.yaml"), {"s": {"t": "x"}}, who, "WARN"),
    "tool-gateway policy store-empty": lambda who: call_gateway.State().empty_store("x", who),
    "tool-gateway policy task": lambda who: call_gateway.State().start_task("x", who),
    "tool-gateway shared-mcp task": lambda who: shared_mcp_gateway.start_task(call_gateway.State(), "x", who, client="x"),
    "tool-gateway shared-mcp task-end": lambda who: shared_mcp_gateway.end_task("x", who),
    "tool-gateway shared-mcp token-put": lambda who: shared_mcp_gateway.put_personal(shared_mcp_gateway.Catalog.load(EXAMPLE), "jira", who, "x" * 20),
    "component-trust registry rollback": lambda who: artifact_registry.rollback("x", "x", who),  # the owner or security, see test_posture.py
    "component-trust registry submit": lambda who: artifact_registry.submit(TOOLS / "x", "1.0.0", who),
    "component-trust registry transfer": lambda who: artifact_registry.transfer("x", "sec", who),
    "credential-proxy token": agent_identities.user_token,  # with --user: a token for the agent in the name of this person
    "development-review code judge": lambda who: code_audit.judge("x", who, True, "x"),
}
IN_A_ROLE = {
    "tool-gateway approvals activate": lambda who: call_gateway.State().set_rules({"approve": {}, "daily_limit": 1}, who),
    "tool-gateway approvals off": lambda who: call_gateway.State().set_rules(None, who),
    "development-review code accept-gaps": lambda who: code_audit.accept_gaps("x", who, "x"),
    "development-review code sign": lambda who: code_audit.sign("x", who),
    "development-review merge-request accept-gaps": lambda who: merge_request_audit.accept_gaps("x", who, "x"),
    "development-review merge-request answer-objection": lambda who: finding_objections.answer("x", who, True, "x"),
    "action-verification budget grant": lambda who: budget_ledger.grant(who, "x", "x", "x", "CNY", 1, 1, "2099-01-01"),
    "action-verification budget reconcile": lambda who: budget_ledger.reconcile("x", "paid", who, "x"),
    "action-verification budget revoke": lambda who: budget_ledger.revoke("x", who),
    "action-verification confirm-contact": lambda who: out_of_band.confirm_contact("x", who),
    "action-verification contact": lambda who: out_of_band.set_contact("x", "010-12345678", who),
    "component-trust package accept": lambda who: package_check.accept("npm", "x", None, who, 1),
    "component-trust package refuse": lambda who: package_check.refuse("npm", "x", None, "x", who),
    "component-trust verdicts export": verdict_exchange.export,
    "component-trust verdicts forget": lambda who: imported_verdicts.forget("x", who),
    "content-protection intent payment-address": lambda who: generated_code_inspection.register_address("0x52908400098527886E0F7030069857D2E4169EE7", "x", who),
    "content-protection intent timeline": lambda who: reviewers.two_people(who, "sec", "x", "x", "x", "security", "admin"),
    "content-protection retrieval release": lambda who: retrieval_access.release("x", who),
    "content-protection retrieval release-batch": lambda who: retrieval_access.release_batch("x", who, ["x"]),
    "credential-management enable": lambda who: credential_vault.enable("x", who),
    "endpoint-inventory affected": device_registry.may_see_names,
    "endpoint-inventory approved-standard": lambda who: approved_standard.approve(TOOLS / "x", who),
    "endpoint-inventory coverage": device_registry.may_see_names,
    "endpoint-inventory enroll": lambda who: device_registry.enroll("x", "x", "https://x", TOOLS / "x", who),
    "endpoint-inventory expected-devices": lambda who: device_registry.expect("device,person\nx,x\n", who),
    "endpoint-inventory approved-collector": lambda who: collector_health.approve(TOOLS / "x", who),
    "endpoint-inventory approved-collector --remove": lambda who: collector_health.remove("a" * 64, who),
    "endpoint-inventory contacts": lambda who: removal_cases.contacts("person,contact\nx,x\n", who),
    "endpoint-inventory enrollment-batch issue": lambda who: device_registry.issue_batch("x", 1, 1, who),
    "endpoint-inventory enrollment-tokens": lambda who: device_registry.issue_tokens(TOOLS / "x", 1, who),
    "endpoint-inventory removal export": device_registry.may_see_names,
    "endpoint-inventory removal mark": lambda who: removal_cases.mark("x", ["x"], "notified", who),
    "endpoint-inventory removal notify": lambda who: removal_cases.notify("x", who),
    "endpoint-inventory removal show": device_registry.may_see_names,
    "endpoint-inventory removal start": lambda who: removal_cases.start("npm:x", "", who),
    "endpoint-inventory reader": lambda who: device_registry.add_reader("x", 1, who, ("coverage",)),
    "endpoint-inventory reader --remove": lambda who: device_registry.remove_reader("x", who),
    "endpoint-inventory retest": lambda who: snapshot_history.retest(1, who),
    "endpoint-inventory revoke-device": lambda who: device_registry.revoke("x", who),
    "incident-response containment done": lambda who: containment.finish("x", 1, who, "x"),
    "incident-response containment run": lambda who: containment.run("contain-agent", {"agent": "x"}, who),
    "incident-response containment start": lambda who: containment.respond("x", who),
    "incident-response containment undo": lambda who: containment.undo("x", who),
    "incident-response containment verify": lambda who: containment.verify("x", who),
    "incident-response triage level": lambda who: alert_triage.set_level("UC-01", "auto", who),
    "incident-response triage review": lambda who: alert_triage.review("x", who, "benign", "x"),
    "incident-response violation-cases review": lambda who: violation_cases.review("x", who, "false_positive", "x"),
    "incident-response violation-cases reveal": lambda who: violation_cases.reveal("x", who, "sec", "x"),
    "model-gateway gateway-key block": lambda who: gateway_keys.block("x", who, "x"),
    "model-gateway gateway-key status": lambda who: reviewers.require(who, "x", *gateway_keys.ROLES),
    "model-gateway gateway-key unblock": lambda who: gateway_keys.unblock("x", who),
    "model-gateway enable": lambda who: model_routing.enable_model("x", who),
    "nonhuman-identity agent bind-workload": lambda who: agent_identities.bind_workload("x", "https://x", "a", "b", who),
    "nonhuman-identity agent unbind-workload": lambda who: agent_identities.unbind_workload("x", who),
    "nonhuman-identity application-grants import-check": lambda who: application_grants.import_check(TOOLS / "x", "x", 1, who),
    "nonhuman-identity application-grants import-entra": lambda who: application_grants.import_entra([], [], [], "x", 1, who),
    "nonhuman-identity application-grants import-google": lambda who: application_grants.import_google(TOOLS / "x", "x", 1, who),
    "nonhuman-identity application-grants list": lambda who: reviewers.require(who, "x", *application_grants.DECIDERS),  # with --names
    "nonhuman-identity application-grants remove": lambda who: application_grants.remove("google", "x", "x", who),
    "nonhuman-identity person-rights grant": lambda who: person_rights.grant_user("x", "https://x", ["a"], who),
    "nonhuman-identity person-rights remove": lambda who: person_rights.grant_user("x", "https://x", ["a"], who, True),
    "nonhuman-identity agent restore": lambda who: agent_identities.restore("x", who),
    "nonhuman-identity offboarding exempt": lambda who: reviewers.accept_absent_owner("task", "x", "own", who, 1, "x"),
    "human_approval.result_retry": lambda who: result_retry.retry(who),
    "reviewer-directory add": lambda who: reviewers.add("new", "new", "admin", "1", "correct horse battery", by=who),
    "reviewer-directory change-role": lambda who: reviewers.change_role("ann", "admin", who, nothing),
    "reviewer-directory recovery-code": reviewers.recovery_code,
    "reviewer-directory reset-passphrase": lambda who: reviewers.reset_passphrase("sec", "correct horse battery", who),
    "reviewer-directory task-identity issue": lambda who: task_identity.issue("x", "endpoint-inventory expected-devices /x", "0-1", 1, TOOLS / "x", who),
    "reviewer-directory deactivate": lambda who: reviewers.deactivate("sec", who, nothing),
    "tool-gateway policy resume": lambda who: StopControl().resume("x", who),
}
# Commands with such an argument that need no leave, or that another list covers
OTHERS = {
    # The function takes no name: it asks who logged in in this process, see tests/architecture/test_writes_ask_who.py
    **{x: "reviewers.here()" for x in ("content-protection sensitive-data register", "content-protection sensitive-data register-table", "content-protection retrieval load", "credential-management put",
       "credential-management rollback", "credential-management confirm-revocation", "credential-management link-external", "credential-management purge-tenant",
       "credential-management revoke-at-provider", "credential-management add-place", "credential-management confirm-place", "credential-management remove-place", "decision-review define",
       "nonhuman-identity agent create", "nonhuman-identity offboarding add-task", "phishing-response drill", "tool-gateway policy verify",
       "intrusion-decoys credentials issue", "intrusion-decoys credentials withdraw", "intrusion-decoys bundle")},
    "action-verification request": "anybody asks, somebody else approves", "action-verification budget reserve": "an agent asks, within what was granted",
    "action-verification budget submit": "with the token of the reservation", "action-verification budget report": "reads",
    "ai-asset-registry update": "a declaration of a person who logs in, and what matters goes back to review; see packages/ai-asset-registry/tests/test_supplier_impact.py",
    "component-trust package-proxy-rules": "only a file that blocks less needs a person of security, see packages/component-trust/tests/test_package_proxy_rules.py",
    "ai-asset-registry add": "a declaration, a person approves it", "content-protection retrieval search": "reads with the rights of this person",
    "content-protection retrieval ask": "reads with the rights of this person", "phishing-response report": "anybody reports",
    "tool-gateway policy reject": "without approval rules anybody refuses a call; with them see packages/tool-gateway/tests/test_approval_page.py",
    "tool-gateway platform-decisions session": "a number for a new conversation, for a user that the platform knows; it gives no right",
    # A name must be logged in; without one the function asks who is here. The tests are below
    **{x: "reviewers.here()" for x in ("component-trust registry install", "component-trust marketplace export", "development-review merge-request setup", "endpoint-inventory assign")},
    **{f"component-trust registry {x}": "the component must exist first, see below" for x in ("publish", "renew")},
    "content-protection content-policy check": "tries the policy as it would be for this person, and changes nothing",
    "development-review changes": "development-review has its own tests",
}


@pytest.fixture(autouse=True)
def staff():
    for pid, role in (("adm", "admin"), ("sec", "security"), ("ann", "employee")):
        seed(pid, pid, role, "1", "correct horse battery")


@pytest.mark.parametrize("name", sorted(ANYBODY | IN_A_ROLE))
def test_nobody_is_refused(name):
    for who in ("", None, "nobody", "agent:refund"):
        with pytest.raises(reviewers.PeopleError):
            (ANYBODY | IN_A_ROLE)[name](who)


@pytest.mark.parametrize("name", sorted(IN_A_ROLE))
def test_a_person_without_the_role_is_refused(name):
    with pytest.raises((ValueError, PermissionError), match="角色|只有|审批人|例外|人员"):
        IN_A_ROLE[name]("ann")
    assert reviewers.get("ann")["role"] == "employee" and reviewers.active("sec") and not reviewers.active("new")


def test_nobody_gives_himself_another_role():
    with pytest.raises(reviewers.PeopleError, match="自己的角色"):
        reviewers.change_role("adm", "security", "adm", nothing)


def test_every_command_that_asks_who_is_in_a_list():
    found = set()

    def walk(p, name):
        if {"--by", "--approver", "--user"} & {o for a in p._actions for o in a.option_strings}:
            found.add(name)
        for k, sub in commands.subcommands(p).items():
            walk(sub, f"{name} {k}")
    for program in commands.PROGRAMS:
        walk(commands.parser(program), program)
    listed = ANYBODY.keys() | IN_A_ROLE.keys() | OTHERS.keys()
    assert not found - listed, "a new command: put the function behind it in a list"
    assert not OTHERS.keys() - found, "a command that is gone"


# ---------- a name is not a login ----------

HOOK, SECRET = "https://audit.corp.example/gitlab/webhook", "s" * 16
STARTS = {
    "registry submit": lambda: artifact_registry.submit(TOOLS / "x", "1.0.0", "sec"), "registry publish": lambda: artifact_registry.publish("x", "1.0.0", "sec"),
    "registry install": lambda: artifact_registry.install("x", None, "claude", TOOLS / "x"), "registry install by": lambda: artifact_registry.install("x", None, "claude", TOOLS / "x", user="sec"),
    "registry renew": lambda: artifact_registry.renew("x", "sec"), "registry rollback": lambda: artifact_registry.rollback("x", "x", "sec"), "registry transfer": lambda: artifact_registry.transfer("x", "ann", "sec"),
    "marketplace export": lambda: plugin_marketplace.export(TOOLS / "x", "x", "x"), "package accept": lambda: package_check.accept("npm", "x", None, "sec", 1), "package refuse": lambda: package_check.refuse("npm", "x", None, "x", "sec"),
    "code judge": lambda: code_audit.judge("x", "sec", True, "x"), "code accept-gaps": lambda: code_audit.accept_gaps("x", "sec", "x"), "code sign": lambda: code_audit.sign("x", "sec"),
    "merge-request setup": lambda: gitlab_adapter.setup(None, ["1"], HOOK, SECRET, apply=True), "merge-request undo": lambda: gitlab_adapter.undo(None, ["1"], HOOK),
    "enroll": lambda: device_registry.enroll("x", "x", "https://x", TOOLS / "x", "adm"), "expected-devices": lambda: device_registry.replace({"x": "x"}, "adm"),
    "reader": lambda: device_registry.add_reader("x", 1, "adm", ("coverage",)), "reader --remove": lambda: device_registry.remove_reader("x", "adm"),
    "approved-collector": lambda: collector_health.approve(TOOLS / "x", "adm"), "contacts": lambda: removal_cases.contacts("person,contact\nx,x\n", "adm"),
    "enrollment-batch": lambda: device_registry.issue_batch("x", 1, 1, "adm"), "enrollment-tokens": lambda: device_registry.issue_tokens(TOOLS / "x", 1, "adm"),
    "removal start": lambda: removal_cases.start("npm:x", "", "sec"), "removal mark": lambda: removal_cases.mark("x", ["x"], "notified", "sec"), "removal notify": lambda: removal_cases.notify("x", "sec"),
    "recovery-code": lambda: reviewers.recovery_code("adm"), "reset-passphrase": lambda: reviewers.reset_passphrase("sec", "correct horse battery", "adm"),
    "task-identity issue": lambda: task_identity.issue("x", "endpoint-inventory expected-devices /x", "0-1", 1, TOOLS / "x", "adm"),
    "revoke-device": lambda: device_registry.revoke("x", "adm"), "assign": lambda: snapshot_history.assign("x", "x", "x", "2099-01-01"), "retest": lambda: snapshot_history.retest(1, "sec"),
    "result_retry": lambda: result_retry.retry("sec"), "link-external": lambda: credential_vault.link_external("x", "x", "x", ["x"]),
    "bind-workload": lambda: agent_identities.bind_workload("x", "https://x", "a", "b", "sec"), "unbind-workload": lambda: agent_identities.unbind_workload("x", "sec"),
    "person-rights grant": lambda: person_rights.grant_user("role:employee", "https://x", ["a"], "sec"), "person-rights remove": lambda: person_rights.grant_user("role:employee", "https://x", ["a"], "sec", True),
}


@pytest.mark.parametrize("name", STARTS)
def test_a_name_without_a_login_changes_nothing(monkeypatch, name):
    signed_out(monkeypatch)
    before = len(Audit().read())
    with pytest.raises(reviewers.PeopleError, match="登录"):
        STARTS[name]()
    assert len(Audit().read()) == before


@pytest.mark.parametrize("name", ["merge-request setup", "merge-request undo", "assign"])
def test_an_employee_who_is_here_has_not_the_role(monkeypatch, name):
    signed_out(monkeypatch)
    reviewers.sign_in("ann", "correct horse battery")
    with pytest.raises(reviewers.PeopleError, match="登录，角色是"):
        STARTS[name]()


def test_approval_rules_are_changed_and_used_only_by_a_person_who_logged_in(monkeypatch):
    """Turning the rules on, changing them, turning them off, approving and refusing: a name in the call is not enough for any of them."""
    state, rules = call_gateway.State(), {"approve": {"R2": {"roles": ["employee"], "self": True}}, "url": "https://x"}
    state.set_rules(rules, "sec")
    for who in ("", None, "nobody", "ann"):
        for new in (rules, None):
            with pytest.raises(reviewers.PeopleError):
                state.set_rules(new, who)
    signed_out(monkeypatch)
    for new in (rules, None):
        with pytest.raises(reviewers.PeopleError, match="登录"):
            state.set_rules(new, "sec")
    for approve in (True, False):
        with pytest.raises((call_gateway.ApprovalError, reviewers.PeopleError), match="登录"):
            state.resolve("x", approve, "sec")
    assert state.rules() == rules


def test_to_revoke_a_component_needs_nobody_and_says_which_account_did_it(monkeypatch):
    signed_out(monkeypatch)
    artifact_registry.revoke("x", None, "found a back door")
    artifact_registry.revoke("y", None, "CASE-1", case="CASE-1")
    first, second = Audit().read()[-2:]
    assert first["event"] == "registry_revoke" and first["account"] == second["account"] == reviewers.account() and (first["case"], second["case"]) == ("", "CASE-1")
