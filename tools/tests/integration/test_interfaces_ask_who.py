"""Every step for which a command asks who somebody is: the function behind it asks too, so code that skips the command gets the same answer.
What this does not stop is code that writes the state directory itself, see chapter 19 of the handbook."""
import pytest

from action_verification import budget_ledger, out_of_band
from ai_asset_registry import asset_intake
from component_trust import package_check
from content_protection import retrieval_access
from credential_management import credential_vault
from decision_review import decision_records
from development_review import merge_request_audit
from endpoint_inventory import approved_standard, device_registry
from execution_control.agent_stop import StopControl
from human_approval import result_retry, reviewers
from incident_response import alert_triage, containment, event_detection, violation_cases
from model_gateway import gateway_keys, model_routing
from nonhuman_identity import agent_identities, offboarding
from phishing_response import mail_reports
from security_policies import generated_code_inspection, tool_call_policy
from tool_gateway import call_gateway, shared_mcp_gateway
from tool_testing import commands
from tool_testing.people import seed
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
}
IN_A_ROLE = {
    "development-review merge-request accept-gaps": lambda who: merge_request_audit.accept_gaps("x", who, "x"),
    "action-verification budget grant": lambda who: budget_ledger.grant(who, "x", "x", "x", "CNY", 1, 1, "2099-01-01"),
    "action-verification budget reconcile": lambda who: budget_ledger.reconcile("x", "paid", who, "x"),
    "action-verification budget revoke": lambda who: budget_ledger.revoke("x", who),
    "action-verification confirm-contact": lambda who: out_of_band.confirm_contact("x", who),
    "action-verification contact": lambda who: out_of_band.set_contact("x", "010-12345678", who),
    "component-trust package accept": lambda who: package_check.accept("npm", "x", None, who, 1),
    "component-trust package refuse": lambda who: package_check.refuse("npm", "x", None, "x", who),
    "content-protection intent payment-address": lambda who: generated_code_inspection.register_address("0x52908400098527886E0F7030069857D2E4169EE7", "x", who),
    "content-protection intent timeline": lambda who: reviewers.two_people(who, "sec", "x", "x", "x", "security", "admin"),
    "content-protection retrieval release": lambda who: retrieval_access.release("x", who),
    "content-protection retrieval release-batch": lambda who: retrieval_access.release_batch("x", who, ["x"]),
    "credential-management secrets enable": lambda who: credential_vault.enable("x", who),
    "endpoint-inventory affected": device_registry.may_see_names,
    "endpoint-inventory approved-standard": lambda who: approved_standard.approve(TOOLS / "x", who),
    "endpoint-inventory coverage": device_registry.may_see_names,
    "endpoint-inventory enroll": lambda who: device_registry.enroll("x", "x", "https://x", TOOLS / "x", who),
    "endpoint-inventory expected-devices": lambda who: device_registry.expect("device,person\nx,x\n", who),
    "endpoint-inventory reader": lambda who: device_registry.add_reader("x", 1, who, ("coverage",)),
    "endpoint-inventory reader --remove": lambda who: device_registry.remove_reader("x", who),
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
    "nonhuman-identity agent restore": lambda who: agent_identities.restore("x", who),
    "nonhuman-identity offboarding exempt": lambda who: reviewers.accept_absent_owner("task", "x", "own", who, 1, "x"),
    "human_approval.result_retry": lambda who: result_retry.retry(who),
    "reviewer-directory add": lambda who: reviewers.add("new", "new", "admin", "1", "correct horse battery", by=who),
    "reviewer-directory change-role": lambda who: reviewers.change_role("ann", "admin", who, nothing),
    "reviewer-directory deactivate": lambda who: reviewers.deactivate("sec", who, nothing),
    "tool-gateway policy resume": lambda who: StopControl().resume("x", who),
}
# Commands with such an argument that need no leave, or that another list covers
OTHERS = {
    "action-verification request": "anybody asks, somebody else approves", "action-verification budget reserve": "an agent asks, within what was granted",
    "action-verification budget submit": "with the token of the reservation", "action-verification budget report": "reads",
    "ai-asset-registry add": "a declaration, a person approves it", "content-protection retrieval search": "reads with the rights of this person",
    "content-protection retrieval ask": "reads with the rights of this person", "phishing-response report": "anybody reports",
    **{f"component-trust registry {x}": "component-trust has its own tests" for x in ("submit", "publish", "install", "transfer", "renew")},
    **{f"development-review {x}": "development-review has its own tests" for x in ("changes", "code judge", "code sign", "code accept-gaps")},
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
