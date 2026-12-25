"""The folders samples/*/bad break many rules at once, so they still fail when one rule is gone. Here every input breaks one rule, and the test
names that rule. The second half is the other way round: content that looks dangerous and is safe must not trigger the rule it looks like."""
import pytest

from configuration_checks import cloud_development
from credential_management import application_key_audit
from development_review import prototype_checks
from tool_testing.places import TOOLS

SAMPLES = TOOLS / "samples"


# ---------- safe content that looks dangerous ----------

@pytest.mark.parametrize("check,folder,present", [
    # A variable, a column or a log line about a key; a reference into the vault; a public address with a parameter named key
    (application_key_audit.check, "appkeys", ["key_rotation_days", "vault://", "token_count", "idempotency_key"]),
    # Secured in a later migration, a policy for the service role, bound parameters, a write route with a login, a role that the server decides
    (prototype_checks.check, "proto", ["to service_role", "where id = $1", "requireUser", "enable row level security"]),
    # A container command that only installs, a public registry in a comment, curl in a document and not in a rule that always runs, a deploy job without an agent
    (cloud_development.check, "cloud", ["curl -fsSL", "kubectl apply", "secrets.DEPLOY_KEY", "alwaysApply: false"])])
def test_good_samples_look_dangerous_and_are_accepted(check, folder, present):
    text = "\n".join(p.read_text() for p in sorted((SAMPLES / folder / "good").rglob("*")) if p.is_file())
    assert [x for x in present if x not in text] == [], "the good samples are too clean to prove anything"
    assert [(x.rule, x.file, x.evidence) for x in check(SAMPLES / folder / "good")[0]] == []
