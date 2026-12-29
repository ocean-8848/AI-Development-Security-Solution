"""More guards for the controls that a product page lists under 完全做到的控制. A guard that only sees the whole function disappear misses the loss of a part:
a field that is asked for and not stored, a rule that holds in one of two places. Every test here failed when one such part was taken out."""
import pytest

from security_policies import application_source_rules, tool_call_policy, trust_risk_matrix


# ---------- K25 ----------

@pytest.mark.parametrize("line", ["const role = req.body.role;", "const role = localStorage.getItem('role');", "let isAdmin = req.query.admin;", "role: searchParams.get('role')"])
def test_pdl07_a_role_that_the_client_chooses_is_found(line):
    assert {f.rule for f in application_source_rules.source(line, "server/a.ts")} == {"V018"}


LOOSE = [(t, r, act) for t, row in trust_risk_matrix.MATRIX.items() for r, now in row.items() for act in trust_risk_matrix.ACTIONS if trust_risk_matrix.ACTIONS.index(act) < trust_risk_matrix.ACTIONS.index(now)]


# ---------- K07 ----------

@pytest.mark.parametrize("t,r,act", LOOSE)
def test_agt08_a_policy_cannot_loosen_any_field_of_the_matrix(tmp_path, t, r, act):
    p = tmp_path / "p.yaml"
    p.write_text(f"agent: bot\nservers: {{}}\ntools: {{}}\nmatrix: {{{t}: {{{r}: {act}}}}}\n")
    with pytest.raises(tool_call_policy.PolicyError, match="更严格"):
        tool_call_policy.Policy.load(p)
