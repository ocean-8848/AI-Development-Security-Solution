"""Guards for controls that a product page lists under 完全做到的控制. Each test breaks when one requirement of the control is taken out of the code.

tests/claims.json says which tests guard which control. handbook/site/checks/check.mjs compares it with the product pages."""
import pytest

from ai_asset_registry import asset_intake
from development_review import code_audit, design_review
from endpoint_inventory import service_discovery
from inspection_runtime.state_store import db
from tool_testing.answers import REASONS
from tool_testing.scenes.human_approval import staff  # noqa: F401 - fixtures

CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}


def facts(**k):
    return design_review.Facts(**{"uses_ai": True, "summary": "退款助手", "inputs": [{"name": "邮件", "trust": "T4", "quote": "读取客户发到售后邮箱的邮件"}],
                           "actions": [{"name": "退款", "risk": "R3", "human_confirms": False, "quote": "直接调用支付接口完成退款"}], "max_data_level": "L3", "exposure": "public", "in_business_process": "yes", "affects_people_or_money": True, "covered": [], **k})


CODE = {"a.py": "x = 1\nq = 'SELECT ' + user\nrun(cmd, shell=True)\n"}
V = lambda q, cwe="CWE-89", sev="high", f="a.py": code_audit.Vuln(file=f, cwe=cwe, severity=sev, title="t", trigger="x", quote=q)


# ---------- K01 ----------

@pytest.mark.parametrize("field,value,asks", [("exposure", "unknown", "面向公众开放"), ("in_business_process", "unknown", "业务流程")])
def test_gov03_an_unknown_answer_stays_open_and_counts_as_the_worst(field, value, asks):
    quiet = {"inputs": [], "actions": [], "max_data_level": "L1", "exposure": "internal", "in_business_process": "no", "affects_people_or_money": False,
             "exposure_quote": "q", "in_business_process_quote": "q", "affects_people_or_money_quote": "q"}  # a no needs its reason; the document is "q"
    review = lambda **k: design_review.review("q", lambda *a, **_: (facts(**{**quiet, **k}), "m"))
    known, r = review(), review(**{field: value})
    q = [x for x in r["findings"] if x.rule == "Q021"]
    assert known["level"] == "S1" and not [x for x in known["findings"] if x.rule == "Q021"]
    assert [x.evidence for x in q] == [field] and asks in q[0].title
    assert r["card"][field] == design_review.TO_CONFIRM and r["level"] == asset_intake.grade(r["card"])[0] > "S1"


def test_gov10_only_an_approved_asset_makes_a_service_known(staff):
    aid = asset_intake.add({**CARD, "name": "ChatGPT", "domains": ["chatgpt.com"]})
    assert "chatgpt.com" not in service_discovery.sanctioned()
    asset_intake.approve(aid, "sec")
    assert "chatgpt.com" in service_discovery.sanctioned()


def _audit(tmp_path):
    (tmp_path / "a.py").write_text(CODE["a.py"])
    return code_audit.run(tmp_path, ["m1", "m2"], lambda *a, prefer=None, **k: (code_audit.Vulns(findings=[V("q = 'SELECT ' + user", sev="low")]), prefer))


# ---------- K20 ----------

@pytest.mark.parametrize("note", ["", "   ", "\n"])
@pytest.mark.parametrize("confirmed", [True, False])
def test_aud07_a_conclusion_needs_its_reason(tmp_path, staff, note, confirmed):
    r = _audit(tmp_path)
    fid = r["findings"][0]["id"]
    with pytest.raises(ValueError, match="依据"):
        code_audit.judge(fid, "sec", confirmed, note, "tests/poc.py")
    assert code_audit.get(r["id"])["findings"][0]["state"] == "open"
    code_audit.judge(fid, "sec", confirmed, "参数没有绑定")
    f = code_audit.get(r["id"])["findings"][0]
    assert (f["state"], f["person"], f["note"]) == ("confirmed" if confirmed else "rejected", "sec", "参数没有绑定")


@pytest.mark.parametrize("severity", ["high", "critical"])
def test_aud07_a_serious_finding_needs_a_proof(tmp_path, staff, severity):
    r = _audit(tmp_path)
    with db() as c:
        c.execute("UPDATE audit_findings SET severity=?", (severity,))
    with pytest.raises(ValueError, match="PoC"):
        code_audit.judge(r["findings"][0]["id"], "sec", True, "参数没有绑定", " ")


def test_aud06_a_finding_says_where_how_and_with_which_words(tmp_path):
    f = _audit(tmp_path)["findings"][0]
    assert (f["file"], f["line"], f["quote"], f["trigger"]) == ("a.py", 2, "q = 'SELECT ' + user", "x")
    with pytest.raises(ValueError, match="trigger"):
        code_audit.Vuln(file="a.py", cwe="CWE-89", severity="high", title="t", quote="q")
