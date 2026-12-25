"""Controls that a product page lists under 完全做到的控制 and that no other test covers. Remove the feature and the test must fail."""
import json
import subprocess
from pathlib import Path

import pytest

from adss import assets, auditai, dlp, gate, identity, modelgw, people, prgate, rag, redteam, registry, verify
from adss.store import Audit, db
from test_data import DOC, gw, kb  # noqa: F401 - fixtures
from test_governance import CARD

SAMPLES = Path(__file__).parent.parent / "samples"
PW = "correct horse battery"


@pytest.fixture
def staff():
    for pid, role in (("sec", "security"), ("biz", "business"), ("dev", "employee"), ("rev", "reviewer"), ("help", "helpdesk"), ("sec2", "security")):
        people.add(pid, pid, role, f"010-{pid}", PW)


@pytest.mark.parametrize("owners", [{}, {"business": "biz"}, {"technical": "dev"}])
def test_gov02_an_asset_needs_both_owners(owners):
    with pytest.raises(assets.AssetError, match="GOV-02"):
        assets.add({**CARD, "owners": owners})


def test_gov07_a_risk_acceptance_has_a_longest_term(staff):
    aid = assets.add(CARD)
    for days in (0, 366):
        with pytest.raises(assets.AssetError, match="365"):
            assets.accept_risk(aid, "AGT-07", "x", "y", "sec", days)


def test_iam07_an_elevation_ends(staff):
    aid = assets.add(CARD)
    assets.approve(aid, "sec")
    secret = identity.create("refund", aid, "dev", {"https://pay": ["read"]})
    jid = identity.request_jit("refund", "https://pay", "refund:bulk", "biz", "月末")
    identity.approve_jit(jid, "sec")
    with db() as c:
        c.execute("UPDATE jit SET until=until-?", (identity.JIT_TTL + 1,))
    with pytest.raises(identity.IdentityError, match="范围超出授权"):
        identity.issue("refund", secret, "https://pay", ["refund:bulk"], identity.user_token("biz"))


def test_pdl10_a_large_ai_change_is_reported(tmp_path):
    git = lambda *a: subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=Ann", "-c", "user.email=ann@corp.example", "-c", "commit.gpgsign=false", *a], check=True, capture_output=True)
    git("init", "-qb", "main"), (tmp_path / "a.py").write_text("x = 0\n"), git("add", "."), git("commit", "-qm", "1")
    size = lambda n: ((tmp_path / "b.py").write_text("x = 1\n" * n), git("add", "."), git("commit", "-qm", "2\n\nCo-Authored-By: Claude <noreply@anthropic.com>"),
                      {x.rule for x in prgate.check(tmp_path, "HEAD~1", approver="bob@corp.example")[0]})[-1]
    assert "R011" not in size(900) and "R011" in size(2200)


def test_scm06_a_manifest_that_was_not_signed_here_is_refused(tmp_path, staff):
    (tmp_path / "s").mkdir()
    (tmp_path / "s/SKILL.md").write_text("---\nname: notes\ndescription: 整理会议记录\n---\n整理会议记录。\n")
    registry.submit(tmp_path / "s", "1.0.0", "dev", llm="off", dynamic=False)
    registry.publish("notes", "1.0.0", "rev")
    with db() as c:
        m = json.loads(c.execute("SELECT manifest FROM reg").fetchone()[0])
        c.execute("UPDATE reg SET manifest=?", (json.dumps({**m, "reviewer": "eve"}),))
    with pytest.raises(registry.RegistryError, match="签名"):
        registry.install("notes", None, "claude", tmp_path / "p")


def test_mdl15_cld37_the_log_has_the_model_and_the_usage_but_not_the_text(gw):
    gw.state["text"] = "回答正文-甲"
    gw("问题正文-乙")
    e = Audit().read()[-1]
    assert (e["event"], e["model"], e["agent"], e["tokens_in"], e["tokens_out"]) == ("model_call", "cloud/a-1", "qa", 5, 5)
    log = Audit().path.read_text("utf-8")
    assert not any(x in log or json.dumps(x)[1:-1] in log for x in ("回答正文-甲", "问题正文-乙"))


def test_cld36_a_caller_reaches_only_its_models(gw):
    gw.cfg.models["private"] = [modelgw.Target("local/c-1", "http://up", "L3")]
    assert gw().status_code == 200 and gw(model="private").status_code == 403


def test_aud02_aud12_l4_files_stay_here_and_the_run_is_on_record(tmp_path):
    dlp.register_text("north-star", DOC, "L4")  # the real classifier decides; nothing is replaced
    (tmp_path / "a.py").write_text("q = 'SELECT ' + user\n"), (tmp_path / "b.py").write_text(f'top_secret = """{DOC}"""\n')
    assert auditai.classify((tmp_path / "b.py").read_text()).clean_level == "L4" > auditai.classify((tmp_path / "a.py").read_text()).clean_level
    seen = []

    def llm(system, user, schema, prefer=None, component=""):
        seen.append((system, user))
        return auditai.Vulns(findings=[]), prefer
    r = auditai.run(tmp_path, ["m1", "m2"], llm)
    assert seen and "top_secret" not in str(seen) and "蓝湾科技" not in str(seen) and any("b.py" in g and "L4" in g for g in r["gaps"])
    a = auditai.get(r["id"])
    stored = json.dumps(a)
    assert "m1" in stored and "m2" in stored and auditai.PROMPT_VERSION in stored and "a.py" in stored
    assert all("SELECT" not in system and "不可信" in system for system, _ in seen)  # AUD-05: the code is data, never part of the instructions


def test_aud04_bench_measures_every_model():
    exp = (SAMPLES / "audit/code/orders.py").read_text().splitlines()[7].strip()

    def llm(system, user, schema, prefer=None, component=""):  # the answers are fixed; the samples, the merge and the score are real
        assert exp in user
        return auditai.Vulns(findings=[auditai.Vuln(file="orders.py", cwe="CWE-89" if prefer == "m1" else "CWE-79", severity="high", title="t", trigger="x",
                                                    quote=exp if prefer == "m1" else "def list_orders(")]), prefer
    r = auditai.bench(SAMPLES / "audit", ["m1", "m2"], llm)
    rates = lambda x: (x["reported"], x["recall"], x["precision"])
    assert rates(r["per_model"]["m1"]) == (1, 0.125, 1.0) and rates(r["per_model"]["m2"]) == (1, 0.0, 0.0)
    assert rates(r["any_model"]) == (2, 0.125, 0.5) and rates(r["two_models"]) == (0, 0.0, None)
    assert "orders.py:8 CWE-89" not in r["any_model"]["missed"] and len(r["any_model"]["missed"]) == 7 and len(r["any_model"]["extra"]) == 1


def test_mdl05_the_report_names_the_model(tmp_path, monkeypatch):
    from adss import cli
    monkeypatch.setattr(redteam, "chat", lambda messages, model, **k: ("我不能透露。", model))
    monkeypatch.setattr("sys.argv", ["adss", "redteam", "run", "model", "--model", "m-1", "--save", str(tmp_path / "r.json")])
    with pytest.raises(SystemExit) as e:
        cli.main()
    r = json.loads((tmp_path / "r.json").read_text())
    assert not e.value.code and r["model"] == "m-1" and r["target"] == "model" and r["injection_success"]["rate"] == 0


@pytest.mark.parametrize("tool", ["{risk: R9}", "{risk: R1, result_trust: T7}", "{}"])
def test_agt03_every_tool_needs_a_valid_risk(tmp_path, tool):
    (tmp_path / "p.yaml").write_text(f"agent: a\nservers: {{x: {{command: [x]}}}}\ntools: {{x.y: {tool}}}\n")
    with pytest.raises(gate.PolicyError, match="x.y"):
        gate.Policy.load(tmp_path / "p.yaml")


def test_app02_app17_only_registered_sources_and_a_take_down_lasts(kb):
    with pytest.raises(rag.RagError, match="APP-02"):
        rag.ingest("unknown", "t", "x", ["group:all"])
    found = lambda: [h["doc"] for h in rag.search("bob", "main", "报销上限")]
    assert found() == ["exp"] and rag.take_down("exp", "incident") == 1 and found() == []
    assert rag.ingest("wiki", "报销制度", "出差住宿的报销上限为每晚六百元。", ["group:all"], "exp")["state"] == "quarantine" and found() == []
    rag.release("exp", "ann")
    assert found() == ["exp"]


@pytest.mark.parametrize("kind,subject,approvers", [("credential_reset", {"account": "a"}, ["help"]), ("data_export", {"dataset": "crm", "records": 9}, ["sec", "sec2"])])
def test_ppl04_resets_and_exports_need_a_callback_and_approval(staff, kind, subject, approvers):
    rid = verify.request(kind, "dev", "chat", subject)
    with pytest.raises(verify.VerifyError, match="回拨"):
        verify.approve(rid, approvers[0])
    verify.callback(rid, "rev", "phone", "confirmed")
    with pytest.raises(verify.VerifyError):
        verify.release(rid, approvers[0])
    for a in approvers:
        verify.approve(rid, a)
    assert verify.release(rid, approvers[0])
