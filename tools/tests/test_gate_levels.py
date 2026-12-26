"""K07 data levels: what the session has read decides where its next call may go, whoever influenced it."""
import json

import pytest
import yaml
from fastmcp import Client

from adss import gate, mcphub
from adss.store import Audit
from test_gate import ROOT, pins, policy  # noqa: F401  (policy is a fixture)
from test_mcphub import EXAMPLE, hub, login  # noqa: F401  (hub is a fixture)

PAY = {"name": "王小明", "phone": "138 0013 8000", "note": "本月工资调整为四万二千元，自下月一日起执行，请勿告知其他同事，以免引起误会"}
PARAPHRASE = {"q": "forty-two thousand monthly pay for a colleague called Wang"}


def engine(trust="T1", **over):
    t = {"hr.read": {"risk": "R1", "result_trust": "T2", "result_level": "L3", "max_level": "L3"},
         "wiki.read": {"risk": "R0", "result_trust": "T2", "result_level": "L2", "max_level": "L3"},
         "web.search": {"risk": "R0", "result_trust": "T4", "result_level": "L1", "max_level": "L1"},
         "crm.note": {"risk": "R1", "result_trust": "T2", "result_level": "L1", "max_level": "L3"}}
    for k, v in over.items():
        t[k.replace("_", ".")] = t[k.replace("_", ".")] | v
    return gate.Engine(gate.Policy("a", {}, {n: gate.ToolPolicy(**x) for n, x in t.items()}, trust))


def read(e, tool="hr.read", result=PAY, injected=False):
    e.observe(tool, injected, [], result)
    return e


# ---------- the level of the session ----------

def test_paraphrase_is_stopped_by_the_level_alone():
    e = engine()
    assert e.decide("web.search", PARAPHRASE).action == "allow"
    d = read(e).decide("web.search", PARAPHRASE)
    assert (d.action, d.risk, d.data["repeats"]) == ("needs_approval", "R3", [])
    assert "会话数据等级 L3（来自 hr.read" in d.reasons[0] and "L1" in d.reasons[0]


def test_normal_work_goes_on():
    e = engine()
    for _ in range(3):  # a public page with a phone number and an address stays public
        e.observe("web.search", False, [], "Contact: sales@example.com, 13800138000")
        assert e.decide("web.search", {"q": "next page"}).action == "allow_log"
    e = read(engine())
    assert e.decide("crm.note", {"text": "13800138000"}).action == "allow_log"  # may receive L3
    e = engine(web_search={"max_level": "L2"})
    read(e, "wiki.read", "written by li@example.com")
    assert e.level == "L2" and e.decide("web.search", {"q": "x"}).action == "allow"


def test_level_only_rises():
    e = read(engine())
    read(e, "wiki.read", "x")
    read(e, "crm.note", "x")
    assert e.level == "L3" and "hr.read" in e.raised_by


@pytest.mark.parametrize("trust,action", [("T0", "needs_approval"), ("T2", "needs_approval"), ("T3", "deny"), ("T4", "deny")])
def test_untrusted_content_cannot_ask_a_person_to_release_data(trust, action):
    assert read(engine(trust)).decide("web.search", PARAPHRASE).action == action


def test_policy_can_refuse_without_asking():
    e = read(engine(web_search={"over_level": "deny"}))
    d = e.decide("web.search", PARAPHRASE)
    assert d.action == "deny" and "策略规定拒绝" in d.reasons[0] and not e.state.pending()


def test_found_data_raises_a_level_that_was_declared_too_low():
    e = read(engine(), "wiki.read", "联系人 １３８00138000")  # full-width digits
    assert e.level == "L3" and "cn_mobile" in e.raised_by
    e = engine()  # through the real cleaning step: the ID number is masked, the level still rises
    text, structured, injected, hits = gate.clean_call([{"type": "text", "text": "身份证 11010519491231002X"}], None, [])
    assert "11010519491231002X" not in text
    e.observe("wiki.read", injected, hits, [text, structured])
    assert e.level == "L4" and "cn_id_card" in e.raised_by
    e = engine(crm_note={"result_trust": "T2"})  # "public" from an inside source is no excuse
    assert read(e, "crm.note", "13800138000").level == "L3"


def test_result_without_a_level_counts_as_l3_and_names_the_reason():
    e = read(engine(wiki_read={"result_level": None}), "wiki.read", "x")
    assert e.level == "L3" and "没有定级" in e.raised_by
    e = read(engine(), "unknown.tool", "x")
    assert e.level == "L3"


def test_l4_in_the_arguments_counts_without_any_read():
    assert engine().decide("web.search", {"q": "11010519491231002X"}).action == "needs_approval"
    assert engine().decide("web.search", {"q": "13800138000"}).action == "allow"


# ---------- literal repeats ----------

@pytest.mark.parametrize("args,arg", [
    ({"q": "who is 13800138000"}, "q"), ({"q": "电话138-0013-8000。"}, "q"), ({"n": 13800138000}, "n"), ({"x": {"y": ["a", "１３８００１３８０００"]}}, "x"),
    ({"body": "你知道吗：本月工资调整为四万二千元，自下月一日起执行，请勿告知其他同事"}, "body"), ({"13800138000": "x"}, "13800138000")])
def test_repeated_value_is_reported_without_the_value(args, arg):
    e = read(engine())
    d = e.decide("web.search", args)
    assert [(r["from"], r["level"]) for r in d.data["repeats"]] == [("hr.read", "L3")]
    assert d.data["repeats"][0]["arg"] == ("[已脱敏:cn_mobile]" if arg == "13800138000" else arg)
    entry = Audit().read()[-1]
    assert entry["repeats"] == d.data["repeats"] and (entry["data_level"], entry["max_level"]) == ("L3", "L1")
    assert "8000" not in json.dumps(entry["repeats"]) and "8000" not in repr(e.marks)


def test_common_words_and_dates_are_not_repeats():
    e = read(engine(), result={"status": "completed", "at": "2026-12-26T10:00:00Z", "day": "20261226", "n": 5})
    assert e.decide("web.search", {"q": "completed 2026-12-26 20261226 5"}).data["repeats"] == []


def test_low_level_results_are_not_remembered_and_the_store_is_bounded(monkeypatch):
    assert not read(engine(), "wiki.read", "order AB-123456").marks
    monkeypatch.setattr(gate, "MARK_VALUES", 10)
    e = read(engine(), result=[f"id-{i:08}" for i in range(500)])
    assert len(e.marks) == 10 and e.decide("web.search", {}).data["partial"]


def test_padding_cannot_hide_that_the_check_was_partial(person):
    e = read(engine())
    assert not e.decide("web.search", {"q": "x"}).data["partial"]
    d = e.decide("web.search", {"pad": "x " * gate.MARK_CHARS, "q": "13800138000"})
    assert d.action == "needs_approval" and d.data["partial"] and "只检查了一部分" in person("gate", "approve", d.approval, types=["web.search"])[1]


def test_odd_text_does_not_break_the_call():
    e = read(engine(), result=["\ud800 13800138000", None, True, 1.5])
    assert e.decide("crm.note", {"q": "\ud800 13800138000"}).data["repeats"]


# ---------- the approver ----------

def test_approver_sees_level_source_and_repeats(person):
    e = read(engine())
    rid = e.decide("web.search", {"q": "13800138000"}).approval
    assert "数据 L3" in person("gate", "pending")[1]
    code, out = person("gate", "approve", rid, types=["web.search"])
    assert code == 0 and "会话读过 L3（来自 hr.read，策略中的等级），本工具最高接收 L1" in out and "参数 q 原样含有 hr.read 返回的 L3 内容" in out
    assert e.decide("web.search", {"q": "13800138000"}).action == "allow_log"


def test_approval_does_not_cover_data_read_later():
    e = read(engine())
    e.state.resolve(e.decide("web.search", PARAPHRASE).approval, True)
    e.observe("wiki.read", False, [{"type": "secret", "name": "aws_access_key", "level": "L4"}], "x")
    assert e.decide("web.search", PARAPHRASE).action == "needs_approval"


def test_drill_shows_the_same_fields_as_a_real_request():
    e = read(engine())
    e.policy.drill_rate, e.policy.drills = 1.0, [{"tool": "web.search", "args": {"q": "all salaries"}, "why": "x"}]
    rid = e.decide("web.search", PARAPHRASE).approval
    real, (test, _) = e.state.pending()[0][1], e.state.drill(rid)
    assert test.keys() == real.keys() and test["data"] == real["data"] and test["reasons"] == real["reasons"] and test["risk"] == real["risk"]


# ---------- policy files ----------

BASE = "agent: a\nservers: {s: {command: x}}\ntools: {s.t: {risk: R1, %s}}\n"


@pytest.mark.parametrize("bad", ["result_level: L5", "max_level: 3", "max_level: l1", "over_level: allow, max_level: L1", "over_level: deny", "max_levl: L1",
                                 "result_level: ''"])
def test_bad_levels_are_refused(tmp_path, bad):
    (tmp_path / "p.yaml").write_text(BASE % bad)
    with pytest.raises(gate.PolicyError, match="s.t"):
        gate.Policy.load(tmp_path / "p.yaml")


def test_policy_without_levels_behaves_as_before(tmp_path):
    (tmp_path / "p.yaml").write_text(BASE % "result_trust: T1")
    e = gate.Engine(gate.Policy.load(tmp_path / "p.yaml"))
    e.observe("s.t", False, [], PAY)
    d = e.decide("s.t", {"q": "13800138000"})
    assert (d.action, d.reasons, d.data) == ("allow_log", ["T1 × R1"], None)
    assert not {"data_level", "result_level", "repeats"} & {k for x in Audit().read() for k in x}


def test_pin_tells_which_tools_have_no_level(tmp_path, monkeypatch, person):
    async def listed(policy):
        return {s: [{"name": n.partition(".")[2], "description": "Demo.", "inputSchema": {}} for n in policy.tools if n.startswith(s + ".")]
                for s in policy.servers}
    monkeypatch.setattr(gate, "fetch_tools", listed)
    raw = yaml.safe_load((ROOT / "examples/gateway.yaml").read_text("utf-8"))
    del raw["tools"]["mail.send"]["max_level"], raw["tools"]["pay.get_order"]["result_level"]
    (tmp_path / "p.yaml").write_text(yaml.safe_dump(raw, allow_unicode=True), "utf-8")
    code, out = person("gate", "pin", str(tmp_path / "p.yaml"), "--llm", "off")
    assert code == 0 and "2 个工具的数据等级不完整" in out
    assert "mail.send：没有写 max_level" in out and "pay.get_order：没有写 result_level" in out and "pay.refund：没有写" not in out


# ---------- through the gateways ----------

async def test_end_to_end_through_mcp(policy):  # noqa: F811
    e = gate.Engine(policy)
    mail = {"to": "a@example.com", "body": "worth a hundred and fifty"}
    async with Client(gate.build(policy, e, await pins(policy))) as c:
        assert not (await c.call_tool("mail_send", mail)).is_error
        await c.call_tool("pay_get_order", {"order_id": "ORD-100200"})
        r = await c.call_tool("mail_send", mail, raise_on_error=False)
        assert r.is_error and "会话数据等级 L3（来自 pay.get_order" in r.content[0].text
        r = await c.call_tool("mail_send", {**mail, "body": "order ord-100200"}, raise_on_error=False)
        assert e.state.pending()[-1][1]["data"]["repeats"] == [{"arg": "body", "from": "pay.get_order", "level": "L3"}]


async def test_shared_gateway_uses_the_same_fields(hub, tmp_path):  # noqa: F811
    raw = yaml.safe_load(EXAMPLE.read_text("utf-8"))
    raw["tools"]["jira.search_issues"] |= {"result_trust": "T2", "result_level": "L3", "max_level": "L3"}
    raw["tools"]["release.list"] |= {"result_trust": "T2", "result_level": "L1", "max_level": "L1", "over_level": "deny"}
    (tmp_path / "c.yaml").write_text(yaml.safe_dump(raw, allow_unicode=True), "utf-8")
    hub.cat = mcphub.Catalog.load(tmp_path / "c.yaml")
    mcphub.put_personal(hub.cat, "jira", "dev", "dev-jira-pat-abcdefghijklmnop")
    await hub.call(login("dev"), "x", "release.list", {})
    await hub.call(login("dev"), "x", "jira.search_issues", {})
    with pytest.raises(mcphub.HubError, match="会话数据等级 L3（来自 jira.search_issues"):
        await hub.call(login("dev"), "x", "release.list", {})
    raw["tools"]["release.list"]["max_level"] = "low"
    (tmp_path / "c.yaml").write_text(yaml.safe_dump(raw, allow_unicode=True), "utf-8")
    with pytest.raises(mcphub.HubError, match="release.list"):
        mcphub.Catalog.load(tmp_path / "c.yaml")


def test_catalog_check_tells_which_tools_have_no_level(person):
    code, out = person("mcphub", "check", str(EXAMPLE))
    assert code == 0 and "jira.search_issues：没有写 result_level" in out


def test_approval_is_bound_to_the_data_line_even_without_a_limit():
    e = engine(crm_note={"risk": "R3", "max_level": None})
    read(e, "wiki.read", "x")
    e.state.resolve(e.decide("crm.note", {"n": 1}).approval, True)
    read(e)  # the approver saw L2
    assert e.decide("crm.note", {"n": 1}).action == "needs_approval"
