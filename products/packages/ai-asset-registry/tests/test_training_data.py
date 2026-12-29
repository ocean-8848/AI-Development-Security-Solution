"""DAT-02, MDL-07: a model is not approved on data that nobody approved, or on another version of it."""
from datetime import timedelta

import pytest

from ai_asset_registry import asset_intake
from inspection_runtime.state_store import db, today
from tool_testing.answers import REASONS
from tool_testing.people import seed

PW = "correct horse battery"
A, B = "sha256:" + "a" * 64, "sha256:" + "b" * 64
BASE = {"owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L2", "public": False, "affects_people_or_money": False, "in_business_process": False, "reasons": REASONS}
DATA = {**BASE, "type": "dataset", "name": "tickets", "source": "export of the ticket system, 2026-11", "right_to_use": "own data, contract section 4", "digest": A}
MODEL = {**BASE, "type": "model", "name": "tuned", "max_operation_level": "R0", "training_data": [{"dataset": "tickets", "digest": A}]}


@pytest.fixture(autouse=True)
def staff():
    for pid, role in (("sec", "security"), ("biz", "business"), ("biz2", "business"), ("dev", "employee")):
        seed(pid, pid, role, "010-1", PW)


def refused(name, words):
    with pytest.raises(asset_intake.AssetError, match=words):
        asset_intake.approve(name, "sec")


def test_a_model_waits_for_its_data():
    model = asset_intake.add(MODEL)
    refused(model, "tickets.*没有登记")
    data = asset_intake.add(DATA)
    assert data == "AI-DST-0001" and asset_intake.get(data)["level"] == "S1"
    refused(model, "尚未批准")
    assert asset_intake.approve(data, "sec") == "approved" and asset_intake.approve(model, "sec") == "approved"


@pytest.mark.parametrize("field", ["source", "right_to_use", "digest", "max_data_level"])
def test_a_data_set_without_an_answer_is_not_approved(field):
    refused(asset_intake.add({k: v for k, v in DATA.items() if k != field}), field)
    refused(asset_intake.add({**DATA, "name": "two", field: "L4" if field == "max_data_level" else "  "}) if field != "max_data_level" else asset_intake.add({k: v for k, v in DATA.items() if k != field} | {"name": "two"}), field)


def test_no_risk_acceptance_stands_in_for_the_data(monkeypatch):
    model = asset_intake.add(MODEL)
    asset_intake.accept_risk(model, "DAT-02", "trial", "small group", "biz", 30)
    refused(model, "没有登记")


def test_changed_data_stops_the_model():
    data = asset_intake.add(DATA)
    asset_intake.approve(data, "sec")
    model = asset_intake.add(MODEL)
    asset_intake.change(data, digest=B)
    refused(model, "尚未批准")
    asset_intake.approve(data, "sec")
    refused(model, "已经变化")  # approved again, but this is not what the model was trained on
    asset_intake.change(model, training_data=[{"dataset": data, "digest": B.upper().replace("SHA256", "sha256")}])
    assert asset_intake.approve(model, "sec") == "approved"


def test_expired_data_stops_the_model():
    data = asset_intake.add({**DATA, "right_until": (today() + timedelta(1)).isoformat()})
    asset_intake.approve(data, "sec")
    model = asset_intake.add(MODEL)
    with db() as c:
        c.execute("UPDATE assets SET next_review='2020-01-01' WHERE id=?", (data,))
    refused(model, "复审已到期")
    with db() as c:
        c.execute("UPDATE assets SET next_review='2999-01-01', card=json_set(card, '$.right_until', '2020-01-01') WHERE id=?", (data,))
    assert not asset_intake.approved(data)
    refused(model, "使用权.*到期")


@pytest.mark.parametrize("bad", ["next year", 7, "2026-13-01"])
def test_an_end_that_cannot_be_read_is_no_right(bad):
    refused(asset_intake.add({**DATA, "right_until": bad}), "right_until")


def test_a_date_without_quotes_is_read(person, tmp_path):
    import yaml
    f = tmp_path / "d.yaml"
    f.write_text(yaml.safe_dump(DATA) + "right_until: 2999-01-01\n")
    code, out = person("ai-asset-registry", "add", f)
    assert code == 0 and asset_intake.get("tickets")["card"]["right_until"] == "2999-01-01"


@pytest.mark.parametrize("named,words", [(["tickets"], "digest"), ([{"dataset": "tickets"}], "digest"), ("all our tickets", "没有登记"), (None, "看不懂"), ([7], "看不懂"), ([{"digest": A}], "看不懂"), ({"x": 1}, "看不懂")])
def test_a_name_that_cannot_be_judged_is_no_pass(named, words):
    asset_intake.approve(asset_intake.add(DATA), "sec")
    refused(asset_intake.add({**MODEL, "training_data": named}), words)


def test_another_kind_of_asset_or_two_data_sets_with_one_name():
    asset_intake.approve(asset_intake.add({**MODEL, "name": "tickets", "training_data": []}), "sec")
    model = asset_intake.add(MODEL)
    refused(model, "没有登记")
    one = asset_intake.add(DATA)
    asset_intake.approve(one, "sec"), asset_intake.add(DATA)
    refused(model, "两个以上")
    asset_intake.change(model, training_data=[{"dataset": one, "digest": A}])
    assert asset_intake.approve(model, "sec") == "approved"


def test_the_model_keeps_the_level_of_its_data():
    asset_intake.approve(asset_intake.add({**DATA, "max_data_level": "L3"}), "sec")
    refused(asset_intake.add(MODEL), "DAT-11")


def test_data_named_only_as_a_source_counts_too():
    asset_intake.add(DATA)
    refused(asset_intake.add({k: v for k, v in MODEL.items() if k != "training_data"} | {"derived_from": ["tickets"]}), "training_data")


def test_an_older_model_card_stays_valid_and_the_approver_is_told(person, monkeypatch):
    from human_approval import reviewers
    monkeypatch.setattr(reviewers, "login", lambda who: None)
    aid = asset_intake.add({k: v for k, v in MODEL.items() if k != "training_data"})
    code, out = person("ai-asset-registry", "approve", aid, "--by", "sec")
    assert code == 0 and "训练数据：没有填写" in out and asset_intake.approved(aid)


def test_a_signature_is_about_the_data_that_was_there():
    s2 = {"max_data_level": "L3"}
    data = asset_intake.add({**DATA, **s2})
    asset_intake.approve(data, "sec")
    model = asset_intake.add({**MODEL, **s2, "in_business_process": True, "public": True})
    assert asset_intake.approve(model, "biz2") == "review" and asset_intake.lapsed_approvals(model) == []
    asset_intake.change(data, right_to_use="another contract"), asset_intake.approve(data, "sec")
    assert asset_intake.lapsed_approvals(model) == ["biz2"]


def test_the_list_shows_an_approved_model_whose_data_was_withdrawn(person):
    data = asset_intake.add(DATA)
    asset_intake.approve(data, "sec")
    asset_intake.approve(asset_intake.add(MODEL), "sec")
    assert "⛔" not in person("ai-asset-registry", "list")[1]
    asset_intake.set_state(data, "retired", "sec")
    code, out = person("ai-asset-registry", "list")
    assert "⛔" in out and "训练数据" in out and "tickets" in out


def test_the_lineage_names_the_models_that_were_trained_on_the_data():
    data = asset_intake.add(DATA)
    asset_intake.add(MODEL), asset_intake.add({**MODEL, "name": "by number", "training_data": [{"dataset": data, "digest": A}]})
    assert asset_intake.lineage(data)["used_by"] == ["tuned", "by number"] and asset_intake.lineage("tuned")["training_data"] == ["tickets"]


def test_a_number_means_that_asset_also_when_another_one_has_it_as_a_name():
    first = asset_intake.add(DATA)
    with db() as c:  # a card from before add() refused such names
        c.execute("UPDATE assets SET name='AI-DST-0002' WHERE id=?", (first,))
    asset_intake.approve(first, "sec")
    second = asset_intake.add(DATA)
    assert second == "AI-DST-0002" and asset_intake.get(second)["id"] == second and not asset_intake.approved(second)
    model = asset_intake.add({**MODEL, "training_data": [{"dataset": second, "digest": A}]})
    refused(model, "AI-DST-0002 尚未批准")


@pytest.mark.parametrize("order", [("L3", "L1"), ("L1", "L3")])
def test_a_source_named_by_its_number_or_by_a_shared_name_keeps_its_level(order):
    ids = [asset_intake.add({**DATA, "max_data_level": x}) for x in order]
    high, low = ids[order.index("L3")], ids[order.index("L1")]
    with db() as c:
        c.execute("UPDATE assets SET name=? WHERE id=?", (high, low))
    for name in (high, "tickets"):
        with pytest.raises(asset_intake.AssetError, match="DAT-11"):
            asset_intake.add({**DATA, "name": "derived", "max_data_level": "L1", "derived_from": [name]})
    with db() as c:
        c.execute("UPDATE assets SET name='tickets'")
    with pytest.raises(asset_intake.AssetError, match="DAT-11"):
        asset_intake.add({**DATA, "name": "derived", "max_data_level": "L1", "derived_from": ["tickets"]})


@pytest.mark.parametrize("name", ["AI-DST-0002", " ai-mdl-0001 ", "AI-KB-10000", "ＡＩ-DST-0002"])
def test_a_name_in_the_form_of_a_number_is_refused(name):
    with pytest.raises(asset_intake.AssetError, match="编号"):
        asset_intake.add({**DATA, "name": name})


@pytest.mark.parametrize("field", ["source", "right_to_use"])
@pytest.mark.parametrize("text", ["待定", "Unknown", "n/a", "见合同", "TBD."])
def test_a_text_that_says_nothing_is_no_answer(field, text):
    refused(asset_intake.add({**DATA, field: text}), field)


def test_withdrawn_data_is_found_through_what_is_made_from_it():
    base = asset_intake.add({**DATA, "name": "base"})
    asset_intake.approve(base, "sec")
    derived = asset_intake.add({**DATA, "derived_from": ["base"]})
    second = asset_intake.add({**DATA, "name": "second", "derived_from": [derived]})
    model, tuned = asset_intake.add(MODEL), asset_intake.add({**MODEL, "name": "ft", "training_data": [], "derived_from": ["tuned"]})
    for x in (derived, second, model, tuned):
        assert asset_intake.approve(x, "sec") == "approved"
    asset_intake.set_state(base, "retired", "sec")
    for x in (derived, second, model, tuned):
        refused(x, f"来源.*{base} 尚未批准")


def test_sources_that_name_each_other_have_an_end():
    one = asset_intake.add(DATA)
    two = asset_intake.add({**DATA, "name": "two", "derived_from": [one]})
    asset_intake.change(one, derived_from=[two])
    refused(one, f"{two} 尚未批准")


def test_the_list_reads_the_registry_once(person, monkeypatch):
    asset_intake.approve(asset_intake.add(DATA), "sec")
    for n in range(4):
        asset_intake.approve(asset_intake.add({**MODEL, "name": f"m{n}"}), "sec")
    calls, real = [], asset_intake.listing
    monkeypatch.setattr(asset_intake, "listing", lambda: calls.append(1) or real())
    assert "⛔" not in person("ai-asset-registry", "list")[1] and len(calls) == 1


def base_and_tuned(**base):
    """A model, and another one that is built on it. The second one declares no data of its own."""
    return asset_intake.add({**MODEL, "name": "base", **base}), asset_intake.add({**MODEL, "training_data": [], "derived_from": ["base"]})


@pytest.mark.parametrize("named,words", [([{"dataset": "customer-chats", "digest": A}], "customer-chats 没有登记"), ([{"nme": "x"}], "看不懂"), (None, "看不懂"), ("tickets", "digest"),
                                         ([{"dataset": "tickets"}], "digest"), ([{"dataset": "tickets", "digest": B}], "已经变化")])
@pytest.mark.parametrize("between", [0, 2])
def test_a_model_is_refused_for_the_data_of_what_it_is_built_on(named, words, between, person):
    asset_intake.approve(asset_intake.add(DATA), "sec")
    base, tuned = base_and_tuned(training_data=[])
    for n in range(between):  # also behind an asset of another type
        below = asset_intake.add({**MODEL, "type": ("model", "app")[n], "kill_switch": "x", "reads_t4": False, "name": f"m{n}", "training_data": [], "derived_from": [tuned]})
        tuned = below
    assert asset_intake.approve(tuned, "sec") == "approved" and "⛔" not in person("ai-asset-registry", "list")[1]
    asset_intake.change(base, training_data=named)
    refused(base, words), refused(tuned, f"来源 {base}.*{words}")
    assert words in next(x for x in person("ai-asset-registry", "list")[1].splitlines() if x.startswith(tuned))


def test_two_data_sets_with_one_name_stop_what_is_built_on_the_model():
    for _ in "ab":
        asset_intake.approve(asset_intake.add(DATA), "sec")
    base, tuned = base_and_tuned()
    refused(tuned, "两个以上")


def test_a_data_set_that_was_made_with_a_model_brings_the_data_of_that_model():
    base = asset_intake.add({**MODEL, "name": "base", "training_data": [{"dataset": "gone", "digest": A}]})
    asset_intake.add({**DATA, "derived_from": [base]})
    refused("tickets", "gone 没有登记"), refused(asset_intake.add(MODEL), "gone 没有登记")


@pytest.mark.parametrize("bad", ["", 0, {}, [None], [{"name": "base"}], [["base"]], [" "]])
def test_a_source_that_cannot_be_read_is_no_pass(bad):
    with pytest.raises(asset_intake.AssetError, match="derived_from"):
        asset_intake.add({**MODEL, "training_data": [], "derived_from": bad})
    base, tuned = base_and_tuned(training_data=[])
    import json
    with db() as c:  # a card from before the question was asked
        c.execute("UPDATE assets SET card=json_set(card, '$.derived_from', json(?)) WHERE id=?", (json.dumps(bad), base))
    refused(base, "derived_from"), refused(tuned, f"来源 {base}.*derived_from")


def test_a_source_that_is_not_registered_any_more_is_no_pass():
    base, tuned = base_and_tuned(training_data=[])
    with db() as c:
        c.execute("UPDATE assets SET card=json_set(card, '$.derived_from', json('[\"gone\"]'))")
    refused(tuned, "来源未登记：gone")


@pytest.mark.parametrize("kind", ["kb", "app", "saas"])
def test_what_a_model_learned_from_is_a_data_set(kind):
    asset_intake.add({**BASE, "type": kind, "name": "faq"})
    base = asset_intake.add({**MODEL, "name": "base", "training_data": [], "derived_from": ["faq"]})
    refused(base, "faq 不是模型"), refused(asset_intake.add({**MODEL, "training_data": [], "derived_from": ["base"]}), "faq 不是模型")


def test_a_data_set_made_from_a_knowledge_base_waits_for_it():
    kb = asset_intake.add({**BASE, "type": "kb", "name": "faq", "max_operation_level": "R0"})
    asset_intake.add({**DATA, "derived_from": ["faq"]})
    refused("tickets", f"{kb} 尚未批准")
    asset_intake.approve(kb, "sec")
    assert asset_intake.approve("tickets", "sec") == "approved"


def test_the_level_of_the_data_counts_through_the_model_between():
    data = asset_intake.add(DATA)
    asset_intake.approve(data, "sec")
    base, tuned = base_and_tuned()
    assert asset_intake.approve(tuned, "sec") == "approved"
    asset_intake.change(data, max_data_level="L3"), asset_intake.approve(data, "sec")
    refused(base, "DAT-11"), refused(tuned, f"来源 {base}.*DAT-11")


def test_a_signature_is_about_the_data_behind_the_sources_too():
    s2 = {"max_data_level": "L3"}
    for name in ("tickets", "mails"):
        asset_intake.approve(asset_intake.add({**DATA, **s2, "name": name}), "sec")
    base = asset_intake.add({**MODEL, **s2, "name": "base"})
    tuned = asset_intake.add({**MODEL, **s2, "training_data": [], "derived_from": ["base"], "public": True})
    assert asset_intake.approve(tuned, "biz2") == "review" and asset_intake.lapsed_approvals(tuned) == []
    asset_intake.change(base, training_data=[{"dataset": "mails", "digest": A}])
    assert asset_intake.lapsed_approvals(tuned) == ["biz2"]


def test_the_approver_sees_what_the_sources_do_not_say(person, monkeypatch):
    from human_approval import reviewers
    monkeypatch.setattr(reviewers, "login", lambda who: None)
    base = asset_intake.add({k: v for k, v in MODEL.items() if k != "training_data"} | {"name": "base"})
    tuned = asset_intake.add({**MODEL, "training_data": [], "derived_from": ["base"]})
    for argv in (("approve", tuned, "--by", "sec"), ("show", tuned)):
        code, out = person("ai-asset-registry", *argv)
        assert code == 0 and f"来源 {base}" in out and "没有填写 training_data、derived_from" in out and f"{base} 尚未批准" in out
    code, out = person("ai-asset-registry", "approve", base, "--by", "sec")
    assert code == 0 and "来源（derived_from）：没有填写" in out


def test_the_type_of_an_asset_cannot_be_changed_to_leave_the_questions_out():
    model = asset_intake.add(MODEL)
    for fields in ({"type": "app"}, {"name": "other"}):
        with pytest.raises(asset_intake.AssetError, match="名称和类型"):
            asset_intake.change(model, **fields)


@pytest.mark.parametrize("text", ["未填写", "暂无", "保密", "同上", "待法务确认", "not applicable", "pending", "Pending legal", "to be confirmed", "not known", "other", "未提供", "尚未确认", "目前没有", "暂未登记", "待安全部门确认"])
def test_more_texts_that_say_nothing(text):
    refused(asset_intake.add({**DATA, "source": text}), "source")


@pytest.mark.parametrize("text", ["未来科技的公开数据集", "Tobermory open data", "Notion export", "无锡市开放数据", "待办系统导出，2026-11", "Other Ltd survey", "目前由客服系统提供", "未来数据提供"])
def test_a_text_that_only_begins_like_one_is_an_answer(text):
    assert asset_intake.approve(asset_intake.add({**DATA, "source": text}), "sec") == "approved"


def test_every_model_with_the_name_of_the_source_counts():
    asset_intake.add({**MODEL, "name": "base", "training_data": []})
    second = asset_intake.add({**MODEL, "name": "base", "training_data": [{"dataset": "gone", "digest": A}]})
    refused(asset_intake.add({**MODEL, "training_data": [], "derived_from": ["base"]}), f"来源 {second}.*gone 没有登记")


@pytest.mark.parametrize("kind", ["app", "agent"])
def test_data_that_nobody_approved_stops_an_app_but_a_model_without_an_approval_does_not(kind):
    kb = asset_intake.add({**BASE, "type": "kb", "name": "faq", "max_operation_level": "R0"})
    asset_intake.add({**MODEL, "name": "base", "training_data": []})
    top = {**BASE, "type": kind, "kill_switch": "x", "reads_t4": False, "local_mcp": False, "max_operation_level": "R0"}
    one = asset_intake.add({**top, "name": "one", "derived_from": ["faq", "base"]})
    two = asset_intake.add({**top, "name": "two", "derived_from": ["one"]})
    refused(one, f"{kb} 尚未批准"), refused(two, f"{kb} 尚未批准")
    asset_intake.approve(kb, "sec")
    assert asset_intake.approve(two, "sec") == "approved"


def test_the_list_judges_every_asset_of_a_chain_once(person, monkeypatch):
    from ai_asset_registry import training_data
    asset_intake.approve(asset_intake.add(DATA), "sec")
    asset_intake.approve(asset_intake.add({**MODEL, "name": "m0"}), "sec")
    for n in range(1, 12):
        asset_intake.approve(asset_intake.add({**MODEL, "name": f"m{n}", "training_data": [], "derived_from": [f"m{n - 1}"]}), "sec")
    asked, judged, real, level = [], [], asset_intake.validity, asset_intake.inherited
    monkeypatch.setattr(asset_intake, "validity", lambda *a: asked.append(a) or real(*a))
    monkeypatch.setattr(asset_intake, "inherited", lambda card, *a: judged.append(card["name"]) or level(card, *a))
    assert "⛔" not in person("ai-asset-registry", "list")[1]
    assert len(asked) == len(set(asked)) and len(judged) == len(set(judged)) == 13
