"""A supplier has an incident. A card that does not say who supplies the asset is unknown, never unaffected."""
import pytest

from ai_asset_registry import asset_intake

OWNERS = {"business": "biz", "technical": "dev"}


def card(name, **more):
    return asset_intake.add({"type": "app", "name": name, "owners": OWNERS, **more})


def ask(person, *names):
    return person("ai-asset-registry", "supplier-impact", *names)


def impact(*names):
    from ai_asset_registry import supplier_impact
    return {r["name"]: (r["result"], "；".join(r["reasons"])) for r in supplier_impact.impact(names, asset_intake.listing())}


def test_supplier_and_sub_processor_are_found_and_a_missing_field_is_unknown():
    card("direct", supplier="Example Cloud", sub_processors=[])
    card("behind", supplier="Other Ltd", sub_processors=["Example Cloud"])
    card("old card")
    card("half", supplier="Other Ltd")
    card("clear", supplier="Other Ltd", sub_processors=["Third"])
    got = impact("Example Cloud")
    assert {k: v[0] for k, v in got.items()} == {"direct": "affected", "behind": "affected", "old card": "unknown", "half": "unknown", "clear": "not_named"}
    assert "子处理者" in got["behind"][1] and "sub_processors" in got["half"][1] and "supplier" in got["old card"][1]


@pytest.mark.parametrize("written", ["EXAMPLE cloud", "Example-Cloud, Inc.", "ＥｘａｍｐｌｅCloud", "example  cloud L.L.C.", "Éxample Cloud", "Example\u200bCloud GmbH"])
def test_another_spelling_of_the_same_name_is_the_same(written):
    card("a", supplier=written, sub_processors=[])
    assert impact("Example Cloud")["a"][0] == "affected"


@pytest.mark.parametrize("written,asked", [("Exmaple Cloud", "Example Cloud"), ("Example Cloud Japan", "Example Cloud"), ("Example", "Example Cloud"), ("示例云计算有限公司", "示例云"), ("Ехample Cloud", "Example Cloud")])
def test_a_similar_name_goes_to_a_person(written, asked):
    card("a", supplier=written, sub_processors=[])
    assert impact(asked)["a"][0] == "similar"


@pytest.mark.parametrize("written,asked", [("科大迅飞", "科大讯飞"), ("阿里雲", "阿里云"), ("騰訊云", "腾讯云"), ("騰訊雲計算有限公司", "腾讯云"), ("字节跳洞", "字节跳动"), ("字节跳洞科技", "字节跳动"), ("腾迅", "腾讯"),
                                           ("Mata", "Meta"), ("Meat", "Meta"), ("Mta", "Meta"), ("Mata Platforms", "Meta"), ("AWZ", "AWS"), ("Аcme", "Acme"), ("Асме", "Acme"), ("Αсme Cloud", "Acme")])
def test_one_slip_in_a_short_name_and_a_foreign_letter_go_to_a_person(written, asked):
    card("a", supplier="Own team", sub_processors=[written])
    assert impact(asked)["a"][0] == "similar" and impact(written)["a"][0] == "affected"


@pytest.mark.parametrize("written,asked", [("阿里云", "腾讯云"), ("阿里云计算", "腾讯云"), ("百度", "腾讯"), ("IBM", "AWS"), ("Meta", "Acme"), ("騰訊", "Acme"), ("Lavson Data", "AWS")])
def test_another_supplier_stays_another_supplier(written, asked):
    card("a", supplier=written, sub_processors=[])
    assert impact(asked)["a"][0] == "not_named"


def test_the_group_that_does_not_name_it_shows_the_sub_processors(person):
    card("a", supplier="Omega", sub_processors=["Third", "Fourth"]), card("b", supplier=["One", "Two"], sub_processors=[])
    out = ask(person, "Example Cloud")[1]
    assert "供应商 Omega；子处理者 Third、Fourth" in out and "供应商 One、Two；子处理者 无" in out


@pytest.mark.parametrize("fields", [{}, {"supplier": "Exmaple Cloud", "sub_processors": []}])
def test_unknown_or_similar_alone_is_no_success(person, fields):
    card("a", **fields)
    assert ask(person, "Example Cloud")[0] == 1


def test_chinese_company_forms_and_several_names_of_one_supplier():
    card("a", supplier="示例云股份有限公司", sub_processors=[]), card("b", supplier="Example Cloud", sub_processors=[])
    assert {k: v[0] for k, v in impact("示例云", "Example Cloud").items()} == {"a": "affected", "b": "affected"}


@pytest.mark.parametrize("fields", [{"supplier": "", "sub_processors": []}, {"supplier": "不知道", "sub_processors": []}, {"supplier": "Omega", "sub_processors": None}, {"supplier": "Omega", "sub_processors": ["TBD"]},
                                    {"supplier": 7, "sub_processors": []}, {"supplier": "Omega", "sub_processors": [{"who": "x"}]}, {"supplier": [], "sub_processors": []}, {"supplier": "Omega", "sub_processors": "无"},
                                    {"supplier": "见合同", "sub_processors": []}, {"supplier": "Omega", "sub_processors": ["详见合同附件二"]}, {"supplier": "third party", "sub_processors": []}, {"supplier": "See contract", "sub_processors": []}, {"supplier": "第三方", "sub_processors": []}])
def test_an_answer_that_says_nothing_is_unknown(fields):
    card("a", **fields)
    assert impact("Example Cloud")["a"][0] == "unknown"


def test_what_is_built_on_an_affected_asset_is_affected_too():
    clear = {"supplier": "Own team", "sub_processors": []}
    card("model", supplier="Example Cloud", sub_processors=[]), card("old card")
    card("app", derived_from=["model"], **clear), card("second", derived_from=["app"], **clear)
    card("trained", training_data=["old card"], **clear), card("lost", training_data=[{"dataset": "gone"}], **clear)
    got = {k: v[0] for k, v in impact("Example Cloud").items()}
    assert got == {"model": "affected", "old card": "unknown", "app": "affected", "second": "affected", "trained": "unknown", "lost": "unknown"}


def test_the_command_names_the_owner_and_never_says_unaffected(person):
    code, out = ask(person, "Example Cloud")
    assert code == 1 and "没有登记任何资产" in out
    card("clear", supplier="Other Ltd", sub_processors=[])
    code, out = ask(person, "Example Cloud")
    assert code == 0 and "Other Ltd" in out and "不等于没有受影响" in out
    card("old card"), card("direct", supplier="example cloud", sub_processors=[])
    code, out = ask(person, "Example Cloud")
    assert code == 1 and "不知道" in out and "biz" in out and out.index("direct") < out.index("old card") < out.index("clear")
    code, out = ask(person, " ,. ")
    assert code == 3


def test_an_existing_card_gets_the_fields_and_somebody_answers_for_them(person, monkeypatch, tmp_path):
    from human_approval import reviewers
    order = []
    monkeypatch.setattr(reviewers, "login", order.append)
    aid, f = card("old card"), tmp_path / "more.yaml"
    f.write_text("supplier: Example Cloud\nsub_processors: []\n")
    code, out = person("ai-asset-registry", "update", aid, f, "--by", "dev")
    a = asset_intake.get(aid)
    assert code == 0 and order == ["dev"] and a["card"]["supplier"] == "Example Cloud" and a["card"]["declared_by"] == "dev" and a["state"] == "review"
    assert person("ai-asset-registry", "update", aid, f)[0] == 3  # nobody named
    f.write_text("type: model\n")
    assert person("ai-asset-registry", "update", aid, f, "--by", "dev")[0] == 3 and asset_intake.get(aid)["type"] == "app"


@pytest.mark.parametrize("text", ["未填写", "暂无", "保密", "同上", "待法务确认", "无供应商", "没有供应商", "not applicable", "pending", "to be confirmed", "not known", "other"])
def test_more_answers_that_name_nobody(text):
    card("a", supplier=text, sub_processors=[]), card("b", supplier="Own team", sub_processors=[text])
    assert [v[0] for v in impact("Example Cloud").values()] == ["unknown"] * 2


def test_a_slip_across_a_space_is_found():
    card("a", supplier="Xa1", sub_processors=[])
    assert impact("X Ai")["a"][0] == "similar"


def test_a_name_too_long_to_compare_goes_to_a_person_at_once():
    import time
    card("a", supplier="甲" * 20000, sub_processors=[])
    start = time.process_time()
    assert impact("乙" * 500)["a"][0] == "similar" and impact("Example Cloud")["a"][0] == "similar" and impact("甲" * 20000)["a"][0] == "affected"
    assert time.process_time() - start < 5


def test_a_source_that_cannot_be_read_is_unknown():
    card("a", supplier="Own team", sub_processors=[])
    with asset_intake.db() as c:
        c.execute("UPDATE assets SET card=json_set(card, '$.derived_from', json('{}'))")
    assert impact("Example Cloud")["a"][0] == "unknown"


@pytest.mark.parametrize("field", ["by: x", "aid: AI-APP-0002", "7: x"])
def test_a_field_name_that_is_none_is_refused_in_our_words(tmp_path, field):
    from argparse import Namespace

    from ai_asset_registry import asset_commands
    f = tmp_path / "more.yaml"
    f.write_text(field + "\n")
    with pytest.raises(asset_intake.AssetError, match="没有这个字段"):
        asset_commands._update(Namespace(id=card("a"), fields=f, by="dev"))


def test_a_service_bought_from_a_reseller_is_found_by_its_own_name(person):
    card("OpenAI API", type="saas", supplier="Contoso Reseller", sub_processors=[])
    card("bot", supplier="自研团队", sub_processors=[], derived_from=["OpenAI API"])
    card("chats", type="dataset", source="从 OpenAI 导出", supplier="Contoso Reseller", sub_processors=[])
    card("clear", supplier="自研团队", sub_processors=[])
    got = impact("OpenAI")
    assert {k: v[0] for k, v in got.items()} == {"OpenAI API": "similar", "bot": "similar", "chats": "similar", "clear": "not_named"}
    assert "资产名称 OpenAI API" in got["OpenAI API"][1] and "来源 从 OpenAI 导出" in got["chats"][1]
    assert ask(person, "OpenAI")[0] == 1
    # The name of an asset is no statement about who supplies it, so also the same name is a question
    assert impact("OpenAI API")["OpenAI API"][0] == "similar"


def test_a_list_too_long_to_compare_goes_to_a_person_and_is_no_pass():
    import time
    many = [f"{i} " + "Lavson Data " * 15 for i in range(20000)]
    card("a", supplier="Own team", sub_processors=many), card("b", supplier="Own team", sub_processors=["Example Cloud", *many])
    card("c", supplier="Own team", sub_processors=[f"Lavson {i}" for i in range(1000)])
    start = time.process_time()
    got = impact("Example Cloud")
    assert [got[n][0] for n in "abc"] == ["unknown", "affected", "not_named"] and "1000" in got["a"][1]
    assert time.process_time() - start < 15


@pytest.mark.parametrize("source,result", [(["OpenAI", "内部日志"], "similar"), (["内部日志"], "unknown"), ([], "unknown"), (None, "unknown"), ({"from": "OpenAI"}, "unknown"), (7, "unknown"), ("", "unknown"), ("待定", "unknown"),
                                           ("见合同", "unknown"), (["内部日志"] * 1000 + ["OpenAI"], "unknown"), ("内部日志", "not_named")])
def test_a_data_set_whose_source_is_not_one_plain_text_is_not_filled_in(person, source, result):
    card("a", type="dataset", source=source, supplier="Contoso Reseller", sub_processors=[])
    got = impact("OpenAI")["a"]
    assert got[0] == result and ("来源没有填写或看不懂（source）" in got[1]) == (result != "not_named")
    assert ask(person, "OpenAI")[0] == int(result != "not_named")


def test_a_data_set_without_a_source_is_unknown_and_other_assets_need_none():
    card("a", type="dataset", supplier="Contoso Reseller", sub_processors=[]), card("b", supplier="Contoso Reseller", sub_processors=[])
    assert {k: v[0] for k, v in impact("OpenAI").items()} == {"a": "unknown", "b": "not_named"}


def test_a_source_too_long_to_compare_says_so():
    card("a", type="dataset", source="内部客服日志" * 60, supplier="Own team", sub_processors=[])
    result, why = impact("OpenAI")["a"]
    assert result == "similar" and "超过 300 个字符" in why
