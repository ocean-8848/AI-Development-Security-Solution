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


def test_chinese_company_forms_and_several_names_of_one_supplier():
    card("a", supplier="示例云股份有限公司", sub_processors=[]), card("b", supplier="Example Cloud", sub_processors=[])
    assert {k: v[0] for k, v in impact("示例云", "Example Cloud").items()} == {"a": "affected", "b": "affected"}


@pytest.mark.parametrize("fields", [{"supplier": "", "sub_processors": []}, {"supplier": "不知道", "sub_processors": []}, {"supplier": "Other", "sub_processors": None}, {"supplier": "Other", "sub_processors": ["TBD"]},
                                    {"supplier": 7, "sub_processors": []}, {"supplier": "Other", "sub_processors": [{"who": "x"}]}, {"supplier": [], "sub_processors": []}, {"supplier": "Other", "sub_processors": "无"}])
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
