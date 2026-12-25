"""The example of a company document that became rules: signature service, key custody, configuration guide. `needs` finds the call that is not there."""
import pytest
import yaml

from security_policies import coding_rules
from tool_testing.places import TOOLS

FILE = TOOLS / "examples/company-standard/rules.yaml"
STD = coding_rules.load(FILE)
ENTRY = '@app.post("/pay/callback")\ndef callback(request):\n    order = request.json()\n    return settle(order)\n'
CHECKED = ENTRY.replace("    order", "    corp_sign.verify(request, APP)\n    order", 1)


def found(text, path="pay.py", changed=None, d=STD):
    lines = list(enumerate(text.splitlines(), 1))
    return [(x.rule, x.line) for x in coding_rules.feedback(d, {path: [x for x in lines if not changed or x[0] in changed]}, whole=lambda p: text)]


def test_an_entry_without_the_service_is_found_and_one_with_it_is_not():
    assert found(ENTRY) == [("CS20", 1)] and found(CHECKED) == []
    assert found(ENTRY.replace("/pay/callback", "/pay/list")) == [], "another kind of entry needs no signature"


@pytest.mark.parametrize("text", [
    ENTRY.replace("    order", "    # corp_sign.verify(request, APP)\n    order", 1), ENTRY.replace("    order", '    log("corp_sign.verify(request, APP)")\n    order', 1),
    CHECKED.replace("/pay/callback", "/list").replace("callback(", "other(") + "\n" + ENTRY, ENTRY + "\ndef unused(request):\n    corp_sign.verify(request, APP)\n"])
def test_a_call_that_does_not_run_there_does_not_count(text):
    """In a comment, in a text, or in another function of the file."""
    assert [r for r, _ in found(text)] == ["CS20"]


def test_only_the_entry_that_was_changed_is_reported():
    text = ENTRY + "\n\ndef other():\n    return 1\n"
    assert found(text, changed={8}) == [] and found(text, changed={3}) == [("CS20", 1)]
    assert found("x = 1\n" + ENTRY.replace("settle", "store"), changed={5}) == [("CS20", 2)]


def test_a_whole_file_can_be_the_place(tmp_path):
    assert found("engine = create_engine(url)\n") == [("CS21", 1)]
    assert found("engine = create_engine(corp_kms.get('db'))\n") == []


def test_a_file_that_python_cannot_read_is_judged_as_a_whole():
    broken = ENTRY + "def (:\n"
    assert [r for r, _ in found(broken)] == ["CS20"] and found(CHECKED + "def (:\n") == []


def test_without_the_whole_file_nothing_is_said_about_missing_calls():
    assert coding_rules.feedback(STD, {"pay.py": list(enumerate(ENTRY.splitlines(), 1))}) == []


def test_configuration_files_are_checked_with_the_same_rules():
    assert ("CS21", 2) in found("db:\n  password: hunter22\n", "app.yml") and found("db:\n  password: kms://pay/db\n  secret: ${SECRET}\n", "app.yml") == []
    assert found("debug = true\n", "app.properties") == [("CS22", 1)]


def test_the_agent_reads_when_and_what_to_use():
    text = coding_rules.core(STD)
    assert "新增支付回调" in text and "corp_sign.verify(request, app_id)" in text and "https://docs.corp.example.com/security/sign" in text
    assert "CS22" not in text and "新增或修改生产环境的配置文件" in coding_rules.by_language(STD, "config")
    said = coding_rules.message(STD, coding_rules.feedback(STD, {"pay.py": [(1, "")]}, whole=lambda p: ENTRY))
    assert "CS20" in said and "corp_sign.verify" in said and "example-1" in said


def test_the_example_fits_into_the_standard_of_the_tool(tmp_path):
    ours, more = yaml.safe_load(coding_rules.STANDARD.read_text("utf-8")), yaml.safe_load(FILE.read_text("utf-8"))
    ours["languages"] |= more["languages"]
    ours["rules"] += more["rules"]
    p = tmp_path / "s.yaml"
    p.write_text(yaml.safe_dump(ours, allow_unicode=True), "utf-8")
    d = coding_rules.load(p)
    assert found(ENTRY, d=d) == [("CS20", 1)] and d["source"]["origin"] == "argument"


@pytest.mark.parametrize("change,says", [({"scope": "class"}, "scope"), ({"lang": "config", "scope": "function"}, "scope"), ({"lang": "cobol"}, "未知的语言"), ({"call": None}, "call")])
def test_a_wrong_need_is_refused(tmp_path, change, says):
    d = yaml.safe_load(FILE.read_text("utf-8"))
    need = d["rules"][0]["needs"][0]
    need |= change
    if need["call"] is None:
        del need["call"]
    p = tmp_path / "s.yaml"
    p.write_text(yaml.safe_dump(d, allow_unicode=True), "utf-8")
    with pytest.raises(ValueError, match=says):
        coding_rules.load(p)
