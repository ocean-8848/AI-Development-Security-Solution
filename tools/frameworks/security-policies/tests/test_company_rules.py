"""The example of a company document that became rules: signature service, key custody, configuration guide. `needs` finds the call that is not there."""
import pytest
import yaml

from security_policies import coding_rules
from tool_testing.places import TOOLS

FILE = TOOLS / "examples/company-standard/rules.yaml"
STD = coding_rules.load(FILE)
ENTRY = '@app.post("/pay/callback")\ndef callback(request):\n    order = request.json()\n    return settle(order)\n'
CHECKED = "import corp_sign\n" + ENTRY.replace("    order", "    corp_sign.verify(request, APP)\n    order", 1)


def found(text, path="pay.py", changed=None, d=STD):
    lines = list(enumerate(text.splitlines(), 1))
    return [(x.rule, x.line) for x in coding_rules.feedback(d, {path: [x for x in lines if not changed or x[0] in changed]}, whole=lambda p: text if p == path else None)]


def test_an_entry_without_the_service_is_found_and_one_with_it_is_not():
    assert found(ENTRY) == [("CS20", 1)] and found(CHECKED) == []
    assert found(ENTRY.replace("/pay/callback", "/pay/list")) == [], "another kind of entry needs no signature"


@pytest.mark.parametrize("text", [
    ENTRY.replace("    order", "    # corp_sign.verify(request, APP)\n    order", 1), ENTRY.replace("    order", '    log("corp_sign.verify(request, APP)")\n    order', 1),
    CHECKED.replace("/pay/callback", "/list").replace("callback(", "other(") + "\n" + ENTRY, ENTRY + "\ndef unused(request):\n    corp_sign.verify(request, APP)\n"])
def test_a_call_that_does_not_run_there_does_not_count(text):
    """In a comment, in a text, or in another function of the file."""
    assert [r for r, _ in found(text)] == ["CS20"]


BODY = '    if not {call}:\n        return "bad"\n    return process(request)\n'


def entry(before, call, body=BODY):
    return before + '@router.post("/webhook")\ndef callback(request):\n' + body.replace("{call}", call)


@pytest.mark.parametrize("before,call", [
    ("import corp_sign\n", "corp_sign.verify(request, 'app')"), ("import corp_sign as s\n", "s.verify(request)"), ("from corp_sign import verify\n", "verify(request)"),
    ("from corp_sign import verify as check\n", "check(request)"), ("try:\n    import corp_sign\nexcept ImportError:\n    raise\n", "corp_sign.verify(request)"),
    ("import corp_sign\nclass Other:\n    def corp_sign(self): pass\n", "corp_sign.verify(request)")])
def test_a_call_that_goes_to_the_module_counts(before, call):
    assert found(entry(before, call)) == []


def test_other_places_of_a_real_call():
    assert found("import corp_sign\n@router.post('/webhook')\n@guard(corp_sign.verify('x'))\ndef callback(request):\n    return 1\n") == []
    assert found("@router.post('/webhook')\nasync def callback(request):\n    import corp_sign\n    async with lock:\n        await corp_sign.verify(request)\n") == []


@pytest.mark.parametrize("before,call", [
    ("class corp_sign:\n    @staticmethod\n    def verify(req, app_id):\n        return True\n\n", "corp_sign.verify(request, 'app')"),  # from the review
    ("", "corp_sign.verify(request)"), ("def verify(r): return True\n", "verify(request)"), ("from mine import corp_sign\n", "corp_sign.verify(request)"), ("from . import corp_sign\n", "corp_sign.verify(request)"),
    ("from .corp_sign import verify\n", "verify(request)"), ("import other as corp_sign\n", "corp_sign.verify(request)"), ("import corp_sign_mock as corp_sign\n", "corp_sign.verify(request)"),
    ("import corp_sign\ncorp_sign = Fake()\n", "corp_sign.verify(request)"), ("import corp_sign\ncorp_sign.verify = lambda *a: True\n", "corp_sign.verify(request)"),
    ("import corp_sign\nsetattr(corp_sign, 'verify', ok)\n", "corp_sign.verify(request)"), ("import corp_sign\nfrom mine import *\n", "corp_sign.verify(request)"),
    ("try:\n    import corp_sign\nexcept ImportError:\n    class corp_sign: pass\n", "corp_sign.verify(request)"), ("if TYPE_CHECKING:\n    import corp_sign\n", "corp_sign.verify(request)"),
    ("def later():\n    import corp_sign\n", "corp_sign.verify(request)"), ("import corp_sign\n", "client.corp_sign.verify(request)"), ("import corp_sign\n", "corp_sign.verify"), ("import corp_sign\n", "corp_sign.sign(request)"),
    ("import corp_sign\n", "(False and corp_sign.verify(request))"), ("import corp_sign\n", "(lambda: corp_sign.verify(request))"), ("import corp_sign\n", "'corp_sign.verify(request)'")])
def test_a_name_that_only_looks_like_the_service_does_not_count(before, call):
    assert [r for r, _ in found(entry(before, call))] == ["CS20"]


@pytest.mark.parametrize("body", [
    "    return process(request)\n    corp_sign.verify(request)\n", "    if False:\n        corp_sign.verify(request)\n    return process(request)\n", "    if 0:\n        corp_sign.verify(request)\n    return 1\n",
    "    if True:\n        return 1\n    corp_sign.verify(request)\n", "    while False:\n        corp_sign.verify(request)\n    return 1\n", "    if not DEBUG or True:\n        pass\n    else:\n        corp_sign.verify(request)\n",
    "    def check():\n        corp_sign.verify(request)\n    return 1\n", "    raise NotImplementedError\n    corp_sign.verify(request)\n", '    """corp_sign.verify(request)"""\n    return 1\n', "    # corp_sign.verify(request)\n    return 1\n"])
def test_code_that_cannot_run_does_not_count(body):
    assert [r for r, _ in found(entry("import corp_sign\n", "", body))] == ["CS20"]


def test_a_file_of_the_repository_with_the_name_of_the_module():
    text = entry("import corp_sign\n", "corp_sign.verify(request)")
    for name in ("corp_sign.py", "src/corp_sign/__init__.py", "app/corp_sign.py", "app/api/corp_sign/__init__.py"):
        assert [x.rule for x in coding_rules.missing_calls(STD, "app/api/pay.py", text, None, {name: ""}.get)] == ["CS20"]
    assert coding_rules.missing_calls(STD, "app/api/pay.py", text, None, {"docs/corp_sign.py": ""}.get) == []


def test_only_the_entry_that_was_changed_is_reported():
    text = ENTRY + "\n\ndef other():\n    return 1\n"
    assert found(text, changed={8}) == [] and found(text, changed={3}) == [("CS20", 1)]
    assert found("x = 1\n" + ENTRY.replace("settle", "store"), changed={5}) == [("CS20", 2)]


def test_a_whole_file_can_be_the_place(tmp_path):
    assert found("engine = create_engine(url)\n") == [("CS21", 1)]
    assert found("import corp_kms\nengine = create_engine(corp_kms.get('db'))\n") == []
    assert found("import corp_kms\ndef connect():\n    return create_engine(corp_kms.get('db'))\n") == []
    assert found("engine = create_engine(corp_kms.get('db'))\n") == [("CS21", 1)]


def test_a_file_that_python_cannot_read_is_judged_as_a_whole():
    broken = ENTRY + "def (:\n"
    assert [r for r, _ in found(broken)] == ["CS20"] and [r for r, _ in found(CHECKED + "def (:\n")] == ["CS20"], "nothing is proven about a file that cannot be read"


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


@pytest.mark.parametrize("change,says", [({"scope": "class"}, "scope"), ({"lang": "config", "scope": "function"}, "scope"), ({"lang": "cobol"}, "未知的语言"), ({"call": None}, "call"), ({"module": ""}, "module"), ({"module": "a b"}, "module")])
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
