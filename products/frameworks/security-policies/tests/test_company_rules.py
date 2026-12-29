"""The example of a company document that became rules: signature service, key custody, configuration guide. `needs` finds the call that is not there."""
import pytest
import yaml

from security_policies import coding_rules
from tool_testing.places import TOOLS

FILE = TOOLS / "examples/company-standard/rules.yaml"
STD = coding_rules.load(FILE)
ENTRY = '@app.post("/pay/callback")\ndef callback(request):\n    order = request.json()\n    return settle(order)\n'
CHECKED = "import corp_sign\n" + ENTRY.replace("    order", "    if not corp_sign.verify(request, APP):\n        return \"\", 401\n    order", 1)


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


def state(body, before="import corp_sign\n", d=STD):
    text = before + '@router.post("/webhook")\nasync def callback(request):\n' + "".join(f"    {x}\n" for x in body.split("\n"))
    (x,) = [x for x in coding_rules.needed_calls(d, "pay.py", text) if x["rule"] == "CS20"]
    assert bool(coding_rules.missing_calls(d, "pay.py", text)) == (x["state"] in ("missing", "person"))
    return x["state"], x["why"]


SATISFIED = [
    "if not corp_sign.verify(request):\n    return '', 401\nreturn process(request)", "ok = await corp_sign.verify(request)\nif not ok:\n    raise Denied()\nreturn process(request)",
    "async with lock:\n    if not await corp_sign.verify(request):\n        abort(403)\n    return process(request)", "answer = corp_sign.verify(request)\nvalid = answer.ok\nif valid:\n    return process(request)\nreturn 'bad'",
    "if not request.headers.get('X-Sign') or not corp_sign.verify(request):\n    return Response(status=401)\nreturn process(request)", "if len(request.body) > 9:\n    return JSONResponse({'e': 1}, status_code=status.HTTP_413_TOO_LARGE)\nif not corp_sign.verify(request):\n    raise Denied()\nreturn process(request)",
    "try:\n    ok = corp_sign.verify(request)\nexcept ServiceError:\n    raise HTTPException(503)\nif not ok:\n    return '', 401\nreturn process(request)", "try:\n    order = request.json()\nexcept ValueError:\n    return 'bad json', 400\nif not corp_sign.verify(request):\n    abort(401)\nreturn process(order)",
    "assert corp_sign.verify(request)\nreturn process(request)", "return process(request) if corp_sign.verify(request) else ('', 401)", "if kind == 'a':\n    ok = corp_sign.verify(request, 'a')\nelse:\n    ok = corp_sign.verify(request, 'b')\nif not ok:\n    abort(401)\nreturn process(request)",
    "match corp_sign.verify(request):\n    case True:\n        return process(request)\n    case _:\n        abort(401)", "if (ok := corp_sign.verify(request)) is False:\n    abort(401)\nreturn process(request)", "while not corp_sign.verify(request):\n    abort(401)\nreturn process(request)",
]


@pytest.mark.parametrize("body", SATISFIED)
def test_a_result_that_decides_before_every_return_is_enough(body):
    assert state(body) == ("satisfied", "")


@pytest.mark.parametrize("body,why", [
    ("corp_sign.verify(request)\nreturn process(request)", "丢弃"), ("await corp_sign.verify(request)\nreturn process(request)", "丢弃"), ("ok = corp_sign.verify(request)\nreturn process(request)", "丢弃"), ("_ = corp_sign.verify(request)\nreturn process(request)", "丢弃"),
    ("ok = corp_sign.verify(request)\nlog.info(ok)\nreturn process(request)", "没有用于判断"), ("return process(request, corp_sign.verify(request))", "没有用于判断"),
    ("if not corp_sign.verify(request):\n    log.warning('bad')\nreturn process(request)", "两种结果都继续"),
    ("try:\n    if not corp_sign.verify(request):\n        abort(401)\nexcept Exception:\n    pass\nreturn process(request)", "try"), ("try:\n    if not corp_sign.verify(request):\n        abort(401)\nexcept Exception as e:\n    log.error(e)\nreturn process(request)", "try"),
    ("try:\n    if not corp_sign.verify(request):\n        abort(401)\nexcept Exception:\n    return process(request)\nreturn process(request)", "try"), ("with contextlib.suppress(Exception):\n    if not corp_sign.verify(request):\n        abort(401)\nreturn process(request)", "try"),
    ("if PROD:\n    if not corp_sign.verify(request):\n        abort(401)\nreturn process(request)", "分支"), ("if PROD and not corp_sign.verify(request):\n    abort(401)\nreturn process(request)", "分支"),
    ("if request.debug:\n    return process(request)\nif not corp_sign.verify(request):\n    abort(401)\nreturn process(request)", "分支"), ("if request.debug or corp_sign.verify(request):\n    return process(request)\nabort(401)", "分支"),
    ("for x in items:\n    if not corp_sign.verify(x):\n        abort(401)\nreturn process(request)", "分支"), ("match kind:\n    case 'a':\n        if not corp_sign.verify(request):\n            abort(401)\nreturn process(request)", "分支"),
    ("if request.debug:\n    return process(request), 400\nif not corp_sign.verify(request):\n    abort(401)\nreturn process(request)", "分支"), ("while busy():\n    if not corp_sign.verify(request):\n        abort(401)\nreturn process(request)", "分支"),
    ("if PROD:\n    if not corp_sign.verify(request):\n        abort(401)\nprocess(request)", "分支")])
def test_a_call_that_does_not_protect_goes_to_a_person_with_the_reason(body, why):
    got, said = state(body)
    assert got == "person" and why in said


def test_the_finding_says_what_is_wrong():
    (f,) = coding_rules.missing_calls(STD, "pay.py", "import corp_sign\n" + ENTRY.replace("    order", "    corp_sign.verify(request)\n    order", 1))
    assert "需要人判断" in f.title and "返回值被丢弃" in f.title and f.engine == coding_rules.MISSING


def test_a_service_that_raises_or_gives_a_value_is_written_into_the_rule(tmp_path):
    """The way for a service without a result to look at: the standard says so, once, for everybody."""
    def standard(result):
        d = yaml.safe_load(FILE.read_text("utf-8"))
        d["rules"][0]["needs"][0]["result"] = result
        (p := tmp_path / f"{result}.yaml").write_text(yaml.safe_dump(d, allow_unicode=True), "utf-8")
        return coding_rules.load(p)
    alone = "corp_sign.verify(request)\nreturn process(request)"
    assert state(alone)[0] == "person" and state(alone, d=standard("raises"))[0] == "satisfied" and state(alone, d=standard("used"))[0] == "person"
    assert state("try:\n    corp_sign.verify(request)\nexcept Exception:\n    pass\nreturn process(request)", d=standard("raises"))[0] == "person"
    assert state("text = corp_sign.verify(request)\nreturn process(text)", d=standard("used"))[0] == "satisfied"
    with pytest.raises(ValueError, match="result"):
        standard("maybe")


def test_decorators():
    assert state("return 1", "import corp_sign\n@corp_sign.verify('x')\n")[0] == "satisfied", "the service stands around the function"
    assert state("return 1", "import corp_sign\n@guard(corp_sign.verify('x'))\n")[0] == "person"


def test_where_no_path_is_read_the_answer_is_only_that_there_is_a_call(tmp_path):
    assert [x["state"] for x in coding_rules.needed_calls(STD, "a.py", "import corp_kms\nengine = create_engine(corp_kms.get('db'))\n")] == ["seen"]
    d = yaml.safe_load(FILE.read_text("utf-8"))
    d["languages"]["javascript"] = ["*.js"]
    d["rules"][0]["needs"].append({"lang": "javascript", "severity": "high", "scope": "file", "where": "app\\.post", "call": "corpSign\\.verify\\("})
    (p := tmp_path / "s.yaml").write_text(yaml.safe_dump(d, allow_unicode=True), "utf-8")
    js = lambda text: [x["state"] for x in coding_rules.needed_calls(coding_rules.load(p), "a.js", text)]
    assert js("app.post('/x', r => { corpSign.verify(r); go(r) })") == ["seen"] and js("app.post('/x', go)") == ["missing"]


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
