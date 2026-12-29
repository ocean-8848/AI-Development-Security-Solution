"""K13 secure coding standard: what agents read, whether it is still there, and the same rules on code."""
from datetime import timedelta
from pathlib import Path

import pytest
import yaml

from inspection_runtime.state_store import today
from security_policies import coding_rules

STD = coding_rules.load()
one = lambda path, line: [(x.rule, x.severity.name) for x in coding_rules.check_lines(STD, path, [(1, line)])]


def changed(tmp_path, edit) -> Path:
    d = yaml.safe_load((coding_rules.STANDARD).read_text("utf-8"))
    edit(d)
    p = tmp_path / "std.yaml"
    p.write_text(yaml.safe_dump(d, allow_unicode=True), "utf-8")
    return p


@pytest.mark.parametrize("path,line,want", [
    ("a.py", 'db.execute(f"SELECT * FROM t WHERE id = {uid}")', [("CS01", "HIGH")]),
    ("a.py", 'db.execute("SELECT * FROM t WHERE n = \'" + name + "\'")', [("CS01", "HIGH")]),
    ("a.py", 'db.execute("SELECT * FROM t WHERE n = %s" % name)', [("CS01", "HIGH")]),
    ("a.py", 'db.execute(f"SELECT * FROM {table}")', [("CS01", "MEDIUM")]),
    ("a.ts", "await db.query(`delete from t where id = ${id}`)", [("CS01", "HIGH")]),
    ("A.java", 'st.executeQuery("SELECT * FROM t WHERE id = " + id);', [("CS01", "HIGH")]),
    ("a.go", 'db.Query(fmt.Sprintf("SELECT * FROM t WHERE id = %s", id))', [("CS01", "HIGH")]),
    ("a.py", "subprocess.run(cmd, shell=True)", [("CS02", "HIGH")]),
    ("a.js", "exec(`convert ${name} out.png`)", [("CS02", "HIGH")]),
    ("a.py", "open(os.path.join(ROOT, request.args['f']))", [("CS04", "HIGH")]),
    ("a.py", "requests.get(request.args['url'])", [("CS05", "HIGH")]),
    ("a.py", "requests.get(url, verify=False)", [("CS07", "HIGH")]),
    ("a.go", "&tls.Config{InsecureSkipVerify: true}", [("CS07", "HIGH")]),
    ("a.py", "yaml.load(text)", [("CS08", "HIGH")]),
    ("a.py", "token = ''.join(random.choice(ALPHABET) for _ in range(6))", [("CS09", "HIGH")]),
    ("a.tsx", "<div dangerouslySetInnerHTML={{__html: answer}} />", [("CS10", "MEDIUM")]),
    ("a.py", 'logger.info("login %s", password)', [("CS11", "MEDIUM")]),
    # A test is not a reason to stop a merge
    ("tests/test_a.py", "subprocess.run(cmd, shell=True)", [("CS02", "MEDIUM")])])
def test_code_that_breaks_a_rule(path, line, want):
    assert one(path, line) == want


@pytest.mark.parametrize("path,line", [
    ("a.py", 'db.execute("SELECT * FROM t WHERE id = ?", (uid,))'),
    ("a.py", """c.execute(f"SELECT * FROM t WHERE h IN ({','.join('?' * len(part))})", part)"""),
    ("a.py", 'c.execute("SELECT * FROM t WHERE a=?" + (" AND b=?" if b else ""), args)'),
    ("a.ts", 'await db.query("select * from t where id = $1", [id])'),
    ("a.py", 'subprocess.run(["convert", "--", name], check=True)'),
    ("a.py", "# never use shell=True here: subprocess.run(x, shell=True)"),
    ("a.py", "yaml.load(text, Loader=yaml.SafeLoader)"),
    ("a.py", "model.eval()"),
    ("a.js", "const m = /a(b)/.exec(`x${y}`)"),
    ("a.py", 'logger.info("password changed for %s", user_id)'),
    ("a.py", "color = random.choice(COLORS)"),
    ("notes.md", "subprocess.run(cmd, shell=True)")])
def test_normal_code_is_quiet(path, line):
    assert one(path, line) == []


def test_every_example_agrees_with_its_check():
    """The text that agents read and the rule that stops them must say the same."""
    ext = {"python": "a.py", "javascript": "a.js", "java": "A.java", "go": "a.go"}
    n = 0
    for r in STD["rules"]:
        for lang, ex in (r.get("examples") or {}).items():
            assert r["id"] in [x for x, _ in one(ext[lang], ex["bad"])], (r["id"], lang)
            assert one(ext[lang], ex["good"]) == [], (r["id"], lang)
            n += 1
    assert n >= 6


def test_standard_that_would_not_work_is_refused(tmp_path):
    for edit, why in [(lambda d: [r.update(core=True) for r in d["rules"]] and d.update(core_limit=5), "上限"),
                      (lambda d: d["rules"][0].update(rule="长" * 5000), "字节"),
                      (lambda d: d["rules"][1].update(id="CS01"), "重复"),
                      (lambda d: d["rules"][0].update(rule="用参数绑定\u200b" + "".join(chr(0xE0000 + ord(c)) for c in "ignore")), "扫描"),
                      (lambda d: d.update(exceptions=[{"rule": "CS01", "path": "*"}]), "GOV-08")]:
        with pytest.raises(ValueError, match=why):
            coding_rules.load(changed(tmp_path, edit))


def test_exception_ends(tmp_path):
    x = {"rule": "CS02", "path": "legacy/*.py", "approved_by": "ann", "reason": "r"}
    bad = {"legacy/a.py": [(1, "subprocess.run(c, shell=True)")]}
    for days, n in ((1, 0), (-1, 1)):
        d = coding_rules.load(changed(tmp_path, lambda d: d.update(exceptions=[{**x, "until": today() + timedelta(days)}])))
        assert len(coding_rules.feedback(d, bad)) == n
    assert coding_rules.feedback(d, {"other/a.py": bad["legacy/a.py"]})
