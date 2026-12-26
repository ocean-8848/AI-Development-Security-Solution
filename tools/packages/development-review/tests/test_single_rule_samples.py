"""The folders samples/*/bad break many rules at once, so they still fail when one rule is gone. Here every input breaks one rule, and the test
names that rule. The second half is the other way round: content that looks dangerous and is safe must not trigger the rule it looks like."""
import time

import pytest

from development_review import prototype_checks

rules = lambda found: {f.rule for f in found}
TABLE = "create table public.orders (id bigint primary key, owner uuid references auth.users);\nalter table public.orders enable row level security;\n"


# ---------- K25 prototype ----------

@pytest.mark.parametrize("rule,text", [
    ("V001", "create table public.notes (id int);"), ("V002", 'create policy "anyone" on public.orders for select using (true);'), ("V002", "create policy p on public.orders for all using (auth.uid() = owner) with check (true);"),
    ("V003", "insert into storage.buckets (id, name, public) values ('invoices', 'invoices', true);"),
    ("V004", "create function public.total() returns int language sql security definer as 'select 1';")])
def test_one_mistake_in_a_migration(rule, text):
    assert rules(prototype_checks.sql({"supabase/1.sql": TABLE})) == set()
    assert rules(prototype_checks.sql({"supabase/1.sql": TABLE + text})) == {rule}


# ---------- K25 the coding standard on the same files ----------

ANSWER = "answer = client.chat.completions.create(model=m, messages=q).choices[0].message.content\n"


def proto(root, name, text):
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, "utf-8")
    (root / ".gitignore").write_text(".env\n", "utf-8")
    return [(f.rule, f.severity.name, f.file, f.line) for f in prototype_checks.check(root)[0]]


@pytest.mark.parametrize("name,text,expected", [
    ("app.py", ANSWER + "subprocess.run(answer, shell=True)\n", ("CS02", "HIGH", "app.py", 2)),
    ("app.py", ANSWER + "os.system(answer)\n", ("CS02", "HIGH", "app.py", 2)),
    ("app.py", ANSWER + "eval(answer)\n", ("CS02", "MEDIUM", "app.py", 2)),
    ("app.py", ANSWER + "return Markup(answer)\n", ("CS10", "MEDIUM", "app.py", 2)),
    ("lib/run.js", "const answer = await ask(q);\nconst out = eval(answer);\n", ("CS02", "MEDIUM", "lib/run.js", 2)),
    ("lib/run.cjs", "const answer = await ask(q);\nexecSync(`sh -c ${answer}`);\n", ("CS02", "HIGH", "lib/run.cjs", 2)),
    ("index.html", "<p>eval(1)</p>\n<script>\nconst answer = await ask(q);\neval(answer);\n</script>\n", ("CS02", "MEDIUM", "index.html", 4)),
    ("main.go", 'db.Query(fmt.Sprintf("SELECT * FROM t WHERE id = %s", answer))\n', ("CS01", "HIGH", "main.go", 1)),
    ("job.py", "KEY = 'ghp_" + "aB3dE5fG7h" * 4 + "'\n", ("SEC-github_token", "HIGH", "job.py", 1))])
def test_the_answer_of_a_model_in_a_dangerous_place(tmp_path, name, text, expected):
    assert proto(tmp_path, name, text) == [expected]


def test_one_line_is_reported_once(tmp_path):
    assert proto(tmp_path, "lib/a.py", 'db.execute(f"SELECT * FROM t WHERE id = {answer}")\n') == [("V017", "HIGH", "lib/a.py", 1)]
    assert proto(tmp_path / "b", "lib/a.ts", "el.innerHTML = answer;\nother.innerHTML = answer;\n") == [("V016", "MEDIUM", "lib/a.ts", 1), ("CS10", "MEDIUM", "lib/a.ts", 2)]


def test_the_line_in_the_report_holds_no_key_and_has_an_end(tmp_path):
    key = "ghp_" + "aB3dE5fG7h" * 4
    proto(tmp_path, "a.py", f"os.system('curl -H x-token:{key} ' + answer)\n")
    found = prototype_checks.check(tmp_path)[0]
    assert {f.rule for f in found} == {"CS02", "SEC-github_token"} and not any(key in f.evidence for f in found)
    proto(tmp_path, "a.py", "eval(answer);" * 10_000)
    assert all(len(f.evidence) <= 160 for f in prototype_checks.check(tmp_path)[0])


def test_a_bundle_in_one_line_is_read_in_pieces(tmp_path):
    text = 'var a=e.query("x"+c);log.info(b);' * 10_000
    (tmp_path / "a.js").write_text(text + "eval(answer);" + text.replace("query", "get"), "utf-8")
    start = time.monotonic()
    found, notes = prototype_checks.check(tmp_path)
    assert time.monotonic() - start < 20 and "CS02" in rules(found) and any("分段" in n for n in notes)


@pytest.mark.parametrize("name,text", [
    ("app.py", ANSWER + 'subprocess.run(["convert", "--", name, "out.png"], check=True)\ndata = json.loads(answer)\ndb.execute("SELECT * FROM t WHERE id = ?", (uid,))\n# never eval(answer)\n'),
    ("lib/a.ts", 'const data = JSON.parse(answer);\nel.textContent = answer;\nconst m = /a/.exec(answer);\nel.innerHTML = "";\n'),
    ("index.html", "<p>Never call eval(answer) or new Function(x)</p>\n<script src='a.js'></script>\n<script>\nout.textContent = answer;\n</script>\n"),
    ("lib/k.py", 'KEY = os.environ["OPENAI_API_KEY"]\nTOKEN = "<从密钥管理服务读取>"\n')])
def test_an_ordinary_prototype_still_passes(tmp_path, name, text):
    assert proto(tmp_path, name, text) == []
