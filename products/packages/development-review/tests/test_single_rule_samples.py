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


@pytest.mark.parametrize("name,line", [
    ("run.js", "exec(answer);"), ("run.js", "window.eval(answer);"), ("run.js", "execSync(answer);"), ("run.js", "cp.exec(answer);"), ("run.js", "require('child_process').execSync(`sh ${answer}`);"),
    ("run.js", "spawn(answer, {shell: true});"), ("run.js", "spawn('sh', ['-c', answer]);"), ("run.js", "Function(answer)();"), ("run.js", "vm.runInNewContext(answer);"), ("run.js", "el.innerHTML += answer;"),
    ("run.js", "el.outerHTML = answer;"), ("run.js", "el.insertAdjacentHTML('beforeend', answer);"), ("run.js", "document.write(answer);"), ("run.js", "$('#x').html(answer);"),
    ("app.py", "run(answer, shell=True)"), ("app.py", "from os import path, system"), ("app.py", "subprocess.run(['bash', '-c', answer])"), ("app.py", "subprocess.getoutput(answer)"),
    ("app.py", "await asyncio.create_subprocess_shell(answer)"), ("app.py", "subprocess.run(answer, shell=1)"), ("app.py", "exec (answer)"), ("app.py", "render_template_string(answer)"),
    ("app.py", "st.markdown(answer, unsafe_allow_html=True)"), ("page.html", "<p>{{ answer|safe }}</p>"), ("page.htm", "<script>eval(answer)</script>")])
def test_other_plain_forms_of_a_dangerous_call(tmp_path, name, line):
    assert [x[3] for x in proto(tmp_path, name, f"\n{line}\n")] == [2]


def test_the_result_says_what_it_does_not_follow(tmp_path):
    assert proto(tmp_path, "app.py", 'sql = f"SELECT {answer}"\ndb.execute(sql)\n') == []
    assert any("不跟踪数据" in n for n in prototype_checks.check(tmp_path)[1])


# Login code as the documentation of each framework shows it
LOGINS = {
    "src/Login.vue": """<script setup>
const password = ref('')
const form = reactive({password: formData.password})
async function login() {
  const data = await api.post('/login', {username: name.value, password: password.value})
  const access_token = data.access_token
  this.password = password;
  child.exec(cmd => cmd)
  if (el.innerHTML == x) return
}
</script>
<style>
#password:focus-visible { outline: none }
</style>
""",
    "api/main.py": """from fastapi import Depends
@app.post("/token")
async def login(form: OAuth2PasswordRequestForm = Depends()):
    access_token = create_access_token(form.username)
    user = authenticate(username=form.username, password=form.password)
    return {'access_token': access_token, 'token_type': 'bearer'}
DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://postgres:postgres@localhost:5432/app")
""",
    "web/app.py": """import hashlib, random
etag = hashlib.md5(body).hexdigest()
digest = hashlib.sha1(body, usedforsecurity=False)
session['quiz'] = random.choice(QUIZZES)
def exec(self): pass
""",
    "src/a.js": "class A {\n  exec(cmd) { }\n  exec(cmd, done) {\n  }\n}\n",
    "tests/test_login.py": """def test_login(client):
    assert client.post('/login', json={'username': 'ann', 'password': 'password123'}).status_code == 200
""",
    "src/i18n/en.json.ts": 'export default {"password": "Password is required"}\n'}


@pytest.mark.parametrize("name", LOGINS)
def test_an_ordinary_login_passes(tmp_path, name):
    assert proto(tmp_path, name, LOGINS[name]) == []


@pytest.mark.parametrize("name,line,rule", [
    ("a.py", "session['token'] = random.choice(ALL)", "CS09"), ("a.py", "session_id = random.randint(1, 9)", "CS09"), ("a.py", "sign = hashlib.md5(password)", "CS09"),
    ("a.py", "URL = 'postgresql://app:Tr0ub4dor-3x@db.corp.internal/app'", "SEC-url_password"), ("a.py", "password = 'Tr0ub4dor-and-3'", "SEC-assigned_secret")])
def test_a_real_one_is_still_found(tmp_path, name, line, rule):
    assert rule in [x[0] for x in proto(tmp_path, name, line + "\n")]


def test_a_page_of_open_tags_takes_no_time(tmp_path):
    start = time.monotonic()
    proto(tmp_path, "a.html", "<script " * 200_000)
    proto(tmp_path / "b", "b.html", "<script></script>\n" * 100_000)
    assert time.monotonic() - start < 20
