"""The folders samples/*/bad break many rules at once, so they still fail when one rule is gone. Here every input breaks one rule, and the test
names that rule. The second half is the other way round: content that looks dangerous and is safe must not trigger the rule it looks like."""
import time

import pytest

from security_policies import application_source_rules, secret_detection

rules = lambda found: {f.rule for f in found}
JWT = "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.eyJpc3MiOiAic3VwYWJhc2UiLCAicmVmIjogImRlbW8iLCAicm9sZSI6ICJzZXJ2aWNlX3JvbGUifQ.fakesignaturefakesignature"


# ---------- K25 prototype ----------

@pytest.mark.parametrize("rule,file,text", [
    ("V010", "server/db.ts", f'createClient("https://demo.supabase.co", "{JWT}")'), ("V011", "server/a.ts", "const k = import.meta.env.VITE_OPENAI_API_KEY;"),
    ("V012", "src/ask.ts", 'fetch("https://api.openai.com/v1/responses")'), ("V013", "firestore.rules", "match /{d=**} { allow read, write: if true; }"),
    ("V013", "database.rules.json", '{"rules": {".read": true}}'), ("V014", "app/api/orders/route.ts", "export async function POST(req) { return save(await req.json()); }"),
    ("V015", "server/a.ts", 'res.setHeader("Access-Control-Allow-Origin", "*")'), ("V016", "src/a.ts", "el.innerHTML = answer;"),
    ("V017", "server/a.ts", "db.query(`delete from orders where id = ${id}`)"), ("V018", "server/a.ts", "const isAdmin = req.body.isAdmin;"),
    ("V019", "server/a.ts", 'connect("postgres://app:notarealone@db.prod.example/app")')])
def test_one_mistake_in_a_prototype(rule, file, text):
    assert rules(application_source_rules.source(text, file)) == {rule}


# ---------- K11 secrets: an expression is none, and a real one stays one in every kind of file ----------

@pytest.mark.parametrize("file,text", [
    ("a.vue", "post({password: password.value})"), ("a.ts", "const f = {password: formData.password, x}"), ("a.ts", "access_token = data?.access_token"), ("a.js", "this.password = password;"), ("a.js", "this.#password = options.password2;"),
    ("main.tf", "password = var.db_password"), ("a.py", "return {'access_token': access_token, 'token_type': 'bearer'}"), ("a.py", "form = f({'client_secret': client_secret}).encode()"), ("a.css", "input#password:focus-visible { }"),
    ("a.py", "token = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.abcdefghijkl'")])
def test_an_expression_is_no_secret(file, text):
    assert secret_detection.scan_lines(text, file) == []


@pytest.mark.parametrize("file,text", [
    (".env", "DB_PASSWORD=correct.horse.battery"), ("a.yml", "password: secretvalue"), ("a.yml", "password:active-directory-1"), ("a.sh", "export PASSWORD=hunterhunter"), ("a.py", "dsn = 'host=x password=correct.horse port=1'"), ("a.py", "# password: correct.horse"), ("a.py", "password = 'correct.horse'"),
    ("a.js", "run(`mysql --password=correct.horse x`)"), ("a.py", "PASSWORD=Tr0ub4dor.x9"), ("tests/test_a.py", "password = 'password123'"), ("a.yml", "u: postgres://postgres:postgres@localhost/app"), ("", "password=correct.horse")])
def test_a_scan_of_what_is_there_loses_nothing(file, text):
    assert len(secret_detection.scan_lines(text, file)) == 1


@pytest.mark.parametrize("file,text", [
    ("docker-compose.yml", "POSTGRES_PASSWORD: postgres\nMYSQL_ROOT_PASSWORD: rootpassword"), ("values.yaml", "existingSecret: my-release-postgresql"), ("a.rb", "password = params[:password]"), ("main.tf", "password = var.db_password1")])
def test_everyday_lines_of_a_commit(file, text):
    assert secret_detection.scan_lines(text, file, development=True) == []


@pytest.mark.parametrize("file,text", [("values.yaml", "clientSecret: my-release-q8Zr2Lw9"), ("a.rb", "password = 'Tr0ub4dor-3x'"), ("main.tf", 'password = "var.Tr0ub4dor"'), ("a.yml", "POSTGRES_PASSWORD: postgres-Xk29")])
def test_a_password_beside_them_is_found(file, text):
    assert len(secret_detection.scan_lines(text, file, development=True)) == 1


def test_a_long_line_takes_no_time():
    start = time.monotonic()
    secret_detection.scan_lines("var a=e.b(c);x={password:e.password,q:'z'};" * 20_000, "a.min.js")
    assert time.monotonic() - start < 10
