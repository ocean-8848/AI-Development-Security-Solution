"""The folders samples/*/bad break many rules at once, so they still fail when one rule is gone. Here every input breaks one rule, and the test
names that rule. The second half is the other way round: content that looks dangerous and is safe must not trigger the rule it looks like."""
import pytest

from security_policies import application_source_rules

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
