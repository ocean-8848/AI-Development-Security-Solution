"""The folders samples/*/bad break many rules at once, so they still fail when one rule is gone. Here every input breaks one rule, and the test
names that rule. The second half is the other way round: content that looks dangerous and is safe must not trigger the rule it looks like."""
import pytest

from credential_management import application_key_audit

rules = lambda found: {f.rule for f in found}


# ---------- K11 application code ----------

@pytest.mark.parametrize("rule,file,text", [
    ("APP01", "web/src/a.ts", "const k = import.meta.env.VITE_ANTHROPIC_TOKEN;"), ("APP02", "server/a.py", 'logging.info("starting with %s", os.environ)'),
    ("APP03", "server/a.py", 'content = f"Use the key {crm_api_key} in the header."'), ("APP04", "server/a.py", "import openai\nsubprocess.run(cmd, capture_output=True)"),
    ("APP05", "server/a.py", 'url = f"https://crm.invalid/v1/customers?api_key={crm_key}"'), ("APP06", "server/a.py", "client = OpenAI()"),
    ("APP07", "mobile/ios/Config.swift", 'let modelKey = "sk-proj-' + "Zq8vN3rT6yLw1KpD9sXe4HbJ7mCf2GaU5oRi" + '"'), ("APP08", "server/a.py", "sentry_sdk.init(send_default_pii=True)"),
    ("APP09", "db/001.sql", "CREATE TABLE t (\n  openai_api_key text\n);"), ("APP10", "server/a.py", '@app.post("/api/chat")\ndef chat(body):\n    return client.chat.completions.create(messages=body["messages"])'),
    ("APP11", "server/a.py", 'MODEL_KEY = "sk-proj-' + "Zq8vN3rT6yLw1KpD9sXe4HbJ7mCf2GaU5oRi" + '"')])
def test_one_mistake_in_application_code(rule, file, text):
    assert rules(application_key_audit.source(text, file)) == {rule}
