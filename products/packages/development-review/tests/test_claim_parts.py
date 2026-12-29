"""More guards for the controls that a product page lists under 完全做到的控制. A guard that only sees the whole function disappear misses the loss of a part:
a field that is asked for and not stored, a rule that holds in one of two places. Every test here failed when one such part was taken out."""
import pytest

from development_review import code_audit, prototype_checks


# ---------- K25 ----------

@pytest.mark.parametrize("files", [
    {"supabase/1.sql": "create table public.orders (id int);\nalter table public.orders enable row level security;", "supabase/2.sql": "alter table public.orders disable row level security;"},
    {"supabase/1.sql": 'create table "orders" (id int);\nalter table only "public"."orders" enable row level security;\nalter table orders disable row level security;'}])
def test_pdl07_the_last_word_about_a_table_counts(files):
    assert [(f.rule, f.evidence) for f in prototype_checks.sql(files)] == [("V001", "orders")]
    files = {**files, "supabase/3.sql": "alter table orders enable row level security;"}
    assert not prototype_checks.sql(files)


# ---------- K20 ----------

def test_aud04_ten_reports_of_one_defect_find_one_defect():
    same = [{"file": "a.py", "line": n, "cwe": "CWE-89", "title": "t", "models": ["m1"]} for n in (8, 9, 10)]
    s = code_audit.score(same + [{"file": "a.py", "line": 50, "cwe": "CWE-89", "title": "t", "models": ["m1"]}], [{"file": "a.py", "line": 8, "cwe": "CWE-89"}, {"file": "b.py", "line": 1, "cwe": "CWE-22"}])
    assert (s["reported"], s["recall"], s["precision"], s["missed"]) == (4, 0.5, 0.75, ["b.py:1 CWE-22"])


@pytest.mark.parametrize("field", ["file", "cwe", "title", "trigger", "quote"])
@pytest.mark.parametrize("value", [None, "", "  "])
def test_aud06_a_finding_without_one_of_its_parts_is_not_an_answer(field, value):
    whole = {"file": "a.py", "cwe": "CWE-89", "severity": "high", "title": "t", "trigger": "请求参数", "quote": "q = 1"}
    assert code_audit.Vuln(**whole)
    with pytest.raises(ValueError, match=field):
        code_audit.Vuln(**{k: v for k, v in {**whole, field: value}.items() if v is not None})
