"""The folders samples/*/bad break many rules at once, so they still fail when one rule is gone. Here every input breaks one rule, and the test
names that rule. The second half is the other way round: content that looks dangerous and is safe must not trigger the rule it looks like."""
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
