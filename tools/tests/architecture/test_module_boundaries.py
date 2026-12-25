"""Which module may use what of another one. The rules have no list of exceptions: a finding is fixed in the product code.

Each rule is also asked about a wrong example, so that a rule that finds nothing is known to look."""
import code_map as c
import pytest

SRC = c.sources()


def test_no_import_cycle():
    """Imports inside functions count: they hide a cycle from Python, not from the person who wants to move the module."""
    found = [" → ".join(x) for x in c.cycles(c.imports(SRC))]
    assert not found, f"{len(found)} cycles:\n" + "\n".join(found)


def test_no_private_member_of_another_module():
    found = c.private_uses(SRC)
    assert not found, f"{len(found)} uses:\n" + "\n".join(found)


def test_no_sql_on_a_table_of_another_module():
    found = c.foreign_sql(SRC)
    assert not found, f"{len(found)} places:\n" + "\n".join(found)


def test_no_table_definition_of_another_module():
    found = c.foreign_schemas(SRC)
    assert not found, f"{len(found)} places:\n" + "\n".join(found)


def test_the_tables_are_found():
    assert len(c.table_owners(SRC)) > 40


def test_every_table_has_one_owner():
    """All components share one database. Two layouts under one name: whoever comes second cannot work."""
    found = {t: sorted(o) for t, o in c.table_owners(SRC).items() if len(o) > 1}
    assert not found, found


def test_only_the_command_line_loads_modules_by_name():
    """A name in a text is an import that nobody sees. Only the entry needs it."""
    assert [n for n, m in c.read(SRC).items() if m.dynamic] == ["adss.cli"]


def test_the_command_line_is_imported_by_nobody():
    assert not [n for n, to in c.imports(SRC).items() if "adss.cli" in to]


# ---------- the rules fail when they should ----------

def two(a: str, b: str = "", **more) -> dict:
    return {"p": "", "p.a": a, "p.b": b, **{f"p.{k}": v for k, v in more.items()}}


@pytest.mark.parametrize("src", [
    two("from . import b", "from . import a"),
    two("from .b import x", "from p.a import y"),
    two("import p.b", "import p.a as z"),
    two("def f():\n    from .b import x", "def g():\n    from . import a"),
    two("if TYPE_CHECKING:\n    from .b import x", "from .a import y"),
    two("from . import b", "import importlib\nimportlib.import_module('p.a')"),
    two("from . import b", "from importlib import import_module\nNAMES = {'x': ('a', 'help')}\nimport_module(f'p.{NAMES}')"),
    two("from . import b", "from . import c", c="from . import a"),
    {"p": "", "p.a": "from q import b", "q": "", "q.b": "from p.a import x"}])
def test_a_cycle_is_found(src):
    assert len(c.cycles(c.imports(src))) == 1


def test_each_cycle_is_counted_once():
    src = two("from . import b, c", "from . import a", c="from . import b")
    assert c.cycles(c.imports(src)) == [["p.a", "p.b", "p.a"], ["p.a", "p.c", "p.b", "p.a"]]
    assert not c.cycles(c.imports(two("from . import b, c", "from . import c", c="import json")))


CLASS = "class Base:\n    def _hook(self): pass\n    def run(self): self._x = 1\n"


@pytest.mark.parametrize("a,b", [
    ("from .b import _f", "def _f(): pass"),
    ("from .b import _f as f", "_f = 1"),
    ("from . import b\nb._f()", "def _f(): pass"),
    ("from . import b as z\ndef g():\n    return z._f", "_f = 1"),
    ("import p.b\np.b._f()", "def _f(): pass"),
    ("from . import b\ngetattr(b, '_f')", "def _f(): pass"),
    ("from .b import Base\nclass C(Base):\n    def _hook(self): pass", CLASS),
    ("from . import b\nclass C(b.Base):\n    def go(self): super()._hook()", CLASS),
    ("from . import b\nclass C(b.Base):\n    def go(self): self._hook()", CLASS),
    ("from .b import Base\nBase()._x", CLASS)])
def test_a_private_use_is_found(a, b):
    assert len(c.private_uses(two(a, b))) == 1


def test_own_private_members_and_public_ones_pass():
    assert not c.private_uses(two("from . import b\nfrom .b import f\n_g = 1\nclass C(b.Base):\n    def _own(self): return self._own, _g, b.f, b.__doc__\n    def hook(self): super().hook()",
                                  "def f(): pass\nclass Base:\n    def hook(self): self._mine()\n    def _mine(self): pass"))


TABLE = 'SCHEMA = """CREATE TABLE IF NOT EXISTS things(id TEXT);\nCREATE TABLE IF NOT EXISTS more_things(id TEXT);"""'


@pytest.mark.parametrize("a", [
    'c.execute("SELECT * FROM things WHERE id=?")', 'c.execute("SELECT 1 FROM mine m JOIN more_things t ON 1")', 'c.execute("INSERT OR REPLACE INTO things VALUES(?)")',
    'c.execute("UPDATE things SET id=1")', 'c.execute(f"DELETE FROM things WHERE {x}")', 'c.execute("SELECT * " + "FROM things")', 'c.execute("select id from things")',
    'c.execute("SELECT * FROM mine, things")', 'c.execute("ALTER TABLE things ADD COLUMN x")', 'c.execute("CREATE INDEX IF NOT EXISTS i ON things(id)")',
    'for t in ("things", "mine"):\n    c.execute(f"DELETE FROM {t}")'])
def test_foreign_sql_is_found(a):
    assert len(c.foreign_sql(two('S = "CREATE TABLE IF NOT EXISTS mine(id TEXT)"\n' + a, TABLE))) == 1


def test_own_sql_and_plain_words_pass():
    assert not c.foreign_sql(two('S = "CREATE TABLE IF NOT EXISTS mine(id TEXT)"\nc.execute("SELECT * FROM mine")\nx = "Take one from things that are left"', TABLE + '\nc.execute("SELECT * FROM things")'))


@pytest.mark.parametrize("a", ["from .b import SCHEMA", "from .b import SCHEMA as S", "from . import b\nS = b.SCHEMA + 'x'", "from . import b\ndb(b.ALL)", "import p.b\np.b.SCHEMA"])
def test_a_foreign_table_definition_is_found(a):
    assert len(c.foreign_schemas(two(a, TABLE + "\nALL = SCHEMA + ';'"))) == 1


def test_other_constants_pass():
    assert not c.foreign_schemas(two("from . import b\nfrom .b import LIMIT\nb.LIMIT", TABLE + "\nLIMIT = 3"))


def test_a_second_owner_is_seen():
    assert c.table_owners(two(TABLE, TABLE))["things"] == {"p.a", "p.b"}


# ---------- one transaction where two results belong together ----------

def test_a_step_that_belongs_to_the_transaction_of_its_caller_refuses_to_run_alone():
    from adss import siem, verify
    for step in (lambda: verify.redeem_for_budget("OOB-1.x", {"grant": "BUD-1"}), lambda: verify.cancel_for_budget(["OOB-1"]),
                 lambda: siem.revision("AL-1"), lambda: siem.record_verdict("AL-1", "benign", "sec"), lambda: siem.reopen("AL-1", "note")):
        with pytest.raises(RuntimeError, match="事务"):
            step()


def test_only_the_budget_ledger_uses_its_entry_of_the_verification():
    assert [n for n, text in SRC.items() if "_for_budget" in text] == ["adss.spend", "adss.verify"]
