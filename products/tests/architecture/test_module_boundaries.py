"""Which module may use what of another one. The rules have no list of exceptions: a finding is fixed in the product code.
What the rules cannot read is forbidden too. The few places that need such a form are named one by one in UNREADABLE and OTHER_TABLES, with the reason.

Each rule is also asked about a wrong example, so that a rule that finds nothing is known to look."""
import code_map as c
import pytest

SRC = c.sources()
ARGS, FIELDS = "the names are keys of a table in the same module, the object holds the arguments of the command line", "the names are declared fields, the object is a record and not a module"
UNREADABLE = {
    "inspection_runtime.cli_support importlib": "it loads the one module that the table of a tool names for the command; code_map counts every name in such a table as an import of the cli.py",
    "configuration_checks.workstation.client_access.run getattr(a, k)": ARGS, "configuration_checks.workstation.managed_baseline.run getattr(a, c)": ARGS, "credential_management.credential_command.run getattr(a, k)": ARGS,
    "development_review.design_review.extract getattr(facts, f'{k}_quote')": FIELDS, "development_review.design_review.extract setattr(facts, f'{k}_quote')": FIELDS, "development_review.design_review.grading getattr(x, f'{k}_quote')": FIELDS,
    "security_policies.tool_call_policy._rules getattr(tp, k)": FIELDS, "security_policies.tool_call_policy.check_facts getattr(tp, k)": FIELDS, "incident_response.violation_cases.judge getattr(op, k)": FIELDS, "tool_gateway.shared_mcp_gateway.policy getattr(self, k)": FIELDS,
    "tool_gateway.call_gateway.import_old_state SQL": "the tables are in gate.db, the file of an older version; the names come from OLD_TABLES in the same module"}
OTHER_TABLES = {
    "tool_gateway.call_gateway.import_old_state": "the same: `drills` in gate.db is not the table of phishing_response.mail_reports",
    "inspection_runtime.state_store._move_tables": "the database layer renames a table of an older version before any module opens it; the owner would come too late, because the other module may create the name first"}


def test_no_import_cycle():
    """Imports inside functions count: they hide a cycle from Python, not from the person who wants to move the module."""
    found = [" → ".join(x) for x in c.cycles(c.imports(SRC))]
    assert not found, f"{len(found)} cycles:\n" + "\n".join(found)


def test_no_private_member_of_another_module():
    found = c.private_uses(SRC)
    assert not found, f"{len(found)} uses:\n" + "\n".join(found)


def test_no_sql_on_a_table_of_another_module():
    found = c.foreign_sql(SRC, OTHER_TABLES)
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
    """A name in a text is an import that nobody sees. Only the shared command line needs it."""
    assert [n for n, m in c.read(SRC).items() if m.dynamic] == ["inspection_runtime.cli_support"]


def test_what_cannot_be_read_is_forbidden():
    """A module, a member or a table whose name is put together at run time. Both ways: a reason without its place goes too."""
    assert set(c.unreadable(SRC)) == set(UNREADABLE) and all(UNREADABLE.values())
    assert {x.partition(":")[0] for x in c.foreign_sql(SRC)} == {x.rpartition(".")[0] for x in OTHER_TABLES} and all(OTHER_TABLES.values())


def test_the_command_line_is_imported_by_nobody():
    assert not [n for n, to in c.imports(SRC).items() if any(x.endswith(".cli") for x in to)]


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
    two("from . import b", "from importlib import __import__ as load\ndef f():\n    return load('p.a', fromlist=['x'])"),
    two("from . import b", "import importlib as i\ni.import_module('p' + '.a')"),
    two("from . import b", "import builtins\nbuiltins.__import__('p.a')"),
    two("from . import b", "import sys\nsys.modules['p.a']"),
    two("from . import b", "from sys import modules\nmodules['p.a']"),
    {"p": "", "p.a": "from q import b", "q": "", "q.b": "from p.a import x"},
    {"p": "", "p.x": "", "p.x.a": "from ..y.b import f", "p.y": "", "p.y.b": "from p.x import a"},  # modules in folders of a package
    {"p": "", "p.x": "", "p.x.a": "from p import cli", "p.cli": 'COMMANDS = {"c": ("x.a", "help")}'}])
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
    ("from . import b\nz = b\n_f = 1\nz._f()", "def _f(): pass"),
    ("def g():\n    from . import b\n    z = y = b\n    return z._f", "_f = 1"),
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
    'for t in ("things", "mine"):\n    c.execute(f"DELETE FROM {t}")',
    'T = "things"\ndef f():\n    c.execute("SELECT * FROM " + T)', 'T = "thi" + "ngs"\ndef f():\n    c.execute(f"SELECT * FROM {T}")', 'def f():\n    t = "things"\n    c.execute("SELECT * FROM %s" % t)',
    'ALL = {"a": "things"}\ndef f(k):\n    x = ALL\n    c.execute("DELETE FROM {}".format(x))', 'c.execute(" ".join(["SELECT *", "FROM", "things"]))',
    'from .b import NAME\ndef f():\n    c.execute(f"SELECT * FROM {NAME}")', 'from . import b\ndef f():\n    c.execute(f"SELECT * FROM {b.NAME}")'])
def test_foreign_sql_is_found(a):
    assert len(c.foreign_sql(two('S = "CREATE TABLE IF NOT EXISTS mine(id TEXT)"\n' + a, TABLE + "\nNAME = 'things'"))) == 1


FORMS = ["getattr(b, name)", "getattr(b, '_' + 'f')()", "setattr(b, name, 1)", "g = getattr\ng(b, '_f')", "eval('b._f')", "exec(text)", "compile(text, '', 'exec')", "globals()['b']", "vars(b)['_f']",
         "b.__dict__['_f']", "from operator import attrgetter\nattrgetter('_f')(b)", "import importlib", "from importlib import import_module as z", "from importlib import util", "import runpy",
         "from builtins import __import__ as z", "import sys\nsys.modules", "def f(t):\n    c.execute(f'SELECT * FROM {t}')", "def f(t):\n    c.execute('SELECT * FROM ' + t.name)",
         "def f(t):\n    c.execute('SELECT * FROM thi' + t)", "def f(t):\n    q = 'SELECT * FROM '\n    c.execute(q + t)", "def f():\n    c.execute('DROP TABLE %s' % other())"]


@pytest.mark.parametrize("form", FORMS)
def test_a_form_that_cannot_be_read_is_found(form):
    assert c.unreadable(two("from . import b\n" + form))


def test_forms_that_can_be_read_pass():
    assert not c.unreadable(two("import re\nfrom importlib import resources, metadata\nimport importlib.resources\nre.compile('x')\ngetattr(x, 'name', None)\n"
                                "def f(state):\n    for t in ('a', 'b'):\n        c.execute(f'DELETE FROM {t} WHERE x=?')\n    c.execute('SELECT * FROM a' + (' WHERE state=?' if state else ''))"))


def test_the_three_combined():
    """A cycle, a private call and a foreign table, each through a form that is not an import, a name or a literal."""
    src = two("from . import b\nTABLE = 'things'\ndef probe(c):\n    name = '_answer'\n    return getattr(b, name)(), c.execute('SELECT * FROM ' + TABLE).fetchone()",
              "from importlib import __import__ as load\nSCHEMA = 'CREATE TABLE IF NOT EXISTS things(id INTEGER)'\ndef _answer():\n    return load('p.a', fromlist=['probe']).__name__")
    assert c.cycles(c.imports(src)) and c.foreign_sql(src) and [x for x in c.unreadable(src) if "getattr" in x] and [n for n, m in c.read(src).items() if m.dynamic] == ["p.b"]


def test_own_sql_and_plain_words_pass():
    assert not c.foreign_sql(two('S = "CREATE TABLE IF NOT EXISTS mine(id TEXT)"\nc.execute("SELECT * FROM mine")\nx = "Take one from things that are left"', TABLE + '\nc.execute("SELECT * FROM things")'))


@pytest.mark.parametrize("a", ["from .b import SCHEMA", "from .b import SCHEMA as S", "from . import b\nS = b.SCHEMA + 'x'", "from . import b\ndb(b.ALL)", "import p.b\np.b.SCHEMA"])
def test_a_foreign_table_definition_is_found(a):
    assert len(c.foreign_schemas(two(a, TABLE + "\nALL = SCHEMA + ';'"))) == 1


def test_a_module_in_a_folder_of_a_package_is_seen():
    """configuration-checks keeps its modules in folders. Every rule has to look there too."""
    assert "configuration_checks.deployment.deployment_boundary" in SRC and "configuration_checks.deployment.deployment_boundary" in c.imports(SRC)["configuration_checks.cli"]
    src = {"p": "", "p.x": "", "p.y": "", "p.y.b": TABLE + "\ndef _f(): pass", "p.x.a": "from p.y.b import _f, SCHEMA\nfrom p.y import b\nc.execute('SELECT * FROM things')\ngetattr(b, name)"}
    assert [len(find(src)) for find in (c.private_uses, c.foreign_sql, c.foreign_schemas, c.unreadable)] == [1, 1, 1, 1]


def test_other_constants_pass():
    assert not c.foreign_schemas(two("from . import b\nfrom .b import LIMIT\nb.LIMIT", TABLE + "\nLIMIT = 3"))


def test_a_second_owner_is_seen():
    assert c.table_owners(two(TABLE, TABLE))["things"] == {"p.a", "p.b"}


# ---------- one transaction where two results belong together ----------

def test_a_step_that_belongs_to_the_transaction_of_its_caller_refuses_to_run_alone():
    from action_verification import out_of_band
    from incident_response import event_detection
    from tool_testing.people import seed
    seed("sec", "sec", "security", "1", "correct horse battery")  # a verdict asks who first
    for step in (lambda: out_of_band.redeem_for_budget("OOB-1.x", {"grant": "BUD-1"}), lambda: out_of_band.cancel_for_budget(["OOB-1"]),
                 lambda: event_detection.revision("AL-1"), lambda: event_detection.record_verdict("AL-1", "benign", "sec"), lambda: event_detection.reopen("AL-1", "note")):
        with pytest.raises(RuntimeError, match="事务"):
            step()


def test_only_the_budget_ledger_uses_its_entry_of_the_verification():
    assert [n for n, text in SRC.items() if "_for_budget" in text] == ["action_verification.budget_ledger", "action_verification.out_of_band"]
