"""One clock: nothing in the product asks for the time zone of the host. A deadline is counted with store.today() and store.timestamp()."""
import ast
import re

import code_map
import pytest

# Shown to the person in front of this machine. Nothing is decided with it.
SHOWN = ["security_dashboard.read_only_console datetime.fromisoformat(t).astimezone"]


def local_times(src) -> list[str]:
    found = []
    for name, text in src.items():
        for n in ast.walk(ast.parse(text)):
            if not isinstance(n, ast.Call):
                continue
            called = ast.unparse(n.func)
            given = len(n.args) + sum(k.arg == "tz" for k in n.keywords)
            if called != "today" and re.search(r"(^|\.)(today|utcnow|utcfromtimestamp|localtime|mktime|ctime)$", called) \
                    or re.search(r"\.(now|astimezone)$", called) and not given or re.search(r"\.fromtimestamp$", called) and given < 2 or called == "time.strftime" and given < 2:
                found.append(f"{name}:{n.lineno} {called}")
    return found


def test_no_module_asks_for_the_time_of_this_host():
    """`date.today()`, `datetime.now()` and `fromtimestamp(x)` without a zone, and `localtime`, give another answer on another host."""
    assert [re.sub(r":\d+ ", " ", x) for x in local_times(code_map.sources())] == SHOWN


@pytest.mark.parametrize("bad", ["date.today()", "datetime.date.today()", "datetime.now()", "datetime.fromtimestamp(t)", "time.localtime()", "datetime.utcnow()", "time.strftime('%Y')", "d.astimezone()"])
def test_a_local_time_is_found(bad):
    assert local_times({"m": bad}) and not local_times({"m": "today()\ndatetime.now(timezone.utc)\ndatetime.fromtimestamp(t, tz=timezone.utc)\nd.astimezone(timezone.utc)"})
