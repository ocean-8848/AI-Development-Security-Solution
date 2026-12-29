"""What is past its date goes without a gateway: the command for a scheduler, the two examples in deploy/, and the start of a service."""
import plistlib
import re
import time

from conversation_records import conversation_sessions
from tool_testing.commands import start
from tool_testing.places import TOOLS
from tool_testing.scenes.conversation_records import play
from tool_testing.scenes.security_policies import norms  # noqa: F401 - fixtures

OLD = {"name": "x", "sessions": [{"day": 0, "steps": [{"say": "部署到 Vercel", "run": "vercel --prod", "out": "Error"}]}]}


def old_and_new(norms):  # noqa: F811
    play(norms, OLD, user="new", start=time.time() - 86400)
    now = time.time()
    with conversation_sessions.db(conversation_sessions.SCHEMA) as c:  # time passes while nothing runs
        c.execute("UPDATE sess SET last=last-?, first=first-?", (100 * 86400, 100 * 86400))
        c.execute("UPDATE intents SET at=at-?", (100 * 86400,))
        c.execute("UPDATE evidence SET until=?", (now - 1,))


def test_nothing_goes_by_itself_and_the_command_alone_deletes_it(norms, capsys):  # noqa: F811
    old_and_new(norms)
    assert conversation_sessions.timeline("new", 3650), "no process, no deletion: this is why there is a scheduler"
    assert start("content-protection", "intent", "purge") == 0 and "已删除 0" not in capsys.readouterr().out
    assert conversation_sessions.timeline("new", 3650) == []
    assert start("content-protection", "intent", "purge") == 0 and "已删除 0" in capsys.readouterr().out


def test_a_service_deletes_before_it_takes_the_first_request(norms, monkeypatch):  # noqa: F811
    old_and_new(norms)
    import threading
    monkeypatch.setattr(threading.Thread, "start", lambda self: None)
    conversation_sessions.keep_purging()
    assert conversation_sessions.timeline("new", 3650) == []


def test_the_examples_for_a_scheduler_start_this_command_at_the_start_and_every_hour():
    raw = (TOOLS / "deploy/operations/conversation-purge/conversation-purge.plist").read_text("utf-8")
    p = plistlib.loads(raw.encode())
    assert p["ProgramArguments"] == ["@PROGRAM@", "intent", "purge"] and p["StartInterval"] <= 3600 and p["RunAtLoad"] and p["UserName"] == "@USER@" and p["EnvironmentVariables"] == {"ADSS_HOME": "@HOME@"}
    cron = [x for x in (TOOLS / "deploy/operations/conversation-purge/conversation-purge.cron").read_text("utf-8").splitlines() if x and not x.startswith("#")]
    assert cron[0] == "ADSS_HOME=@HOME@" and re.fullmatch(r"\d+ \* \* \* \* @USER@ @PROGRAM@ intent purge", cron[1]) and cron[2] == "@reboot @USER@ @PROGRAM@ intent purge"
