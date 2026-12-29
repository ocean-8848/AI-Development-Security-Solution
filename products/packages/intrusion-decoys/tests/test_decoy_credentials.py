"""K34 the register of decoy credentials: who may do it, that the value is nowhere, and that a used one is found."""
import base64
import json
import stat
from datetime import timedelta
from urllib.parse import quote

import pytest

from human_approval import reviewers
from inspection_runtime.data_types import home
from inspection_runtime.state_store import Audit, db, today
from intrusion_decoys import contact_events, credential_marks, decoy_bundle, decoy_credentials
from security_policies.secret_detection import scan_lines
from tool_testing.commands import start
from tool_testing.people import signed_out, somebody
from tool_testing.scenes.intrusion_decoys import Scene


def issued(kind="gateway-key", **more) -> dict:
    return decoy_credentials.issue(kind, **{"prefix": "" if kind == "database" else "ppr_", "host": "gw.firm.test", "where": "git:billing/.env.old", "purpose": "发现仓库泄露", "days": 90} | (more if "owner" in more else {"owner": somebody()} | more))


def test_issue_withdraw_and_bundle_need_a_login(tmp_path, monkeypatch):
    scene, r = Scene(tmp_path / "s", 1e9), issued()
    signed_out(monkeypatch)
    for step in (issued, lambda: decoy_credentials.withdraw(r["id"], "x"), lambda: decoy_bundle.bundle(scene.site, tmp_path / "b"), lambda: decoy_credentials.issue_shown("a-b", "database", host="db.firm.test")):
        reviewers.sign_out()
        with pytest.raises(reviewers.PeopleError, match="登录"):
            step()
    assert not (tmp_path / "b").exists()


def test_an_employee_may_not_issue(monkeypatch):
    signed_out(monkeypatch)
    owner = somebody("employee")
    with pytest.raises(reviewers.PeopleError, match="角色"):
        issued(owner=owner)


def test_the_register_never_holds_the_value(tmp_path, caplog, capfd):
    values = [issued(k)["value"] for k in decoy_credentials.KINDS]
    scene = Scene(tmp_path / "s", 1e9)
    values += [scene.key, scene.bundle["shown"]["database"]]
    parts = [v.rpartition("_")[2] if "://" not in v else v.partition("report_ro:")[2][:32] for v in values]
    with db():
        pass
    kept = b"".join(p.read_bytes() for p in home().rglob("*") if p.is_file())
    assert all(len(p) in (32, 40) and p.encode() not in kept and p not in caplog.text + "".join(capfd.readouterr()) for p in parts)
    assert all(credential_marks.mark(p).encode() in kept for p in parts), "the search would find something"
    assert parts[3] in scene.out.read_text() and stat.S_IMODE(scene.out.stat().st_mode) == 0o600


@pytest.mark.parametrize("prefix", ["sk-", "AKIA_", "ghp_", "glpat-", "xoxb-", "SK-", "sk-ant-", "", "rpt", "a b_"])
def test_no_prefix_of_somebody_else(prefix):
    with pytest.raises(ValueError, match="前缀"):
        issued(prefix=prefix)


@pytest.mark.parametrize("wrong", [{"days": 181}, {"days": 0}, {"where": " "}, {"purpose": ""}, {"host": "GW"}, {"host": "https://gw.firm.test"}, {"where": "decoy:x"}, {"owner": "nobody"}, {"decoy": "A b"}, {"user": "a:b"}, {"kind": "x"}])
def test_what_is_missing_or_wrong_is_refused(wrong):
    with pytest.raises(ValueError):
        issued(**wrong)
    with db(decoy_credentials.SCHEMA) as c:
        assert not c.execute("SELECT 1 FROM decoy_credentials").fetchone()


WAYS = {"plain": lambda v: f"key={v}", "url": lambda v: "GET /?k=" + "".join(f"%{ord(c):02x}" for c in v), "quoted": lambda v: quote(f"token {v}"), "basic": lambda v: "Basic " + base64.b64encode(f"report_ro:{v}".encode()).decode(),
        "url-safe": lambda v: "/cb/" + base64.urlsafe_b64encode(f"~~{v}??".encode()).decode().rstrip("="), "path": lambda v: "/a/b/" + base64.b64encode(v.encode()).decode(), "hex": lambda v: v.encode().hex()}


@pytest.mark.parametrize("kind", decoy_credentials.KINDS)
@pytest.mark.parametrize("way", WAYS)
def test_a_used_decoy_is_found_in_a_log(tmp_path, kind, way):
    r, log = issued(kind), tmp_path / "access.log"
    normal = "".join(f"10.0.0.{i % 250} - - [27/Dec/2026:10:00:00 +0000] \"GET /v1/items/{credential_marks.mark(str(i))} HTTP/1.1\" 200 {i}\n" for i in range(1000))
    log.write_text(normal)
    assert decoy_credentials.find(log, "billing") == ([], "")
    log.write_text(normal + f"x {WAYS[way](r['value'])} y\n")
    decoy_credentials.withdraw(r["id"], "换新的")
    (x,), gap = decoy_credentials.find(log, "billing")
    assert (x["credential"], x["step"], x["level"], x["where"], x["source_reported_by"], x["count"]) == (r["id"], "used", "critical", "billing", "log", 1) and not gap
    assert decoy_credentials.find(log, "billing")[0] == [], "the same log again"


def test_the_number_of_a_storage_key_is_known_too(tmp_path):
    """The log of a storage never has the secret."""
    r = issued("object-storage")
    (tmp_path / "s3.log").write_text("Credential=" + next(x.partition("=")[2] for x in r["text"].splitlines() if "ACCESS_ID" in x) + "/20261227/region/s3\n")
    assert [x["credential"] for x in decoy_credentials.find(tmp_path / "s3.log", "storage")[0]] == [r["id"]]


def test_a_shown_credential_on_a_real_system_is_critical(tmp_path):
    scene, log = Scene(tmp_path / "s", 1e9), tmp_path / "db.log"
    old = scene.key
    scene.build()
    log.write_text(f"auth failed {scene.key}\nauth failed {scene.bundle['shown']['database']}\nauth failed {old}\n")
    found, _ = decoy_credentials.find(log, "gateway")
    assert len(found) == 3 and {(x["level"], x["decoy"]) for x in found} == {("critical", "paper-room")}


def test_what_a_decoy_showed_before_is_withdrawn(tmp_path):
    scene = Scene(tmp_path / "s", 1e9)
    old = {r["id"] for r in decoy_credentials.listing()}
    scene.build()
    assert len(old) == 2 and {r["id"]: r["state"] for r in decoy_credentials.listing() if r["id"] in old} == dict.fromkeys(old, "withdrawn") and len(decoy_credentials.listing()) == 4


def test_one_use_is_one_event_however_often_the_log_is_read(tmp_path):
    """The day is the one in the log, not the one of the search."""
    r, log, day = issued(), tmp_path / "a.log", today() - timedelta(days=3)
    log.write_text(f"{day}T10:00:00Z {r['value']}\n{day}T11:00:00Z {r['value']}\n2001-01-01 {r['value']}\n")
    found, _ = decoy_credentials.find(log, "x")
    assert sorted((x["day"], x["count"]) for x in found) == [(day.isoformat(), 2), (today().isoformat(), 1)]
    assert decoy_credentials._day_of(f'[{day:%d}/{"Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()[day.month - 1]}/{day:%Y}:10:00:00 +0000]') == day.isoformat()


@pytest.mark.parametrize("content", [b"\x1f\x8b\x08binary", "text".encode("utf-16"), b"a" * 1_000_002])
def test_a_log_that_was_not_read_to_its_end_is_not_clean(tmp_path, capsys, content):
    r, log = issued(), tmp_path / "a.log"
    log.write_bytes(r["value"].encode() + b"\n" + content)
    assert start("intrusion-decoys", "credentials", "find", log, "--where", "x") == 3
    out = capsys.readouterr()
    assert "没有读完" in out.err and r["id"] in out.out
    log.write_bytes(b"")
    assert start("intrusion-decoys", "credentials", "find", log, "--where", "x") == 3


@pytest.mark.parametrize("before", [b"a\0b\n", b"a" * 1_000_001 + b"\n", b"\x1f\x8b\x08\n", b"a" * 999_990 + b" "], ids=["NUL", "long", "packed", "across two parts"])
def test_a_bad_line_does_not_hide_what_comes_after_it(tmp_path, before):
    r, log = issued(), tmp_path / "a.log"
    log.write_bytes(b"2026-01-02 start\n" + before + r["value"].encode() + b"\n")
    (x,), gap = decoy_credentials.find(log, "x")
    assert x["credential"] == r["id"] and x["level"] == "critical" and x["count"] == 1 and gap


@pytest.mark.parametrize("kind", decoy_credentials.KINDS)
@pytest.mark.parametrize("line", ["a\0api_key={}\0user=1", "user\0{}\0next\0", "key={}\0next", "user\0{} x"])
def test_a_credential_beside_a_nul_is_found(tmp_path, kind, line):
    """As in a copy of the environment of a process."""
    r, log = issued(kind), tmp_path / "a.log"
    log.write_text(line.format(r["value"]) + "\n")
    (x,), gap = decoy_credentials.find(log, "x")
    assert (x["credential"], x["count"]) == (r["id"], 1) and gap


@pytest.mark.parametrize("kind", decoy_credentials.KINDS)
@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_a_credential_between_fields_in_utf16_is_found(tmp_path, kind, encoding):
    """As in a copy of the environment of a process on Windows: NUL is half of each letter and also ends the field."""
    r, log = issued(kind), tmp_path / "a.log"
    log.write_bytes(f"USER=a\0KEY={r['value']}\0next=1\0".encode(encoding))
    (x,), gap = decoy_credentials.find(log, "x")
    assert (x["credential"], x["count"]) == (r["id"], 1) and gap


def test_a_value_where_two_parts_meet_is_one_use(tmp_path):
    """The end of the first part is read again with the second."""
    r, log = issued(), tmp_path / "a.log"
    log.write_bytes(b"a" * 999_900 + b" " + r["value"].encode() + b" " + b"a" * 500 + b"\n")
    (x,), _ = decoy_credentials.find(log, "x")
    assert x["count"] == 1


def test_a_log_in_another_encoding_is_searched_and_not_clean(tmp_path):
    r, log = issued(), tmp_path / "a.log"
    log.write_bytes(f"x\n{r['value']}\n".encode("utf-16"))
    (x,), gap = decoy_credentials.find(log, "x")
    assert x["credential"] == r["id"] and "UTF-8" in gap


def test_a_long_line_has_one_day(tmp_path):
    r, log, day = issued(), tmp_path / "a.log", (today() - timedelta(days=3)).isoformat()
    log.write_bytes(f"{day} {r['value']} ".encode() + b"a " * 600_000 + r["value"].encode() + b"\n")
    (x,), _ = decoy_credentials.find(log, "x")
    assert (x["day"], x["count"]) == (day, 2)


def test_our_scanner_knows_the_decoys(tmp_path):
    """With the list, the ways to write a credential into a file give nothing, and a real key beside it is still reported."""
    made = [issued(k) for k in decoy_credentials.KINDS for _ in range(20)]
    known, real = set(decoy_credentials.fingerprints()), "ppr_" + decoy_credentials._random(40)
    text = "\n".join(r["text"] for r in made)
    ways = {"a.env": text, "b.yaml": text.replace("=", ": "), "c.json": "{" + ",".join(f'"{k}": "{v}"' for k, v in (x.split("=", 1) for x in text.splitlines())) + "}",
            "d.py": "\n".join(f'{k} = "{v}"' for k, v in (x.split("=", 1) for x in text.splitlines())), "e.md": "\n".join(f"Authorization: Bearer {r['value']}" for r in made)}
    for name, body in ways.items():
        found = scan_lines(body, name)
        assert len(found) >= 20 and not [f for f, fp in found if fp not in known], name
        assert [f for f, fp in scan_lines(f'{body}\napi_key = "{real}"', name) if fp not in known], name


def test_the_list_says_what_is_late(monkeypatch, capsys):
    assert start("intrusion-decoys", "credentials", "list") == 0 and "0 个诱饵凭证" in capsys.readouterr().out
    r = issued(days=120)
    assert start("intrusion-decoys", "credentials", "list") == 0 and r["value"] not in capsys.readouterr().out
    began = today()
    for days, said in ((91, "没有触发测试"), (121, "已到期")):
        monkeypatch.setattr(decoy_credentials, "today", lambda t=None: today(t) if t else began + timedelta(days=days))
        assert start("intrusion-decoys", "credentials", "list") == 1 and said in capsys.readouterr().out
    monkeypatch.setattr(decoy_credentials, "today", lambda t=None: today(t) if t else began + timedelta(days=91))
    monkeypatch.setattr(contact_events, "last_found", lambda c: (began + timedelta(days=80)).isoformat())
    assert start("intrusion-decoys", "credentials", "list") == 0


def test_a_value_is_known_for_a_year_after_its_end(monkeypatch):
    issued(days=1)
    began = today()
    for days, n in ((365, 1), (367, 0)):
        monkeypatch.setattr(decoy_credentials, "today", lambda t=None: began + timedelta(days=days))
        assert len(decoy_credentials.recognised()) == n


def test_the_command_issues_and_writes_the_fingerprints(tmp_path, capsys):
    who = somebody()
    assert start("intrusion-decoys", "credentials", "issue", "--kind", "gateway-key", "--prefix", "ppr_", "--host", "gw.firm.test", "--where", "git:a", "--purpose", "b", "--owner", who, "--days", "30", "--decoy", "paper-room") == 0
    out = capsys.readouterr().out
    assert "ppr_" in out and "只显示这一次" in out and "bundle" in out
    assert start("intrusion-decoys", "credentials", "fingerprints", "--out", tmp_path / "f.json") == 0
    assert set(json.loads((tmp_path / "f.json").read_text())) == set(decoy_credentials.fingerprints()) and stat.S_IMODE((tmp_path / "f.json").stat().st_mode) == 0o600
    cid = decoy_credentials.listing()[0]["id"]
    assert start("intrusion-decoys", "credentials", "withdraw", cid, "--reason", "x") == 0 and start("intrusion-decoys", "credentials", "withdraw", cid, "--reason", "x") == 3
    assert [e["event"] for e in Audit().read() if e["component"] == "decoys"] == ["decoy_credential_issued", "decoy_credential_withdrawn"]
