"""K03: the refused packages become rules of the package proxy, and what cannot become one is said. No network and no Verdaccio here: the shape of a rule is what its source at 6.11.5 reads."""
import io
import json
import os
import re
import sqlite3
import sys
import time
from pathlib import Path

import pytest
import yaml

from component_trust import cli, package_check, package_proxy_rules as rules
from human_approval import reviewers
from inspection_runtime.state_store import db
from tool_testing.people import signed_out, somebody

DEPLOY = Path(__file__).parents[3] / "deploy/services/package-proxy"


@pytest.fixture
def base(tmp_path):
    p = tmp_path / "config.yaml"
    p.write_text((DEPLOY / "config.yaml").read_text("utf-8"), "utf-8")
    return p


def refuse(ref, reason="自造的公告"):
    package_check.refuse(*package_check.reference(ref), reason, somebody())


def scanned(package, version, verdict, digest="a" * 64):
    with db(package_check.SCHEMA) as con:
        con.execute("INSERT OR REPLACE INTO package_content_verdicts VALUES(?,?,?,?,?,?,?,?,?)", (package, version, digest, "https://registry.npmjs.org", verdict, "[]", "mock", package_check.revision(), 1.0))


def run(monkeypatch, *argv):
    monkeypatch.setattr("sys.argv", ["component-trust", "package-proxy-rules", *map(str, argv)])
    try:
        return cli.main() or 0
    except SystemExit as e:
        return e.code or 0


def block(out):
    return yaml.safe_load(out.read_text("utf-8"))["filters"][rules.FILTER]["block"]


def test_a_refused_version_a_whole_package_and_a_failed_scan_become_rules(base, tmp_path, monkeypatch):
    refuse("npm:zeta@1.0.0"), refuse("npm:@evil/kit"), refuse("npm:@evil/kit@2.0.0"), scanned("npm:left", "1.2.3-rc.1", "REJECT"), scanned("npm:good", "1.0.0", "PASS")
    out = tmp_path / "conf/config.yaml"
    assert run(monkeypatch, "--config", base, "--out", out) == 0
    assert [r for r in block(out) if "[" not in r["package"]] == [{"package": "@evil/kit"}, {"package": "left", "versions": "=1.2.3-rc.1"}, {"package": "zeta", "versions": "=1.0.0"}]
    # A package with a rule for all versions and one for a single version stops Verdaccio at the start
    assert len([r for r in block(out) if r["package"] == "@evil/kit"]) == 1
    kept, was = yaml.safe_load(out.read_text("utf-8")), yaml.safe_load(base.read_text("utf-8"))
    kept["filters"][rules.FILTER].pop("block"), was["filters"][rules.FILTER].pop("block", None)
    assert kept == was, "everything else is the file of the administrator"


def test_an_old_name_with_capitals_is_blocked_too(base):
    """package_check keeps the name in lower case and the filter compares capitals. npm still has a few old packages with capitals."""
    refuse("npm:JSONStream@1.0.0")
    names = [r["package"] for r in rules.rules()[0]]
    assert "jsonstream" in names and any(re.fullmatch(n, "JSONStream") for n in names)


def test_the_same_list_gives_the_same_bytes_in_any_order(base, tmp_path, monkeypatch):
    refs, out = ["npm:b@1.0.0", "npm:a@2.0.0", "npm:a@1.0.0"], tmp_path / "out.yaml"
    for r in refs:
        refuse(r)
    run(monkeypatch, "--config", base, "--out", out)
    first = out.read_bytes()
    with db(package_check.SCHEMA) as con:
        con.execute("DELETE FROM package_refusals")
    for r in reversed(refs):
        refuse(r)
    assert run(monkeypatch, "--config", base, "--out", out) == 0 and out.read_bytes() == first


@pytest.mark.parametrize("package,version", [("npm:left", "1.x"), ("npm:left", ">=1.0.0"), ("npm:left", "1.02.3"), ("npm:left", "1.0.0-01"), ("npm:left", "9007199254740992.0.0"), ("npm:left", ""), ("npm:名字", "1.0.0"), ("npm:left", "1.0.0-" + "a" * 251),
                                             ("pypi:left", "1.0.0"), ("pypi:left", "*"), ("cargo:left", "1.0.0")])
def test_what_cannot_be_a_rule_is_named_and_a_person_has_to_look(base, tmp_path, monkeypatch, capsys, package, version):
    """An invalid range stops Verdaccio at the start, so it is not written either."""
    refuse("npm:other@1.0.0")
    with db(package_check.SCHEMA) as con:
        con.execute("INSERT INTO package_refusals VALUES(?,?,?,?,?)", (package, version, "自造", "x", 1.0))
    assert run(monkeypatch, "--config", base, "--out", tmp_path / "out.yaml") == 1
    said = capsys.readouterr().out
    assert package in said and "没有阻断" in said and len(block(tmp_path / "out.yaml")) == 2, "the rule for the other package, in both spellings"


def test_v_and_build_are_not_part_of_the_version_that_npm_publishes():
    refuse("npm:left@v1.0.0+build.5")
    assert {r["versions"] for r in rules.rules()[0]} == {"=1.0.0"}


def test_a_refusal_that_a_person_suspended_is_no_rule_and_comes_back(monkeypatch):
    refuse("npm:left@1.0.0")
    monkeypatch.setattr(reviewers, "human_confirms", lambda *a: True)
    package_check.accept("npm", "left", "1.0.0", somebody(), 1)
    assert rules.rules() == ([], [])
    with db(package_check.SCHEMA) as con:
        con.execute("UPDATE package_acceptances SET until=1")
    assert rules.rules()[0]


def test_a_review_that_nobody_decided_is_said(base, tmp_path, monkeypatch, capsys):
    scanned("npm:left", "1.0.0", "REVIEW")
    assert run(monkeypatch, "--config", base, "--out", tmp_path / "out.yaml") == 1
    assert "npm:left@1.0.0" in (said := capsys.readouterr().out) and "没有人决定" in said and block(tmp_path / "out.yaml") == []


# ---------- the file of the administrator can take the effect away ----------

def changed(base, **options):
    c = yaml.safe_load(base.read_text("utf-8"))
    c["filters"][rules.FILTER] |= options
    base.write_text(yaml.safe_dump(c), "utf-8")
    return base


@pytest.mark.parametrize("allow", [{"scope": "@evil"}, {"package": "@evil/kit"}, {"package": "@Evil/Kit", "versions": "1.0.0"}])
def test_an_allow_rule_wins_in_verdaccio_so_a_refused_package_behind_it_is_said(base, tmp_path, monkeypatch, capsys, allow):
    refuse("npm:@evil/kit@1.0.0")
    assert run(monkeypatch, "--config", changed(base, allow=[allow]), "--out", tmp_path / "out.yaml") == 1
    assert "npm:@evil/kit" in (said := capsys.readouterr().out) and "allow" in said


@pytest.mark.parametrize("options,why", [
    ({"minAgeDays": 0}, "minAgeDays"), ({"minAgeDays": None}, "minAgeDays"), ({"minAgeDays": "7 days"}, "minAgeDays"), ({"minAgeDays": True}, "minAgeDays"),
    ({"allow": [{"package": "ev*"}]}, "allow"), ({"allow": [{"scope": "evil"}]}, "allow"), ({"allow": ["x"]}, "allow"), ({"allow": {"package": "x"}}, "allow"),
    ({"block": [{"package": "x", "versions": "<2"}]}, "package refuse"), ({"block": [{"package": "x*"}]}, "package refuse"),
    ({"block": [{"scope": "evil"}]}, "@"), ({"block": [{"scope": "@еvil"}]}, "@"), ({"block": [{"scope": 5}]}, "@"), ({"minAgeDays": 99999999999}, "minAgeDays"),
    *(({"allow": [{"package": "x", **more}]}, "allow") for more in ({"version": "1.2.3"}, {"versions": "1.2.3", "strategy": "replace"}, {"versions": "latest one"}, {"versions": 1.0}, {"versions": "<3.0.0"},
                                                                 {"versions": None}, {"versions": "1.0.0-" + "a" * 251}, {"scope": "@x"})),
    ({"allow": [{"package": None}]}, "allow"), ({"allow": [{"package": "x"}, {"package": "x", "versions": "1.2.3"}]}, "allow"),
    ({"dateThreshold": "2026-01-01"}, "dateThreshold"), ({"excludeDeprecated": True}, "excludeDeprecated"), ({"minAgeDay": 9}, "minAgeDay")])
def test_a_configuration_whose_effect_is_not_known_is_refused(base, tmp_path, monkeypatch, capsys, options, why):
    assert run(monkeypatch, "--config", changed(base, **options), "--out", tmp_path / "out.yaml") == 3
    assert why in "".join(capsys.readouterr()) and not (tmp_path / "out.yaml").exists()


def test_a_blocked_scope_of_the_company_stays(base, tmp_path, monkeypatch):
    refuse("npm:left@1.0.0")
    run(monkeypatch, "--config", changed(base, block=[{"scope": "@bad-*"}]), "--out", tmp_path / "out.yaml")
    assert {"scope": "@bad-*"} in block(tmp_path / "out.yaml") and len(block(tmp_path / "out.yaml")) == 4, "the scope and the package, each in both spellings"


@pytest.mark.parametrize("scope", ["@BadCorp", "@badcorp", "@BADCORP", "@bad*", "@Bad*"])
def test_a_blocked_scope_holds_in_every_spelling(base, tmp_path, monkeypatch, scope):
    """npm uses lower case, and the administrator may copy the name of a company from a text."""
    assert run(monkeypatch, "--config", changed(base, block=[{"scope": scope}]), "--out", tmp_path / "out.yaml") == 0
    made = [r["scope"] for r in block(tmp_path / "out.yaml")]
    assert all(any(re.fullmatch(x.replace("*", ".*"), name) for x in made) for name in ("@badcorp", "@BadCorp", "@BADCORP"))


@pytest.mark.parametrize("allow", [{"scope": "@bad-one"}, {"package": "@Bad-One/kit"}, {"package": "@bad-one/kit", "versions": "1.0.0"}])
def test_a_blocked_scope_behind_an_allow_rule_is_said(base, tmp_path, monkeypatch, capsys, allow):
    assert run(monkeypatch, "--config", changed(base, block=[{"scope": "@Bad-*"}, {"scope": "@other"}], allow=[allow, {"scope": "@ours"}]), "--out", tmp_path / "out.yaml") == 1
    said = capsys.readouterr().out.partition("没有阻断")[2]
    assert "@Bad-*" in said and "@other" not in said


@pytest.mark.parametrize("line", ["2026-01-01: x", "1: x", "on: x", "null: x", "[a, b]: x", "x: 2026-01-01", "x: .nan", "x: .inf", "x: !!set {a}", "x: !!binary aGk=", 'x: "\\uD800"', 'x: "\\x7f"', '"\\x7f": x', 'x: "a\\Nb"'])
def test_what_the_new_file_cannot_say_in_the_same_way_is_refused(base, tmp_path, monkeypatch, capsys, line):
    out, text = tmp_path / "out.yaml", base.read_text("utf-8")
    base.write_text(f"{text}\n{line}\n", "utf-8")
    assert run(monkeypatch, "--config", base, "--out", out) == 3 and not out.exists() and "config.yaml" in "".join(capsys.readouterr())
    base.write_text(text, "utf-8")
    run(monkeypatch, "--config", base, "--out", out)
    out.write_text(old := f"{text}\n{line}\n", "utf-8")
    assert run(monkeypatch, "--config", base, "--out", out) == 3 and out.read_text("utf-8") == old and "out.yaml" in "".join(capsys.readouterr())


def test_a_key_that_is_there_twice_is_refused(base, tmp_path, monkeypatch, capsys):
    """Only the last one would count: the first list of blocked scopes would be lost without a word."""
    base.write_text(base.read_text("utf-8").replace("minAgeDays: 7", "minAgeDays: 7\n    block: [{scope: '@one'}]\n    block: [{scope: '@two'}]"), "utf-8")
    assert run(monkeypatch, "--config", base, "--out", tmp_path / "out.yaml") == 3 and not (tmp_path / "out.yaml").exists()
    assert "block" in "".join(capsys.readouterr())


def test_many_keys_are_searched_once():
    """A search through all keys for every key took 14 seconds for 30000 of them."""
    word = lambda x: yaml.ScalarNode("tag:yaml.org,2002:str", x)
    with pytest.MonkeyPatch.context() as m:
        m.setattr(yaml, "compose", lambda *a, **kw: yaml.MappingNode("tag:yaml.org,2002:map", [(word(f"k{i % 29999}"), word("x")) for i in range(30000)]))
        start = time.process_time()
        assert rules._twice("") == ["k0"] and time.process_time() - start < 2


def test_an_output_that_cannot_show_chinese_does_not_change_the_code(base, tmp_path, monkeypatch):
    """3 says that nothing was written. Here the file is there, and only the message could not be printed."""
    monkeypatch.setattr(sys, "stdout", said := io.TextIOWrapper(io.BytesIO(), encoding="ascii"))
    assert run(monkeypatch, "--config", base, "--out", tmp_path / "out.yaml") == 0 and (tmp_path / "out.yaml").exists()
    said.flush()
    assert b"out.yaml" in said.buffer.getvalue()


@pytest.mark.parametrize("error", [TypeError, sqlite3.DatabaseError, AssertionError])
def test_the_code_1_only_says_that_the_file_was_written(base, tmp_path, monkeypatch, capsys, error):
    """Python itself ends with 1 after an error that nobody expected."""
    def broken():
        raise error("自造的错误")
    monkeypatch.setattr(rules, "known", broken)
    assert run(monkeypatch, "--config", base, "--out", tmp_path / "out.yaml") == 3 and not (tmp_path / "out.yaml").exists()
    assert "没有写入" in "".join(capsys.readouterr())


def test_the_proxy_can_read_the_file_under_another_account(base, tmp_path, monkeypatch):
    before = os.umask(0o077)
    try:
        run(monkeypatch, "--config", base, "--out", tmp_path / "conf/config.yaml")
    finally:
        os.umask(before)
    assert (tmp_path / "conf/config.yaml").stat().st_mode & 0o777 == 0o644 and (tmp_path / "conf").stat().st_mode & 0o777 == 0o755
    assert [x.name for x in (tmp_path / "conf").iterdir()] == ["config.yaml"], "the new file takes the place of the old one in one step, and nothing is left beside it"


def test_the_first_file_shows_the_exceptions_of_the_administrator(base, tmp_path, monkeypatch, capsys):
    allow = [{"package": "x", "versions": "1.2.3"}, {"scope": "@ours"}]
    assert run(monkeypatch, "--config", changed(base, allow=allow), "--out", tmp_path / "out.yaml") == 0
    assert "1.2.3" in (said := capsys.readouterr().out) and "@ours" in said


def test_aliases_that_grow_without_end_are_refused_at_once(base, tmp_path, monkeypatch, capsys):
    grow = "a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n" + "".join(f"a{i}: &a{i} [{', '.join([f'*a{i - 1}'] * 10)}]\n" for i in range(1, 6))
    out = tmp_path / "out.yaml"
    run(monkeypatch, "--config", base, "--out", out)
    out.write_text(old := grow + base.read_text())
    assert run(monkeypatch, "--config", base, "--out", out) == 3 and "YAML" in "".join(capsys.readouterr()) and out.read_text() == old
    base.write_text(grow + base.read_text())
    assert run(monkeypatch, "--config", base, "--out", tmp_path / "new.yaml") == 3 and "YAML" in "".join(capsys.readouterr())


@pytest.mark.parametrize("text", ["", "[]", "filters: {}", "filters: {other: {minAgeDays: 7}}"])
def test_without_the_filter_nothing_is_written(base, tmp_path, monkeypatch, text):
    base.write_text(text)
    assert run(monkeypatch, "--config", base, "--out", tmp_path / "out.yaml") == 3 and not (tmp_path / "out.yaml").exists()


# ---------- a weaker file needs a person ----------

def weaker(base, how):
    if how == "another state directory":
        with db(package_check.SCHEMA) as con:
            con.execute("DELETE FROM package_refusals")
    elif how == "shorter wait":
        changed(base, minAgeDays=1)
    else:
        changed(base, allow=[{"scope": "@ours"}])


@pytest.mark.parametrize("how", ["another state directory", "shorter wait", "new exception"])
def test_a_file_that_blocks_less_is_not_written_without_a_person(base, tmp_path, monkeypatch, capsys, how):
    refuse("npm:left@1.0.0")
    out, who = tmp_path / "out.yaml", somebody()
    run(monkeypatch, "--config", base, "--out", out)
    before = out.read_bytes()
    weaker(base, how)
    assert run(monkeypatch, "--config", base, "--out", out) == 3 and out.read_bytes() == before
    assert "--by" in "".join(capsys.readouterr())
    with pytest.raises(reviewers.PeopleError):
        rules.save(base, out, somebody("employee"))
    signed_out(monkeypatch)
    with pytest.raises(reviewers.PeopleError):
        rules.save(base, out, who)
    assert out.read_bytes() == before


def test_a_whole_package_after_one_of_its_versions_blocks_more(base, tmp_path, monkeypatch):
    """The usual course of an incident, in a run that nobody watches."""
    refuse("npm:left-pad@1.3.0")
    out = tmp_path / "out.yaml"
    run(monkeypatch, "--config", base, "--out", out)
    refuse("npm:left-pad")
    assert run(monkeypatch, "--config", base, "--out", out) == 0
    assert {"package": "left-pad"} in block(out) and not any("versions" in r for r in block(out))


def test_a_package_under_a_blocked_scope_is_still_blocked(base, tmp_path, monkeypatch):
    refuse("npm:@evil/kit@1.0.0")
    out = tmp_path / "out.yaml"
    run(monkeypatch, "--config", base, "--out", out)
    weaker(base, "another state directory")
    assert run(monkeypatch, "--config", changed(base, block=[{"scope": "@evi"}]), "--out", out) == 3
    assert run(monkeypatch, "--config", changed(base, block=[{"scope": "@evil"}]), "--out", out) == 0


def test_one_version_instead_of_a_whole_package_blocks_less(base, tmp_path, monkeypatch):
    refuse("npm:left@1.0.0"), refuse("npm:left")
    out = tmp_path / "out.yaml"
    run(monkeypatch, "--config", base, "--out", out)
    with db(package_check.SCHEMA) as con:
        con.execute("DELETE FROM package_refusals WHERE version='*'")
    assert run(monkeypatch, "--config", base, "--out", out) == 3 and {"package": "left"} in block(out)


@pytest.mark.parametrize("key,value", [("dateThreshold", "2026-01-01"), ("excludeDeprecated", True)])
def test_an_old_file_with_another_filter_blocks_more(base, tmp_path, monkeypatch, capsys, key, value):
    out = tmp_path / "out.yaml"
    run(monkeypatch, "--config", base, "--out", out)
    changed(out, **{key: value})
    before = out.read_bytes()
    assert run(monkeypatch, "--config", base, "--out", out) == 3 and out.read_bytes() == before and key in "".join(capsys.readouterr())


def test_what_is_blocked_no_longer_is_a_list_with_one_line_each(base, tmp_path, monkeypatch, capsys):
    refuse("npm:left@1.0.0"), refuse("npm:right@1.0.0")
    run(monkeypatch, "--config", base, "--out", tmp_path / "out.yaml")
    weaker(base, "another state directory")
    run(monkeypatch, "--config", base, "--out", tmp_path / "out.yaml")
    said = "".join(capsys.readouterr())
    assert "u{a}" not in said and len([x for x in said.splitlines() if "不再阻断" in x]) == 4


@pytest.mark.parametrize("options", [{"block": 5}, {"block": [5]}, {"allow": "x"}])
def test_an_old_file_with_an_unexpected_list_is_named_and_not_replaced(base, tmp_path, monkeypatch, capsys, options):
    out = tmp_path / "out.yaml"
    run(monkeypatch, "--config", base, "--out", out)
    before = changed(out, **options).read_bytes()
    assert run(monkeypatch, "--config", base, "--out", out) == 3 and out.read_bytes() == before and "out.yaml" in "".join(capsys.readouterr())


def test_a_person_can_write_a_weaker_file(base, tmp_path):
    refuse("npm:left@1.0.0")
    rules.save(base, tmp_path / "out.yaml", "")
    changed(base, minAgeDays=1)
    rules.save(base, tmp_path / "out.yaml", somebody())
    assert yaml.safe_load((tmp_path / "out.yaml").read_text())["filters"][rules.FILTER]["minAgeDays"] == 1


def test_the_command_asks_this_person_to_log_in_before_a_weaker_file(base, tmp_path, monkeypatch):
    out, who, asked = tmp_path / "out.yaml", somebody(), []
    run(monkeypatch, "--config", base, "--out", out)
    changed(base, minAgeDays=1)
    signed_out(monkeypatch)
    monkeypatch.setattr(reviewers, "login", lambda pid: (asked.append(pid), reviewers._enter_login(pid)))
    assert run(monkeypatch, "--config", base, "--out", out, "--by", who) == 0 and asked == [who]
    assert yaml.safe_load(out.read_text("utf-8"))["filters"][rules.FILTER]["minAgeDays"] == 1


def test_an_old_file_that_cannot_be_read_is_not_replaced(base, tmp_path, monkeypatch):
    (tmp_path / "out.yaml").write_text("a: [")
    assert run(monkeypatch, "--config", base, "--out", tmp_path / "out.yaml") == 3 and (tmp_path / "out.yaml").read_text() == "a: ["


def test_the_source_is_not_overwritten(base, monkeypatch):
    before = base.read_bytes()
    assert run(monkeypatch, "--config", base, "--out", base) == 3 and base.read_bytes() == before


# ---------- the deployment ----------

def test_the_deployment_has_a_waiting_period_and_nobody_can_publish_or_register():
    c = yaml.safe_load((DEPLOY / "config.yaml").read_text("utf-8"))
    assert c["filters"][rules.FILTER]["minAgeDays"] >= 7 and not c["filters"][rules.FILTER].get("allow")
    assert set(c["packages"]) == {"@*/*", "**"} and all(p["publish"] == [] and "unpublish" not in p for p in c["packages"].values())
    assert c["auth"]["htpasswd"]["max_users"] == -1
    assert c["web"]["enable"] is False  # the source reads `enable`; `enabled` in the comments of the default file has no effect


def test_the_exception_in_the_comment_is_one_that_the_command_accepts(base, tmp_path, monkeypatch):
    text = (DEPLOY / "config.yaml").read_text("utf-8")
    example = re.search(r"# allow:\n(?:    # .*\n)+?(?=    # [^ ])", text)[0]
    allow = yaml.safe_load(re.sub(r"(?m)^ *# ?", "", example))["allow"]
    assert any("versions" in r for r in allow)
    base.write_text(text.replace("minAgeDays: 7", "minAgeDays: 7\n    allow: " + json.dumps(allow)), "utf-8")
    assert run(monkeypatch, "--config", base, "--out", tmp_path / "out.yaml") == 0


def test_the_deployment_starts_one_known_image_and_holds_no_secret():
    text = (DEPLOY / "compose.yaml").read_text("utf-8")
    s = yaml.safe_load(text)["services"]["package-proxy"]
    assert re.fullmatch(r"verdaccio/verdaccio:6\.\d+\.\d+@sha256:[0-9a-f]{64}", s["image"]) and "build" not in s
    assert s["cap_drop"] == ["ALL"] and s["read_only"] is True and s["ports"][0].startswith("${PACKAGE_PROXY_BIND:-127.0.0.1}:")
    assert any(v.startswith("./conf:/verdaccio/conf") and v.endswith(":ro") for v in s["volumes"])  # the folder: a file that is replaced stays the old one in a container
    assert not re.search(r"password|secret|token", json.dumps(s), re.I)
