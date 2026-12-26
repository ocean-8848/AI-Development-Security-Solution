"""K31 a self-hosted personal agent of the OpenClaw kind: what its own audit says, and the few settings that open the computer. What was not looked at goes to a person."""
import json

import pytest

from configuration_checks import personal_agent
from inspection_runtime.finding_output import CRIT, HIGH, LOW, MED
from tool_testing.commands import start
from tool_testing.places import TOOLS

SAMPLES = TOOLS / "samples/personal-agent"
SURFACE = {"checkId": "summary.attack_surface", "severity": "info", "title": "Exposure summary", "detail": "groups: open=0"}
one = lambda check, severity="warn", **more: {"checkId": check, "severity": severity, "title": "t", "detail": "d", **more}


def report(*findings, **more):
    found = [SURFACE, *findings]
    count = {k: sum(f.get("severity") == k for f in found) for k in ("critical", "warn", "info")}
    return {"ts": 1798286400000, "summary": count, "findings": found, "secretDiagnostics": [], **more}


def audit(tmp_path, data):
    f = tmp_path / "audit.json"
    f.write_text(data if isinstance(data, str) else json.dumps(data), "utf-8")
    return personal_agent.audit_result(f)[0]


def config(tmp_path, text):
    f = tmp_path / "openclaw.json"
    f.write_text(text if isinstance(text, str) else json.dumps(text), "utf-8")
    return personal_agent.settings(f)[0]


rules = lambda found: {x.rule for x in found}


# ---------- the samples, through the command ----------

@pytest.mark.parametrize("action,name", [("import-audit", "audit.json"), ("check-config", "openclaw.json")])
def test_the_bad_sample_is_refused_and_the_good_one_passes(capsys, action, name):
    assert start("configuration-checks", "personal-agent", action, SAMPLES / "bad" / name) == 2
    assert start("configuration-checks", "personal-agent", action, SAMPLES / "good" / name) == 0
    out = capsys.readouterr().out
    assert "办公电脑默认不允许" in out and "✅ 通过" in out


def test_the_result_has_the_form_of_every_check(capsys):
    from inspection_runtime.finding_output import outcome_of
    start("configuration-checks", "personal-agent", "import-audit", SAMPLES / "bad/audit.json", "--format", "json")
    d = outcome_of(json.loads(capsys.readouterr().out))
    assert d["result"] == "reject" and any("gateway.bind_no_auth" in f["evidence"] and f["severity"] == "CRITICAL" for f in d["findings"])


# ---------- the audit of OpenClaw ----------

@pytest.mark.parametrize("severity,ours", [("critical", CRIT), ("warn", MED), ("info", LOW)])
def test_the_severity_of_a_known_check_is_kept(tmp_path, severity, ours):
    f = [x for x in audit(tmp_path, report(one("gateway.bind_no_auth", severity))) if "bind_no_auth" in x.evidence]
    assert [(x.rule, x.severity, x.control) for x in f] == [("O002", ours, "CLD-17")]


@pytest.mark.parametrize("check", ["channels.matrix.dm.open", "plugins.weather.installs_unpinned", "tools.elevated.allowFrom.slack.wildcard", "gateway.token_too_short", "channels.dm.session_collision.a_b.1"])
def test_a_check_with_a_changing_part_in_its_name(tmp_path, check):
    want = {"O001"} if "weather" in check else {"O002"}  # there is no such check for one plugin
    assert rules(x for x in audit(tmp_path, report(one(check))) if check in x.evidence) == want


@pytest.mark.parametrize("severity,ours", [("critical", CRIT), ("warn", MED), ("info", MED)])
@pytest.mark.parametrize("check", ["gateway.brand_new", "a new form of name"])
def test_an_unknown_check_goes_to_a_person_and_loses_no_severity(tmp_path, severity, ours, check):
    f = [x for x in audit(tmp_path, report(one(check, severity))) if check in x.evidence]
    assert [(x.rule, x.severity) for x in f] == [("O001", ours)] and "没有检查" in f[0].title


@pytest.mark.parametrize("wrong", [
    "", "[]", "null", "Error: config invalid", '{"findings": [', "{}", '{"ok": false, "error": {"type": "cli_error", "message": "config invalid"}}',
    report() | {"findings": []}, report() | {"findings": None}, 
    {"ts": 1, "summary": {"critical": 0, "warn": 0, "info": 0}, "findings": []}, {"ts": 1, "summary": {"critical": 0, "warn": 0, "info": 1}, "findings": [one("gateway.tailscale_serve", "info")]},  # every audit says summary.attack_surface
    report() | {"summary": {"critical": 1, "warn": 0, "info": 1}}, report() | {"summary": None},  # a finding was cut out
    {"fix": {"ok": True}}, {"fix": {"ok": True}, "report": None}])
def test_a_failed_empty_or_cut_audit_is_not_checked(tmp_path, wrong):
    f = audit(tmp_path, wrong)
    assert "O001" in rules(f) and all(x.severity >= MED and "没有检查" in x.title for x in f if x.rule == "O001")


@pytest.mark.parametrize("wrong", ["x", {}, {"checkId": "fs.synced_dir"}, one("fs.synced_dir", "high"), one(7), one("fs.synced_dir", ["warn"])])
def test_a_finding_that_cannot_be_read_goes_to_a_person(tmp_path, wrong):
    d = report()
    d["findings"].append(wrong)
    assert "O001" in rules(audit(tmp_path, d))


def test_what_somebody_silenced_and_what_the_audit_could_not_see_is_shown(tmp_path):
    f = audit(tmp_path, report(suppressedFindings=[one("gateway.bind_no_auth", "critical", suppression={"reason": "my laptop"})]))
    assert {(x.rule, x.severity) for x in f} >= {("O003", MED)} and "my laptop" in next(x.evidence for x in f if x.rule == "O003")
    assert "O001" in rules(audit(tmp_path, report(suppressedFindings="x")))
    assert "O001" in rules(audit(tmp_path, report(secretDiagnostics=["gateway.auth.token: unresolved"])))
    f = next(x for x in audit(tmp_path, report(one("gateway.probe_failed", "info"))) if "probe_failed" in x.evidence)
    assert (f.rule, f.severity) == ("O001", MED) and "没有检查完" in f.title  # "info" alone would be LOW, and a pass


def test_the_result_after_a_repair_is_read_too(tmp_path):
    f = audit(tmp_path, {"fix": {"ok": True}, "report": report(one("gateway.bind_no_auth", "critical")), "secretDiagnostics": []})
    assert max(x.severity for x in f) == CRIT


def test_the_note_says_that_the_deep_part_did_not_run(tmp_path):
    f = tmp_path / "a.json"
    f.write_text(json.dumps(report()))
    assert any("--deep" in n for n in personal_agent.audit_result(f)[1])
    f.write_text(json.dumps(report(deep={"gateway": {"attempted": True, "ok": True}})))
    assert not any("--deep" in n for n in personal_agent.audit_result(f)[1])


# ---------- its configuration file ----------

SAFE = {"gateway": {"bind": "loopback", "auth": {"mode": "token", "token": "a-long-invented-value-0123456789"}}, "tools": {"exec": {"mode": "ask"}}}
gateway = lambda **g: SAFE | {"gateway": SAFE["gateway"] | g}
AUTH = SAFE["gateway"]["auth"]
channel = lambda name, **c: SAFE | {"channels": {name: c}}
FULL = SAFE | {"tools": {"exec": {"mode": "full"}}}
BOX = FULL | {"agents": {"defaults": {"sandbox": {"mode": "all"}}}}


def test_the_safe_file_has_no_finding(tmp_path):
    assert config(tmp_path, SAFE) == []


@pytest.mark.parametrize("change,rule,severity", [
    # The gateway for other computers
    (gateway(bind="lan"), "O010", HIGH), (gateway(bind="auto"), "O010", MED), (gateway(bind="tailnet"), "O010", MED),
    (gateway(bind="custom", customBindHost="0.0.0.0"), "O010", HIGH), (gateway(bind="custom", customBindHost="my-host"), "O010", HIGH),  # what it cannot read becomes 0.0.0.0
    (gateway(bind="custom", customBindHost="10.0.0.5"), "O010", MED), (gateway(tailscale={"mode": "funnel"}), "O010", HIGH),
    # No login
    (gateway(auth={"mode": "none"}), "O011", HIGH), (gateway(auth={}), "O011", MED), (gateway(auth={"mode": "token", "token": " "}), "O011", MED),
    (gateway(auth={"mode": "password", "token": "x" * 30}), "O011", MED), (gateway(auth={"mode": "trusted-proxy"}), "O011", MED),
    # Commands: nobody is asked and there is no sandbox
    (SAFE | {"tools": {"exec": {"mode": "full"}}}, "O012", HIGH), (SAFE | {"tools": {"exec": {"security": "full", "ask": "off"}}}, "O012", HIGH),
    (SAFE | {"tools": {}}, "O012", MED),  # the default of OpenClaw is the same as "full"
    (SAFE | {"agents": {"entries": {"a": {}, "b": {"tools": {"exec": {"mode": "full"}}}}}}, "O012", HIGH),
    (SAFE | {"agents": {"list": [{"id": "b", "tools": {"exec": {"mode": "full"}}}]}}, "O012", HIGH),
    (SAFE | {"tools": {"exec": {"mode": "full"}}, "agents": {"entries": {}}}, "O012", HIGH),
    (SAFE | {"tools": {"exec": {"mode": "full", "host": "gateway"}}, "agents": {"defaults": {"sandbox": {"mode": "all"}}}}, "O012", HIGH),  # outside the sandbox
    (SAFE | {"tools": {"exec": {"mode": "full"}}, "agents": {"defaults": {"sandbox": {"mode": "non-main"}}}}, "O012", MED),
    (SAFE | {"tools": {"profile": "messaging", "alsoAllow": ["group:runtime"], "exec": {"mode": "full"}}}, "O012", HIGH),
    # Messages from everybody
    (SAFE | {"channels": {"telegram": {"dmPolicy": "open"}}}, "O013", HIGH), (SAFE | {"channels": {"discord": {"dm": {"policy": "open"}}}}, "O013", HIGH),
    (SAFE | {"channels": {"slack": {"accounts": {"a": {"dmPolicy": "open"}}}}}, "O013", HIGH), (SAFE | {"channels": {"telegram": {"allowFrom": ["*"]}}}, "O013", MED),
    (SAFE | {"channels": {"mattermost": {"allowFrom": ["mattermost:*"]}}}, "O013", MED),
    (SAFE | {"channels": {"telegram": {"dmPolicy": "open", "allowFrom": ["123"]}}}, "O013", MED),
    (SAFE | {"channels": {"slack": {"groupPolicy": "open"}}}, "O013", MED), (SAFE | {"channels": {"defaults": {"groupPolicy": "open"}}}, "O013", MED),
    (SAFE | {"channels": {"telegram": {"groups": {"-1": {"groupPolicy": "open"}}}}}, "O013", MED)])
def test_one_dangerous_setting_is_found_alone(tmp_path, change, rule, severity):
    assert [(x.rule, x.severity) for x in config(tmp_path, change)] == [(rule, severity)]


@pytest.mark.parametrize("change", [
    gateway(bind="custom", customBindHost="127.0.0.1"), gateway(tailscale={"mode": "off"}), gateway(auth={"token": {"source": "env", "provider": "default", "id": "T"}}),
    gateway(auth={"password": "an-invented-password-0123456789"}), {k: v for k, v in SAFE.items() if k != "gateway"} | {"gateway": {"auth": AUTH}},
    SAFE | {"tools": {"exec": {"security": "full", "ask": "always"}}}, SAFE | {"tools": {"exec": {"mode": "deny"}}}, SAFE | {"tools": {"deny": ["exec"]}}, SAFE | {"tools": {"deny": ["group:runtime"]}},
    SAFE | {"tools": {"profile": "messaging"}}, SAFE | {"tools": {"allow": ["read"]}},
    SAFE | {"tools": {"exec": {"mode": "full"}}, "agents": {"defaults": {"sandbox": {"mode": "all"}}}},
    SAFE | {"tools": {"exec": {"mode": "full"}}, "agents": {"entries": {"a": {"tools": {"exec": {"mode": "ask"}}}, "b": {"sandbox": {"mode": "all"}}}}},
    SAFE | {"channels": {"telegram": {"dmPolicy": "allowlist", "allowFrom": ["123"], "groups": {"*": {"requireMention": True}}}, "slack": {"dmPolicy": "disabled", "allowFrom": ["*"]}}},
    channel("whatsapp", groupPolicy="allowlist", groupAllowFrom=["+15550100"], groups={"1@g.us": {}}), channel("whatsapp", groupPolicy="disabled", groupAllowFrom=["*"]),
    channel("telegram", groupAllowFrom=["1"], groups={"-1": {"allowFrom": ["2"], "topics": {"7": {"allowFrom": ["3"]}}}, "-2": {"enabled": False, "allowFrom": ["*"]}}),
    channel("discord", guilds={"1": {"users": ["2"], "channels": {"3": {"enabled": True}}}, "4": {"roles": ["5"]}}), channel("slack", channels={"C1": {"users": ["U1"]}}),
    channel("matrix", dm={"policy": "allowlist", "allowFrom": ["@a:example.org"]}, groupAllowFrom=["@a:example.org"], groups={"!r": {"tools": {"allow": ["*"]}}}),
    channel("whatsapp", groupAllowFrom=["accessGroup:ops", "accessGroup:missing"]) | {"accessGroups": {"ops": {"type": "message.senders", "members": {"*": ["+15550100"]}}}},
    FULL | {"tools": {"exec": {"mode": "full"}, "deny": ["bash"]}}, FULL | {"tools": {"exec": {"mode": "full"}, "deny": ["ex*"]}}, BOX | {"tools": FULL["tools"] | {"elevated": {"enabled": False, "allowFrom": {"whatsapp": ["*"]}}}},
    BOX | {"tools": FULL["tools"] | {"elevated": {"allowFrom": {"whatsapp": []}}}}])
def test_a_careful_setting_that_looks_close_passes(tmp_path, change):
    assert [(x.rule, x.evidence) for x in config(tmp_path, change)] == []


def test_an_open_group_that_reaches_free_commands_is_worse(tmp_path):
    f = config(tmp_path, SAFE | {"tools": {"exec": {"mode": "full"}}, "channels": {"slack": {"groupPolicy": "open"}}})
    assert {(x.rule, x.severity) for x in f} == {("O012", HIGH), ("O013", HIGH)}


@pytest.mark.parametrize("change", [
    gateway(bind="${BIND}"), gateway(bind=7), gateway(auth={"mode": "sso", "token": "x" * 30}), gateway(auth="none"), gateway(tailscale={"mode": "new"}), SAFE | {"gateway": []},
    SAFE | {"tools": {"exec": {"mode": "${MODE}"}}}, SAFE | {"tools": {"exec": "full"}}, SAFE | {"agents": {"entries": {"a": 1}}}, SAFE | {"agents": {"defaults": {"sandbox": {"mode": "x"}}}},
    SAFE | {"channels": {"telegram": {"dmPolicy": "${P}"}}}, SAFE | {"channels": {"telegram": {"groupPolicy": "everyone"}}}, SAFE | {"channels": []}, SAFE | {"channels": {"telegram": {"allowFrom": "*"}}},
    SAFE | {"$include": "./channels.json5"}, SAFE | {"channels": {"$include": "c.json5"}}, {"name": "some other program"}, {}, "", "[]", "{", "{gateway: {bind: 'lan'}", "{a: 1 b: 2}", "{a: b}", "[" * 100_000])
def test_a_file_or_value_that_cannot_be_judged_is_not_a_pass(tmp_path, change):
    f = config(tmp_path, change)
    assert "O001" in rules(f) and all(x.severity >= MED and "没有检查" in x.title for x in f if x.rule == "O001")


@pytest.mark.parametrize("change", [
    channel("whatsapp", dmPolicy="pairing", groupPolicy="allowlist", groupAllowFrom=["*"]), channel("telegram", groupPolicy="allowlist", groupAllowFrom=["*"], groups={"*": {"requireMention": False}}),
    channel("telegram", groups={"*": {"allowFrom": ["*"]}}), channel("telegram", groupAllowFrom=["1"], groups={"-1": {"topics": {"7": {"allowFrom": ["telegram:*"]}}}}),
    channel("discord", guilds={"*": {"users": ["*"]}}), channel("discord", guilds={"1": {"users": ["2"], "channels": {"3": {"users": ["*"]}}}}), channel("slack", channels={"C1": {"users": ["*"]}}),
    channel("feishu", groupSenderAllowFrom=["*"]), channel("msteams", accounts={"a": {"groupAllowFrom": ["*"]}}), channel("whatsapp", groupPolicy="disabled", groupAllowFrom=["*"], accounts={"a": {"groupPolicy": "allowlist"}}),
    channel("whatsapp", dmPolicy="disabled", allowFrom=["*"]),  # without groupAllowFrom the groups use allowFrom
    channel("whatsapp", groupAllowFrom=["accessGroup:all"]) | {"accessGroups": {"all": {"type": "message.senders", "members": {"whatsapp": ["*"]}}}},
    # a group on the list, and nobody says who in it may write: upstream reports it for Discord, and the page of zalouser says "any sender"
    channel("discord", allowFrom=["2"], guilds={"1": {}}), channel("slack", channels={"C1": {"enabled": True}}), channel("feishu", groupAllowFrom=["oc_1"], groups={"oc_1": {}}),
    channel("telegram", groups={"-1": {"topics": {"7": {"allowFrom": ["1"]}}}})])
def test_a_group_in_which_everybody_may_command_is_found(tmp_path, change):
    assert {(x.rule, x.severity) for x in config(tmp_path, change)} == {("O013", MED)}


def test_a_wildcard_for_groups_that_reach_free_commands_is_worse(tmp_path):
    for c in (channel("whatsapp", groupAllowFrom=["*"]), channel("discord", guilds={"*": {"users": ["*"]}}), channel("telegram", allowFrom=["*"])):
        assert ("O013", HIGH) in {(x.rule, x.severity) for x in config(tmp_path, c | {"tools": FULL["tools"]})}


@pytest.mark.parametrize("change", [
    channel("whatsapp", groupAllowFrom="*"), channel("whatsapp", groupAllowFrom=["${WHO}"]), channel("telegram", groups=["-1"]), channel("telegram", groupAllowFrom=["1"], groups={"-1": True}),
    channel("discord", accounts={"a": 1}), channel("discord", newRooms={"1": {"people": ["*"]}}), channel("telegram", groupAllowFrom=["1"], groups={"-1": {"people": ["*"]}}), channel("telegram", rules=[{"people": ["*"]}]),
    channel("whatsapp", allowFrom=["accessGroup:g"]) | {"accessGroups": "g"}, channel("telegram", direct={"1": {"dmPolicy": "open"}}),
    channel("twitch"), channel("some-plugin", dmPolicy="pairing"),  # twitch without a list lets everybody in the chat write
    channel("discord", allowFrom=["accessGroup:g"]) | {"accessGroups": {"g": {"type": "discord.channelAudience", "guildId": "1"}}}, channel("whatsapp", allowFrom=["accessGroup:g"]) | {"accessGroups": {"g": 1}}])
def test_a_channel_that_is_not_understood_goes_to_a_person(tmp_path, change):
    assert "O001" in rules(config(tmp_path, change))


@pytest.mark.parametrize("change,want", [
    (BOX | {"tools": FULL["tools"] | {"elevated": {"enabled": True, "allowFrom": {"whatsapp": ["*"]}}}}, ("O012", HIGH)), (BOX | {"tools": FULL["tools"] | {"elevated": {"allowFrom": {"whatsapp": ["+15550100"]}}}}, ("O012", MED)),
    (BOX | {"tools": FULL["tools"] | {"elevated": {"allowFrom": {"whatsapp": ["*"]}}}, "agents": BOX["agents"] | {"entries": {"a": {"tools": {"elevated": {"allowFrom": {"whatsapp": ["1"]}}}}}}}, ("O012", MED)),  # both lists must agree
    (BOX | {"agents": BOX["agents"] | {"entries": {"a": {"tools": {"elevated": {"allowFrom": {"discord": ["*"]}}}}}}}, ("O012", MED)),
    (SAFE | {"tools": SAFE["tools"] | {"elevated": {"allowFrom": {"whatsapp": ["*"]}}}}, ("O001", MED)), (BOX | {"tools": FULL["tools"] | {"elevated": {"allowFrom": {"whatsapp": "*"}}}}, ("O001", MED)),
    (SAFE | {"tools": {"profile": "messaging", "byProvider": {"x": {"alsoAllow": ["exec"]}}}}, ("O001", MED)), (SAFE | {"agents": {"entries": {"a": {"tools": {"byProvider": {"x": {"exec": {"mode": "full"}}}}}}}}, ("O001", MED))])
def test_a_way_around_the_sandbox_or_the_tool_policy_is_not_a_pass(tmp_path, change, want):
    assert want in {(x.rule, x.severity) for x in config(tmp_path, change)}


@pytest.mark.parametrize("tools,want", [({"deny": ["ba*"]}, "O012"), ({"deny": ["group:r*"]}, "O012"), ({"allow": ["${X}"]}, "O001"), ({"deny": ["${X}"]}, "O001"), ({"profile": "messaging", "alsoAllow": "exec"}, "O001")])
def test_a_tool_pattern_is_read_as_openclaw_reads_it(tmp_path, tools, want):
    assert want in rules(config(tmp_path, SAFE | {"tools": {"exec": {"mode": "full"}, **tools}}))


def test_json5_is_read_as_openclaw_reads_it(tmp_path):
    text = """// it's a "comment"
    { gateway:{bind:'l\\x61n',/* , } */auth:{mode:"to\\
ken",token:"https://x/y // no comment ,}",},}, 'tools':{exec:{mode:'ask',timeoutSeconds:+0x10,yieldMs:.5,n:1.,m:-Infinity},},}"""
    assert rules(config(tmp_path, text)) == {"O010"}
    assert personal_agent.json5(text)["gateway"] == {"bind": "lan", "auth": {"mode": "token", "token": "https://x/y // no comment ,}"}}
    assert personal_agent.json5(text)["tools"]["exec"]["timeoutSeconds"] == 16


def test_no_credential_is_printed(tmp_path, capsys):
    (tmp_path / "openclaw.json").write_text(json.dumps(gateway(bind="lan")))
    start("configuration-checks", "personal-agent", "check-config", tmp_path)  # the folder of OpenClaw, such as ~/.openclaw
    out = capsys.readouterr().out
    assert "O010" in out and AUTH["token"] not in out


SECRET = "sk_live_51HabcdEFGHijklMNOP"


@pytest.mark.parametrize("text", [
    "{gateway:{bind:'loopback',auth:{mode:'token',token:%s}}}" % SECRET, "{gateway:{auth:{token:x-%s}}}" % SECRET, *(json.dumps(c) for c in (
        gateway(auth={"mode": SECRET}), gateway(bind={"token": SECRET}), gateway(bind=[SECRET]), gateway(bind="custom", customBindHost=SECRET), gateway(tailscale=SECRET),
        SAFE | {"agents": {"list": [{"id": {"token": SECRET}, "tools": {"exec": {"mode": SECRET}}}]}}, channel("telegram", dmPolicy=SECRET, allowFrom=SECRET, groups=SECRET), channel("twitch", token=SECRET)))])
def test_no_part_of_a_wrong_value_is_printed(tmp_path, capsys, text):
    (tmp_path / "openclaw.json").write_text(text)
    for form in ("text", "json"):
        assert start("configuration-checks", "personal-agent", "check-config", tmp_path, "--format", form) != 0
        assert "51Habcd" not in capsys.readouterr().out


def test_the_name_of_a_variable_is_printed(tmp_path):
    assert any("${BIND}" in x.evidence for x in config(tmp_path, gateway(bind="${BIND}")))


@pytest.mark.parametrize("wrong", [{"token": SECRET}, SECRET, one("fs.synced_dir", SECRET), one({"a": SECRET}), one("fs.synced_dir", {"a": SECRET})])
def test_no_part_of_a_wrong_audit_is_printed(tmp_path, wrong):
    d = report()
    d["findings"].append(wrong)
    for x in (d, report(suppressedFindings=[wrong]), report() | {"summary": {"token": SECRET}}, report(secretDiagnostics=[wrong]), {"error": wrong}):
        f = audit(tmp_path, x)
        assert "O001" in rules(f) or "O003" in rules(f)
        assert not [y for y in f if "51Habcd" in y.title + y.evidence]
    assert any("第 2 条" in y.evidence for y in audit(tmp_path, d))


def test_a_file_that_is_not_there_is_an_error(tmp_path):
    for action in ("import-audit", "check-config"):
        assert start("configuration-checks", "personal-agent", action, tmp_path / "none.json") == 3
    assert start("configuration-checks", "personal-agent", "check-config", tmp_path) == 3
