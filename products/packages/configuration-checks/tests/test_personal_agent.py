"""K31 a self-hosted personal agent of the OpenClaw kind: what its own audit says, and the few settings that open the computer. What was not looked at goes to a person."""
import json
import time

import pytest

from configuration_checks.agent_runtime import personal_agent
from configuration_checks.agent_runtime import personal_agent_known_settings as known_settings
from configuration_checks.agent_runtime.personal_agent_folders import broad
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


# What a careful file says because the default is open. It is written out here: a list that is read from the program would lose its test together with its entry
WRITE = {
    "acp.enabled": False, "browser.enabled": False, "cron.triggers.enabled": False, "gateway.cliAgents.enabled": False, "gateway.terminal.enabled": False, "gateway.nodes.allowSkills": False,
    "gateway.nodes.browser.mode": "off", "gateway.nodes.pairing.autoApproveLocal": False, "gateway.nodes.pairing.sshVerify": False, "gateway.nodes.pluginTools.enabled": False,
    "tools.fs.workspaceOnly": True, "tools.swarm": False, "tools.codeMode": False}


def closed(d):
    """The file, with every setting written whose absence is a finding. A test about one of them, or about an absent one, uses `as_it_is`."""
    d = json.loads(json.dumps(d))
    if not {"gateway", "tools"} <= d.keys():
        return d
    for path, value in WRITE.items():
        *above, last = path.split(".")
        at = d
        for name in above:
            at = at.setdefault(name, {}) if isinstance(at, dict) else None
        if isinstance(at, dict):
            at.setdefault(last, value)
    channels = d.get("channels")
    for name in ("discord", "mattermost", "slack"):
        if isinstance(channels, dict) and isinstance(channels.get(name), dict):
            channels[name].setdefault("allowBots", False)
    return d


def as_it_is(tmp_path, text):
    f = tmp_path / "openclaw.json"
    f.write_text(text if isinstance(text, str) else json.dumps(text), "utf-8")
    return personal_agent.settings(f)[0]


def config(tmp_path, text):
    return as_it_is(tmp_path, text if isinstance(text, str) or not isinstance(text, dict) else closed(text))


rules = lambda found: {x.rule for x in found}


# ---------- what a result promises ----------

def lines(tmp_path, capsys, d):
    (tmp_path / "openclaw.json").write_text(json.dumps(d))
    return start("configuration-checks", "personal-agent", "check-config", tmp_path), capsys.readouterr().out


def test_an_empty_result_says_what_was_judged_and_no_more(tmp_path, capsys):
    code, out = lines(tmp_path, capsys, closed(SAFE | {"agents": {"defaults": {"model": "x/m"}, "entries": {"a": {"tools": {"loopDetection": {"enabled": True}}}}}}))
    n = len(known_settings.listed()[0])
    assert code == 0 and f"认识 {n} 项设置的危险值，在这个文件中一个也没有找到" in out and "其他设置没有判断" in out and "不表示这份配置是安全的" in out
    assert "list-settings" in out and "openclaw security audit --deep --json" in out
    assert "agents.defaults.model、agents.entries.*.tools.loopDetection" in out  # known, harmless for the five subjects, and not judged


def test_a_setting_that_the_check_does_not_know_is_named_and_is_no_pass(tmp_path, capsys):
    code, out = lines(tmp_path, capsys, closed(SAFE | {"logging": {"level": "info", "redactPatterns": []}, "tools": SAFE["tools"] | {"sessions": {"visibility": "all"}}}))
    assert code == 1 and "logging.redactPatterns" in out and "tools.sessions" in out and "一个也没有找到" not in out and "其他设置没有判断" in out


def test_the_command_lists_every_setting_that_is_judged(capsys):
    assert start("configuration-checks", "personal-agent", "list-settings") == 0
    out = capsys.readouterr().out
    judged, passed_over, _ = known_settings.listed()
    assert f"判断 {len(judged)} 项设置" in out and all(f"  {name}  " in out for name in judged) and all(f"\n  {name}\n" in out + "\n" for name in passed_over)
    assert not judged.keys() & set(passed_over)


# Every list of values that need no person, written out: an entry that is lost or gets another value fails here
OFF = """
    env.shellEnv.enabled commands.bash commands.config commands.mcp commands.plugins commands.debug cron.triggers.enabled hooks.enabled hooks.internal.enabled plugins.enabled acp.enabled
    browser.enabled mcp.apps.enabled approvals.exec.enabled approvals.plugin.enabled gateway.tailscale.preserveFunnel gateway.auth.allowTailscale gateway.controlUi.allowExternalEmbedUrls
    gateway.controlUi.dangerouslyAllowHostHeaderOriginFallback gateway.controlUi.dangerouslyDisableDeviceAuth gateway.terminal.enabled gateway.cliAgents.enabled gateway.allowRealIpFallback
    gateway.http.endpoints.chatCompletions.enabled gateway.http.endpoints.responses.enabled gateway.nodes.pairing.autoApproveLocal gateway.nodes.pairing.sshVerify gateway.nodes.pluginTools.enabled
    gateway.nodes.allowSkills tools.openclaw.autoApproveChanges tools.swarm agents.defaults.sandbox.dangerous_network_mode agents.defaults.sandbox.docker.dangerouslyAllowReservedContainerTargets
    agents.defaults.sandbox.docker.dangerouslyAllowExternalBindSources agents.defaults.sandbox.docker.dangerouslyAllowContainerNamespaceJoin agents.defaults.sandbox.browser.enabled
    agents.defaults.sandbox.browser.allowHostControl channels.*.dm.groupEnabled channels.*.allowBots channels.*.configWrites channels.*.dangerouslyAllowNameMatching
    channels.*.network.dangerouslyAllowPrivateNetwork channels.*.groups.*.allowBots""".split()
VALUES = dict.fromkeys(OFF, [False]) | {
    "models.providers.*.auth": ["api-key", "aws-sdk", "oauth", "token", "none"], "bindings.*.type": ["route"], "discovery.mdns.mode": ["off", "minimal"], "mcp.servers": [{}], "gateway.controlUi.embedSandbox":
    ["strict", "scripts"], "gateway.trustedProxies": [[]], "gateway.nodes.pairing.autoApproveCidrs": [[]], "agents.defaults.sandbox.docker.binds": [[]], "agents.defaults.sandbox.browser.binds": [[]],
    "gateway.nodes.browser.mode": ["off"], "agents.defaults.elevatedDefault": ["off"], "tools.exec.applyPatch.workspaceOnly": [True], "tools.fs.workspaceOnly": [True],
    "agents.defaults.sandbox.docker.readOnlyRoot": [True], "agents.defaults.embeddedAgent.projectSettingsPolicy": ["sanitize", "ignore"], "agents.defaults.runtime.type": ["embedded"],
    "agents.defaults.sandbox.backend": ["docker", "podman"], "agents.defaults.sandbox.docker.network": ["none", "bridge"], "channels.*.execApprovals.enabled": [False, "auto"], "channels.*.mode": ["socket"],
    "session.groupScope": ["per-group"], "bindings.*.session.groupScope": ["per-group"], "channels.*.capabilities.inlineButtons": ["allowlist", "off", "dm"]}
RULES = set("""
    $include accessGroups gateway.bind gateway.customBindHost gateway.mode gateway.tailscale.mode gateway.auth.mode gateway.auth.token gateway.auth.password tools.profile tools.allow tools.alsoAllow
    tools.deny tools.byProvider tools.codeMode tools.elevated.enabled tools.elevated.allowFrom tools.exec.mode tools.exec.security tools.exec.ask tools.exec.host agents.defaults.workspace
    agents.defaults.cwd agents.defaults.models.*.codeMode agents.defaults.sandbox.mode agents.defaults.sandbox.workspaceAccess agents.defaults.sandbox.workspaceRoot
    agents.entries.*.newSessionPermissionMode channels.defaults.groupPolicy channels.*.enabled channels.*.dmPolicy channels.*.allowFrom channels.*.groupPolicy channels.*.groupAllowFrom
    channels.*.groupSenderAllowFrom channels.*.users channels.*.roles channels.*.dm.policy channels.*.dm.allowFrom channels.*.groups.*.groupPolicy channels.*.groups.*.users channels.*.groups.*.roles
    channels.*.groups.*.allowFrom channels.*.groups.*.groupAllowFrom channels.*.groups.*.groupSenderAllowFrom channels.*.groups.*.enabled""".split())


def test_the_judged_settings_are_these():
    judged = known_settings.listed()[0]
    assert {k: v for k, v in judged.items() if v is not None} == VALUES
    assert {k for k, v in judged.items() if v is None} == RULES


@pytest.mark.parametrize("name,value", VALUES.items())
def test_another_value_of_a_judged_setting_goes_to_a_person(tmp_path, name, value):
    """Through the check, with a value that OpenClaw could have and that is not on the list."""
    at = wrong = {}
    *above, last = name.replace("*", "slack" if name.startswith("channels.*") else "a").split(".")
    for x in above:
        at = at.setdefault(x, {})
    at[last] = not value[0] if isinstance(value[0], bool) else "another"
    f = as_it_is(tmp_path, {"gateway": {}, **wrong})
    assert any(x.rule == "O001" and last in x.evidence and x.title.startswith("没有检查这些设置") for x in f)


# The names that do not make a file fail. A name that is added here must be harmless for the five subjects, so it is written out as well
PASSED_OVER = {
    "": "$schema meta wizard telemetry ui auth repositoryBranchPrefix worktreeAcceleration worktreeMaxCount update",
    "messages": "modelFallbackNotices visibleReplies providerErrorDetails responsePrefix usageTemplate responseUsage groupChat queue inbound ackReaction ackReactionScope statusReactions",
    "tts": "auto enabled mode provider persona summaryModel modelOverrides maxTextLength timeoutMs",
    "logging": "level consoleLevel consoleStyle",
    "env.vars": "*_API_KEY",
    "env.shellEnv": "timeoutMs",
    "models": "mode catalogRefresh usage",
    "models.providers.*": "name icon baseUrl apiKey api maxTokens timeoutSeconds region injectNumCtxForOpenAICompat params headers authHeader",
    "models.providers.*.models.*": "id name api baseUrl reasoning input cost contextWindow contextTokens maxTokens thinkingLevelMap params headers compat mediaInput responseModelEquivalent metadataSource",
    "session": "scope dmScope notifyOnCreate identityLinks resetTriggers reset resetByType resetByChannel store mainKey sendPolicy maintenance",
    "commands": "native nativeSkills text restart",
    "bindings.*": "agentId comment match",
    "bindings.*.session": "dmScope",
    "cron": "enabled skipMissedJobs labelResults sessionRetention delivery failureAlert",
    "plugins": "deny",
    "mcp": "sessionIdleTtlMs",
    "skills": "limits allowBundled",
    "gateway": "port reload remote tls push",
    "gateway.controlUi": "enabled basePath environment communityInvite newSessionModelDefaults sessionObserver automaticallyFetchFavicons",
    "gateway.tools": "deny",
    "gateway.http": "securityHeaders",
    "gateway.nodes.commands": "deny",
    "tools": "toolsBySender subagents toolSearch loopDetection updatePlan",
    "tools.exec": "node strictInlineEval commandHighlighting grantExpiryDays reviewer backgroundMs approvalRunningNoticeMs timeoutSeconds cleanupMs notifyOnExit notifyOnExitEmptySuccess",
    "tools.exec.applyPatch": "enabled allowModels",
    "tools.web.search": "enabled provider maxResults timeoutSeconds cacheTtlMinutes",
    "tools.web.fetch": "enabled provider maxChars maxCharsCap maxResponseBytes timeoutSeconds cacheTtlMinutes maxRedirects userAgent readability",
    "agents": "ownership",
    "agents.defaults": """
        id name description default recommendedPrompts model modelProfile modelSelectionScope modelPolicy utilityModel decisionModel imageModel mediaModels voiceModel pdfModel pdfMaxMb
        pdfMaxPages activityRecapTimeoutSeconds thinkingDefault verboseDefault toolProgressDetail reasoningDefault fastModeDefault contextInjection bootstrapMaxChars bootstrapTotalMaxChars
        experimental skills params skipBootstrap skipOptionalBootstrapFiles silentReply repoRoot userTimezone startupContext contextPruning promptCacheKeepWarm contextHandoff contextLimits
        compaction blockStreamingDefault blockStreamingBreak blockStreamingChunk blockStreamingCoalesce timeoutSeconds mediaMaxMb imageMaxDimensionPx imageQuality typingIntervalSeconds
        typingMode humanDelay maxConcurrent skillsLimits identity publicCard groupChat""",
    "agents.defaults.models.*": "alias params streaming",
    "agents.defaults.embeddedAgent": "executionContract cyberFailover",
    "agents.defaults.subagents": "delegationMode allowAgents model thinking requireAgentId maxConcurrent maxSpawnDepth maxChildrenPerAgent archiveAfterMinutes runTimeoutSeconds announceTimeoutMs",
    "agents.defaults.sandbox": "scope prune",
    "agents.defaults.sandbox.docker": "image containerPrefix workdir tmpfs env pidsLimit memory memorySwap cpus ulimits dns",
    "channels": "modelByChannel",
    "channels.defaults": "contextVisibility botLoopProtection implicitMentions",
    "channels.*": """
        name defaultAccount markdown defaultTo mentionPatterns mentionAliases contextVisibility historyLimit dmHistoryLimit textChunkLimit chunkMode streaming healthMonitor responsePrefix
        mediaMaxMb replyToMode replyToModeByChatType joinIntro richMessages widgets linkPreview silentErrorReplies errorPolicy autoTopicLabel unfurlLinks unfurlMedia suppressEmbeds
        maxLinesPerMessage requireMention requireMentionInBotThreads implicitMentions thread threadBindings presenceEvents typingReaction reactionNotifications reactionAllowlist
        reactionLevel ackReaction sendReadReceipts debounceMs selfChatMode botToken tokenFile token appToken userToken userTokenReadOnly signingSecret applicationId appId appSecret account
        homeserver userId accessToken botLoopProtection""",
    "channels.*.dm": "enabled groupChannels",
    "channels.*.network": "autoSelectFamily dnsResultOrder",
    "channels.*.groups.*": """
        requireMention requireMentionInBotThreads ignoreOtherMentions ingest disableAudioPreflight skills systemPrompt agentId errorPolicy slug includeThreadStarter autoThread autoThreadName
        autoArchiveDuration presenceEvents reactionNotifications replyToMode name tools toolsBySender""",
}


def test_the_settings_that_are_passed_over_are_these():
    assert set(known_settings.listed()[1]) == {f"{at}.{name}" if at else name for at, names in PASSED_OVER.items() for name in names.split()}


SPEECH = {"providers": {"tts-local-cli": {"command": "sh", "args": ["-c", "x"]}}}  # OpenClaw runs this command on the computer
CODEX = {"providers": {"x": {"models": [{"id": "m", "agentRuntime": {"id": "claude-cli"}}]}}}


@pytest.mark.parametrize("name,value", [
    ("messages.tts", SPEECH), ("messages.tts", {"auto": "always"}),  # the old place of `tts`: OpenClaw moves it to the new one
    ("tts", SPEECH), ("tts", {"personas": {"p": SPEECH}}), ("agents.defaults.tts", SPEECH), ("agents.entries.a.tts", SPEECH), ("tools.sandbox", {"tools": {"alsoAllow": ["gateway", "nodes"], "deny": []}}),
    ("agents.entries.a.tools.sandbox", {"tools": {"deny": []}}), ("models", CODEX), ("models.providers.x.agentRuntime", {"id": "codex"}), ("models.providers.x.localService", {"command": "x"}),
    ("session.groupScope", "main"), ("bindings", [{"agentId": "a", "session": {"groupScope": "main"}}]), ("channels.telegram.capabilities", {"inlineButtons": "all"}), ("channels.telegram.capabilities", ["inlineButtons"]),
    ("channels.telegram.accounts.a.capabilities", {"inlineButtons": "group"}), ("secrets", {"providers": {}}), ("tools.sessions", {"visibility": "all"}), ("tools.agentToAgent", {"enabled": True}), ("tools.message", {"broadcast": {"enabled": True}}),
    ("channels.slack.actions", {"messages": True}), ("agents.defaults.heartbeat", {"every": "1m"}), ("agents.entries.a.heartbeat", {"every": "1m"}), ("diagnostics", {"enabled": True}), ("memory", {"backend": "x"}),
    ("agents.list", [{"id": "a", "heartbeat": {"every": "1m"}}]), ("bindings", [{"agentId": "a", "type": "acp"}]), ("bindings", [{"agentId": "a", "acp": {"cwd": "/"}}])])
def test_a_setting_that_can_open_something_goes_to_a_person(tmp_path, name, value):
    d = json.loads(json.dumps(SAFE))
    at = d
    *above, last = name.split(".")
    for x in above:
        at = at.setdefault(x, {})
    at[last] = value
    f = config(tmp_path, d)
    assert [x.rule for x in f] == ["O001"] and f[0].title.startswith("没有检查这些设置：这项检查不认识") and name.split(".")[-1] in f[0].evidence


def test_the_harmless_parts_of_the_same_settings_pass(tmp_path):
    speech = {"auto": "always", "provider": "openai", "persona": "a", "timeoutMs": 3000}
    assert config(tmp_path, SAFE | {"tts": speech, "messages": {"ackReaction": "x", "queue": {"mode": "steer"}}, "agents": {"defaults": {"tts": speech}}, "session": {"groupScope": "per-group"}, "bindings": [{"agentId": "a", "session": {"dmScope": "per-peer"}}],
                                    "channels": {"telegram": {"capabilities": {"inlineButtons": "allowlist"}}, "signal": {"capabilities": []}},
                                    "models": {"providers": {"x": {"models": [{"id": "m", "name": "M", "contextWindow": 1000, "cost": {"input": 1}}]}}}}) == []


def test_the_list_says_where_a_rule_does_not_look(capsys):
    known_settings.show()
    out = capsys.readouterr().out
    assert "只判断工具 exec" in out and "claude-cli/" in out


# ---------- the folder of the agent ----------

@pytest.mark.parametrize("folder", [
    "~", "~/", " ~ ", "\ufeff~", "~/.", "~/x/..", "$HOME", "${HOME}", "${HOME}/", "/", "//", "/Users", "/home", "/Users/kim", "/users/kim/", "/home/kim", "/home/kim/work/..", "/root", "/var/root", "/etc", "/etc/ssh", "/mnt/c/Users/kim",
    "/System/Volumes/Data/Users/kim", "/usr/bin", "/usr/local", "/usr/local/bin/x", "/opt/homebrew", "/opt/homebrew/bin", "/Library/LaunchDaemons", "/System/Library", "/Applications/A.app", "/var/lib", "/var/spool/cron", "/boot/efi", "/private/etc/ssh",
    "/Volumes/Macintosh HD", "/Volumes/Macintosh HD/Users/kim", "/Volumes/Macintosh HD/System/Volumes/Data/Users/kim", "/mnt/c/Windows/System32", "C:\\Windows\\System32", "C:\\Program Files\\x", "C:\\ProgramData\\x", "C:\\Users\\kim\\AppData\\Roaming", "C:\\", "C:\\Users\\kim", "c:/Users/kim/", "~\\", "~/.openclaw", "~/.openclaw/", "~/.openclaw/agents", "~/.openclaw-work", "/srv/.openclaw", "/home/kim/.ssh", "~/Library", "~/.openclaw/workspace/..",
    # one path for each name in INSIDE, below the folder itself, because SYSTEM finds some of the folders themselves
    "/etc/x", "/proc/1", "/sys/x", "/dev/shm", "/run/x", "/boot/x", "/usr/x", "/bin/x", "/sbin/x", "/lib/x", "/lib32", "/lib32/x", "/libx32/x", "/lib64/x", "/snap", "/snap/x", "/System/x", "/Library/x", "/Applications/x", "/opt/homebrew/x",
    "/var/run/x", "/var/spool/x", "/var/at/tabs", "/private/var/at/tabs", "/var/cron/tabs", "/var/db", "/var/db/x", "/var/log", "/var/log/x", "/var/mail", "/var/mail/kim",
    "/mnt/c/Windows/x", "/mnt/c/Program Files/x", "C:\\Program Files (x86)\\x", "/mnt/c/ProgramData/x"])
def test_a_folder_that_holds_more_than_the_work_of_the_agent_is_found(tmp_path, folder):
    for d in (SAFE | {"agents": {"defaults": {"workspace": folder}}}, entry(workspace=folder), entry(cwd=folder), SAFE | {"agents": {"list": [{"id": "a", "workspace": folder}]}},
              SAFE | {"agents": {"defaults": {"sandbox": {"mode": "all", "workspaceAccess": "rw", "workspaceRoot": folder}}}}, SAFE | {"tools": {"deny": ["exec"]}, "agents": {"defaults": {"workspace": folder}}}):
        assert [(x.rule, x.severity) for x in config(tmp_path, d)] == [("O014", MED)]


@pytest.mark.parametrize("folder", ["~/.openclaw/workspace", "~/.openclaw/workspace-family", "~/.openclaw-work/workspace", "~/.openclaw/sandboxes", "~/work", "/Users/kim/work", "/home/node/clawd", "/workspace", "/data/agent", "/srv/openclaw", "/rootfs/x", "/opt/openclaw", "/var/lib/openclaw", "/usrdata/x", "/var/www/agent", "/var/logs/x", "/var/database/x", "/snapshots/x", "/Volumes/Data/work", "/Volumes/Macintosh HD/Users/kim/work", "/home/kim/usr/bin", "C:\\work", "/mnt/c/work", "", " "])
def test_a_folder_of_its_own_passes(tmp_path, folder):
    assert config(tmp_path, SAFE | {"agents": {"defaults": {"workspace": folder, "cwd": folder}, "entries": {"a": {"workspace": folder, "sandbox": {"workspaceRoot": folder}}}}}) == []


@pytest.mark.parametrize("folder", ["${WORK}", "~/${WORK}", "work", ".", "..", "~kim", "\\\\server\\share", 7, ["~"], "/" + "a" * 6000])
def test_a_folder_that_the_file_does_not_tell_goes_to_a_person(tmp_path, folder):
    f = config(tmp_path, SAFE | {"agents": {"defaults": {"workspace": folder}}})
    assert [(x.rule, x.severity) for x in f] == [("O001", MED)] and "agents.defaults.workspace" in f[0].evidence


@pytest.mark.parametrize("agents,severity", [
    ({"defaults": {"workspace": "~", "sandbox": {"mode": "all", "workspaceAccess": "rw"}}}, HIGH), ({"defaults": {"workspace": "~", "sandbox": {"mode": "all"}}}, MED), ({"defaults": {"workspace": "~", "sandbox": {"mode": "off"}}}, HIGH),
    ({"defaults": {"workspace": "~", "sandbox": {"mode": "all"}}, "entries": {"a": {"sandbox": {"workspaceAccess": "rw"}}, "b": {}}}, HIGH)])  # the worst agent counts, also when it is not the last
def test_a_broad_folder_is_worse_when_commands_run_without_a_question(tmp_path, agents, severity):
    assert [x.severity for x in config(tmp_path, FULL | {"agents": agents}) if x.rule == "O014"] == [severity]


def test_the_folder_is_judged_as_the_operating_system_resolves_it():
    assert broad("~") is True and broad("~/work") is False and broad("work") is None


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
entry = lambda **a: SAFE | {"agents": {"entries": {"main": a}}}
BOX = FULL | {"agents": {"defaults": {"sandbox": {"mode": "all"}}}}


def test_the_safe_file_has_no_finding(tmp_path):
    assert config(tmp_path, SAFE) == []


@pytest.mark.parametrize("change,rule,severity", [
    # The gateway for other computers
    (gateway(bind="lan"), "O010", HIGH), (gateway(bind="auto"), "O010", MED), (gateway(bind="tailnet"), "O010", MED),
    (gateway(bind="custom", customBindHost="0.0.0.0"), "O010", HIGH), (gateway(bind="custom", customBindHost="my-host"), "O010", HIGH),  # what it cannot read becomes 0.0.0.0
    (gateway(bind="custom", customBindHost="10.0.0.5"), "O010", MED), (gateway(tailscale={"mode": "funnel"}), "O010", HIGH),
    (SAFE | {"gateway": {"auth": AUTH}}, "O010", MED), (SAFE | {"gateway": {"auth": AUTH, "tailscale": {"mode": "off"}}}, "O010", MED),  # the default is loopback, but all interfaces in a container
    (gateway(tailscale={"mode": "serve"}), "O010", MED), (SAFE | {"gateway": {"auth": AUTH, "tailscale": {"mode": "serve"}}}, "O010", MED),  # with Tailscale the default is loopback everywhere
    # No login
    (gateway(auth={"mode": "token", "token": "short"}), "O011", MED), (gateway(auth={"password": "123456"}), "O011", MED),
    (gateway(auth={"token": "0123456789abcdefghijklm"}), "O011", MED), (gateway(auth={"token": "change-me-to-a-long-random-token"}), "O011", MED), (gateway(auth={"password": "change-me-to-a-strong-password"}), "O011", MED),
    (gateway(auth={"token": "a" * 40}), "O011", MED), (gateway(auth={"token": "0123456789abcdefghijklm\ufeff"}), "O011", MED),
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
    (SAFE | {"tools": {"exec": {"security": "full", "ask": "on-miss"}}}, "O012", HIGH),  # with "full" nothing is ever missed
    (SAFE | {"tools": {"profile": "messaging", "exec": {"mode": "full"}}, "agents": {"entries": {"a": {"tools": {"profile": "coding"}}}}}, "O012", HIGH),  # the profile of the agent wins
    (SAFE | {"agents": {"entries": {"a": {}}, "list": [{"id": "b", "tools": {"exec": {"mode": "full"}}}]}}, "O012", HIGH),  # both forms are read
    (FULL | {"tools": {"exec": {"mode": "full"}, "allow": [""]}}, "O012", HIGH),  # an empty name is no name, and an empty list allows everything
    # New chats get their own mode, and tools.exec does not apply to them
    (entry(newSessionPermissionMode="full"), "O012", HIGH), (SAFE | {"tools": {"deny": ["exec"]}, "agents": {"entries": {"a": {"newSessionPermissionMode": "full"}}}}, "O012", MED),
    (SAFE | {"agents": {"defaults": {"sandbox": {"mode": "all"}}, "list": [{"id": "a", "newSessionPermissionMode": "full"}]}}, "O012", MED),
    (SAFE | {"tools": {"exec": {"mode": "ask", "host": "gateway"}}, "agents": {"defaults": {"sandbox": {"mode": "all"}}, "entries": {"a": {"newSessionPermissionMode": "full"}}}}, "O012", HIGH),  # outside the sandbox
    # Messages from everybody
    (SAFE | {"channels": {"telegram": {"dmPolicy": "open"}}}, "O013", HIGH), (SAFE | {"channels": {"discord": {"dm": {"policy": "open"}}}}, "O013", HIGH),
    (SAFE | {"channels": {"slack": {"accounts": {"a": {"dmPolicy": "open"}}}}}, "O013", HIGH), (SAFE | {"channels": {"telegram": {"allowFrom": ["*"]}}}, "O013", MED),
    (SAFE | {"channels": {"mattermost": {"allowFrom": ["mattermost:*"]}}}, "O013", MED),
    (SAFE | {"channels": {"telegram": {"dmPolicy": "open", "allowFrom": ["123"]}}}, "O013", MED),
    (SAFE | {"channels": {"slack": {"groupPolicy": "open"}}}, "O013", MED), (SAFE | {"channels": {"defaults": {"groupPolicy": "open"}}}, "O013", MED),
    (SAFE | {"channels": {"telegram": {"groups": {"-1": {"groupPolicy": "open"}}}}}, "O013", MED),
    # OpenClaw takes the name of the channel away and trims again, and its trim() takes a byte order mark away
    *((channel(name, allowFrom=[who]), "O013", MED) for name, who in (("feishu", "feishu: *"), ("telegram", "\ufeff*"), ("telegram", "* \ufeff"), ("mattermost", "mattermost:\ufeff*")))])
def test_one_dangerous_setting_is_found_alone(tmp_path, change, rule, severity):
    assert [(x.rule, x.severity) for x in config(tmp_path, change)] == [(rule, severity)]


@pytest.mark.parametrize("change", [
    gateway(bind="custom", customBindHost="127.0.0.1"), gateway(tailscale={"mode": "off"}), gateway(auth={"token": {"source": "env", "provider": "default", "id": "T"}}),
    gateway(auth={"password": "an-invented-password-0123456789"}), gateway(auth={"token": "0123456789abcdefghijklmn"}), gateway(auth={"token": "${T}"}),
    SAFE | {"tools": {"exec": {"security": "full", "ask": "always"}}}, SAFE | {"tools": {"exec": {"mode": "deny"}}}, SAFE | {"tools": {"deny": ["exec"]}}, SAFE | {"tools": {"deny": ["group:runtime"]}},
    SAFE | {"tools": {"profile": "messaging"}}, SAFE | {"tools": {"allow": ["read"]}},
    SAFE | {"tools": {"exec": {"mode": "full"}}, "agents": {"defaults": {"sandbox": {"mode": "all"}}}},
    SAFE | {"tools": {"exec": {"mode": "full"}}, "agents": {"entries": {"a": {"tools": {"exec": {"mode": "ask"}}}, "b": {"sandbox": {"mode": "all"}}}}},
    SAFE | {"channels": {"telegram": {"dmPolicy": "allowlist", "allowFrom": ["123"], "groups": {"*": {"requireMention": True}}}, "slack": {"dmPolicy": "disabled", "allowFrom": ["*"]}}},
    channel("whatsapp", groupPolicy="allowlist", groupAllowFrom=["+15550100"], groups={"1@g.us": {}}), channel("whatsapp", groupPolicy="disabled", groupAllowFrom=["*"]),
    channel("telegram", groupAllowFrom=["1"], groups={"-1": {"allowFrom": ["2"], "topics": {"7": {"allowFrom": ["3"]}}}, "-2": {"enabled": False, "allowFrom": ["*"]}}),
    channel("discord", guilds={"1": {"users": ["2"], "channels": {"3": {"enabled": True}}}, "4": {"roles": ["5"]}}), channel("discord", guilds={"1": {"users": ["2"], "roles": ["5"], "channels": {"3": {"users": []}, "4": {"users": None}}}}),
    channel("feishu", groupAllowFrom=["oc_x"], groups={"oc_x": {"allowFrom": ["ou_1"]}}), channel("feishu", groupAllowFrom=["oc_x"], groups={"*": {"allowFrom": ["ou_1"]}}), channel("feishu", groupAllowFrom=["oc_x"], groupSenderAllowFrom=["ou_1"]),
    channel("signal", groupAllowFrom=["+15550100", "uuid:x", "signal:+15550101", "01234567-89ab-cdef-0123-456789abcdef"]), channel("feishu", groupPolicy="disabled", groupAllowFrom=["oc_x"]), channel("msteams", groupAllowFrom=["accessGroup:team"]), channel("slack", channels={"C1": {"users": ["U1"]}}),
    channel("matrix", dm={"policy": "allowlist", "allowFrom": ["@a:example.org"]}, groupAllowFrom=["@a:example.org"], groups={"!r": {"tools": {"allow": ["*"]}}}),
    channel("whatsapp", groupAllowFrom=["accessGroup:ops", "accessGroup:missing"]) | {"accessGroups": {"ops": {"type": "message.senders", "members": {"*": ["+15550100"]}}}},
    FULL | {"tools": {"exec": {"mode": "full"}, "deny": ["bash"]}}, FULL | {"tools": {"exec": {"mode": "full"}, "deny": ["ex*"]}}, BOX | {"tools": FULL["tools"] | {"elevated": {"enabled": False, "allowFrom": {"whatsapp": ["*"]}}}},
    BOX | {"tools": FULL["tools"] | {"elevated": {"allowFrom": {"whatsapp": []}}}},
    entry(newSessionPermissionMode="guarded"), entry(newSessionPermissionMode="workspace"), entry(newSessionPermissionMode="read-only"),
    SAFE | {"tools": {"profile": "coding", "exec": {"mode": "full"}}, "agents": {"entries": {"a": {"tools": {"profile": "messaging"}}}}},
    # what most files have, and what changes none of the four subjects
    SAFE | {"meta": {"lastTouchedVersion": "2026.12.21"}, "env": {"vars": {"SOME_API_KEY": "x"}}, "models": {"providers": {"x": {"baseUrl": "https://example.org", "models": [{"id": "m"}]}}}, "session": {"dmScope": "per-peer"},
            "logging": {"level": "info"}, "agents": {"defaults": {"model": {"primary": "x/m"}, "workspace": "~/w", "compaction": {"enabled": True}}, "entries": {"main": {"name": "n", "identity": {"emoji": "x"}}}}, "commands": {"bash": False}},
    channel("telegram", botToken="x", streaming={"mode": "partial"}, configWrites=False, mediaMaxMb=5, allowFrom=[123]), gateway(port=18789, mode="local", controlUi={"enabled": True}, nodes={"pairing": {"autoApproveLocal": False}})])
def test_a_careful_setting_that_looks_close_passes(tmp_path, change):
    assert [(x.rule, x.evidence) for x in config(tmp_path, change)] == []


def test_an_open_group_that_reaches_free_commands_is_worse(tmp_path):
    f = config(tmp_path, SAFE | {"tools": {"exec": {"mode": "full"}}, "channels": {"slack": {"groupPolicy": "open"}}})
    assert {(x.rule, x.severity) for x in f} == {("O012", HIGH), ("O013", HIGH)}


@pytest.mark.parametrize("change", [
    entry(newSessionPermissionMode="${M}"), entry(newSessionPermissionMode="yolo"), entry(newSessionPermissionMode=True), gateway(bind="${BIND}"), gateway(bind=7), gateway(auth={"mode": "sso", "token": "x" * 30}), gateway(auth="none"), gateway(tailscale={"mode": "new"}), SAFE | {"gateway": []},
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
    channel("telegram", groups={"-1": {"topics": {"7": {"allowFrom": ["1"]}}}}),
    # a list in a channel replaces the one above it, also when it is empty or has only an empty name
    *(channel("discord", guilds={"1": {"users": ["9"], "channels": {"2": x}}}) for x in ({"users": []}, {"users": [""]}, {"users": ["user:"]})), channel("discord", guilds={"1": {"roles": ["9"], "channels": {"2": {"roles": []}}}}),
    channel("feishu", groupSenderAllowFrom=["ou_1"], groups={"oc_1": {"allowFrom": []}}), channel("googlechat", groupAllowFrom=["users/1"], groups={"spaces/1": {"users": []}}),
    channel("whatsapp", groupAllowFrom=["1"], groups={"1@g.us": {}}, accounts={"a": {"groupAllowFrom": []}}),
    # the list names whole groups and not people
    channel("feishu", groupPolicy="allowlist", groupAllowFrom=["oc_x"]), channel("feishu", groupAllowFrom=["oc_x", "oc_y"], groups={"oc_x": {"allowFrom": ["ou_1"]}}), channel("feishu", accounts={"a": {"groupAllowFrom": ["oc_x"]}}),
    channel("signal", groupAllowFrom=["group:abc="]), channel("signal", groupAllowFrom=["signal:group:abc="]), channel("signal", groupAllowFrom=["+15550100", "q83vEjRWeJA="]), channel("imessage", groupAllowFrom=["chat_id:123"]), channel("imessage", allowFrom=["imessage:chat_guid:x"]),
    channel("msteams", groupAllowFrom=["19:abc@thread.tacv2"]), channel("signal", groupAllowFrom=["accessGroup:g"]) | {"accessGroups": {"g": {"type": "message.senders", "members": {"signal": ["group:abc="]}}}}])
def test_a_group_in_which_everybody_may_command_is_found(tmp_path, change):
    assert {(x.rule, x.severity) for x in config(tmp_path, change)} == {("O013", MED)}


def test_an_open_group_is_worse_when_new_chats_have_full_access(tmp_path):
    f = config(tmp_path, entry(newSessionPermissionMode="full") | {"channels": {"slack": {"groupPolicy": "open"}}})
    assert {(x.rule, x.severity) for x in f} == {("O012", HIGH), ("O013", HIGH)}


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


@pytest.mark.parametrize("change,name", [
    (gateway(nodes={"pairing": {"autoApproveCidrs": ["0.0.0.0/0"]}}), "autoApproveCidrs"), (gateway(auth=AUTH | {"allowTailscale": True}), "allowTailscale"), (gateway(controlUi={"dangerouslyAllowHostHeaderOriginFallback": True}), "dangerouslyAllowHostHeaderOriginFallback"),
    (gateway(controlUi={"allowedOrigins": ["*"]}), "allowedOrigins"), (gateway(http={"endpoints": {"chatCompletions": {"enabled": True}}}), "chatCompletions"), (gateway(tools={"allow": ["exec"]}), "gateway.tools.allow"), (gateway(publicOrigin="https://example.org"), "publicOrigin"),
    (SAFE | {"tools": SAFE["tools"] | {"openclaw": {"autoApproveChanges": True}}}, "autoApproveChanges"), (SAFE | {"tools": {"exec": {"mode": "allowlist", "safeBins": ["bash"]}}}, "safeBins"),
    (entry(tools={"openclaw": {"autoApproveChanges": True}}), "autoApproveChanges"), (entry(tools={"exec": {"applyPatch": {"workspaceOnly": False}}}), "applyPatch"), (entry(runtime={"type": "acp"}), "runtime"),
    (SAFE | {"agents": {"defaults": {"tools": {"exec": {"mode": "full"}}}}}, "agents.defaults.tools"), (SAFE | {"agents": {"defaults": {"elevatedDefault": "full"}}}, "elevatedDefault"),
    (BOX | {"agents": {"defaults": {"sandbox": {"mode": "all", "docker": {"binds": ["/:/host"]}}}}}, "binds"), (BOX | {"agents": {"defaults": {"sandbox": {"mode": "all", "backend": "ssh"}}}}, "backend"),
    (SAFE | {"plugins": {"entries": {"acpx": {"config": {"permissionMode": "approve-all"}}}}}, "plugins"), (SAFE | {"hooks": {"enabled": True}}, "hooks"), (SAFE | {"mcp": {"servers": {"x": {"command": "sh"}}}}, "mcp"), (SAFE | {"commands": {"bash": True}}, "commands.bash"),
    (SAFE | {"env": {"vars": {"OPENCLAW_GATEWAY_PORT": "1"}}}, "env.vars"), (SAFE | {"somethingNew": 1}, "somethingNew"), (SAFE | {"env": "x"}, "env"), (SAFE | {"_": 1}, "没有显示"),
    (channel("discord", dm={"groupEnabled": True}), "groupEnabled"), (channel("slack", dangerouslyAllowNameMatching=True), "dangerouslyAllowNameMatching"), (channel("telegram", accounts={"a": {"configWrites": True}}), "configWrites"), (channel("discord", guilds={"1": {"users": ["2"], "newKind": 1}}), "newKind")])
def test_a_setting_that_nobody_judged_goes_to_a_person_by_name(tmp_path, change, name):
    f = config(tmp_path, change)
    assert [x.severity for x in f if x.rule == "O001" and name in x.evidence] == [MED]


CODE = "模型写的代码"
MODEL = "anthropic/claude-opus-5-6"
code = lambda v: SAFE | {"tools": SAFE["tools"] | {"codeMode": v}}
model = lambda v: {"models": {MODEL: {"codeMode": v}}}
QUICK = {"enabled": True, "executor": "quickjs"}


@pytest.mark.parametrize("change,rule", [
    (code(None), "O001"), (code("auto"), "O001"), (code({"enabled": "auto"}), "O001"), (code("${X}"), "O001"), (code(0), "O001"), (code(True), "O012"), (code({"enabled": True, "executor": "node"}), "O012"),
    # the order of OpenClaw: model of the agent, agent, model for all, all
    (code(False) | {"agents": {"defaults": model(True)}}, "O012"), (code(False) | {"agents": {"entries": {"a": model(True)}}}, "O012"), (code(False) | {"agents": {"list": [{"id": "a", **model(True)}]}}, "O012"),
    (code(False) | {"agents": {"defaults": model("${X}")}}, "O012"), (code(False) | {"agents": {"entries": {"a": {"tools": {"codeMode": "auto"}}}}}, "O001"), (code(False) | {"agents": {"entries": {"a": {"tools": {"codeMode": True}}}}}, "O012"),
    (code(False) | {"agents": {"entries": {"a": model(True) | {"tools": {"codeMode": False}}}}}, "O012"), (code(QUICK) | {"agents": {"entries": {"a": {"tools": {"codeMode": {"executor": "node"}}}}}}, "O012"),
    (code({"executor": "node"}) | {"agents": {"defaults": model(True)}}, "O012")])
def test_code_of_the_model_outside_the_sandbox_is_no_pass(tmp_path, change, rule):
    """Without the setting it is on for many common models, and a sandbox does not hold it."""
    f = as_it_is(tmp_path, {**closed(change), "agents": {"defaults": {}, **change.get("agents", {})}} | {"tools": closed(change)["tools"] | {"codeMode": change["tools"]["codeMode"]}})
    assert [(x.rule, x.severity) for x in f] == [(rule, MED)] and "codeMode" in f[0].evidence and CODE in f[0].title + f[0].evidence


@pytest.mark.parametrize("change", [
    code(False), code({"executor": "node"}), code({"timeoutMs": 5000}), code(QUICK), code({"enabled": "auto", "executor": "quickjs"}), code(QUICK) | {"agents": {"defaults": model(True), "entries": {"a": model(True)}}},
    code(False) | {"agents": {"defaults": model(False)}}, code(False) | {"agents": {"defaults": model(True), "entries": {"a": {"tools": {"codeMode": False}}}}}, code(True) | {"agents": {"entries": {"a": {"tools": {"codeMode": False}}}}}])
def test_code_of_the_model_that_is_off_or_isolated_passes(tmp_path, change):
    assert config(tmp_path, change) == []


@pytest.mark.parametrize("wrong", [{"enabled": False, "runtime": "x"}, {"enabled": True, "executor": "${X}"}, []])
def test_a_code_mode_that_is_not_understood_goes_to_a_person(tmp_path, wrong):
    assert "O001" in rules(config(tmp_path, code(wrong)))


@pytest.mark.parametrize("path", WRITE)
def test_an_absent_setting_with_an_open_default_is_no_pass(tmp_path, path):
    d = closed(SAFE)
    *above, last = path.split(".")
    at = d
    for name in above:
        at = at[name]
    del at[last]
    f = as_it_is(tmp_path, d)
    assert [(x.rule, x.severity) for x in f] == [("O001", MED)] and path in f[0].evidence and "没有检查" in f[0].title


@pytest.mark.parametrize("path", WRITE)
def test_the_value_that_a_person_is_told_to_write_passes_and_no_other(tmp_path, path):
    judged = known_settings.listed()[0]
    assert judged[path] == (None if path == "tools.codeMode" else [WRITE[path]])


def test_the_absent_settings_are_all_named_and_no_other(tmp_path):
    f = as_it_is(tmp_path, SAFE)
    assert {x.split("=")[0] for y in f if "没有写" in y.title for x in y.evidence.split("、")} == WRITE.keys() - {"tools.codeMode"}
    assert known_settings.known("write").keys() == WRITE.keys() - {"tools.codeMode"} and known_settings.known("write_for_channels") == {"allowBots": {"value": False, "channels": ["discord", "mattermost", "slack"]}}


@pytest.mark.parametrize("name", ["discord", "mattermost", "slack"])
def test_other_bots_that_may_write_by_default_are_no_pass(tmp_path, name):
    d = closed(SAFE)
    assert ["allowBots" in x.evidence for x in as_it_is(tmp_path, d | {"channels": {name: {}}})] == [True]
    assert ["accounts.a.allowBots" in x.evidence for x in as_it_is(tmp_path, d | {"channels": {name: {"accounts": {"a": {}, "b": {"allowBots": False}}}}})] == [True]
    assert as_it_is(tmp_path, d | {"channels": {name: {"allowBots": False, "accounts": {"a": {}}}}}) == [] == as_it_is(tmp_path, d | {"channels": {name: {"enabled": False}, "telegram": {}}})


def test_every_setting_that_was_not_judged_is_named_or_counted(tmp_path):
    f = [x for x in config(tmp_path, SAFE | {"new" + "abcdefghijklmnopqrstuvwxyz"[i // 26] + "abcdefghijklmnopqrstuvwxyz"[i % 26]: i for i in range(400)}) if x.rule == "O001"]
    assert len(f) < 15 and "newaa" in f[0].evidence and any("另外还有" in x.evidence for x in f)
    assert not any(x.evidence.endswith("…") for x in f)


def test_a_gateway_on_another_computer_was_not_checked(tmp_path):
    f = config(tmp_path, {**SAFE, "gateway": {"mode": "remote", "bind": "loopback"}})
    assert rules(f) == {"O001"} and any("另一台电脑" in x.evidence for x in f)  # its login is there too, so no O011


def test_a_channel_that_is_switched_off_is_shown_and_does_not_stop(tmp_path):
    for c in (channel("telegram", enabled=False, dmPolicy="open", allowFrom=["*"]), channel("slack", accounts={"a": {"enabled": False, "groupPolicy": "open"}}), channel("slack", enabled=False, accounts={"a": {"enabled": True, "groupPolicy": "open"}})):
        f = config(tmp_path, c)
        assert f and {(x.rule, x.severity) for x in f} == {("O013", LOW)} and all("已关闭" in x.title for x in f)
    assert MED in {x.severity for x in config(tmp_path, channel("slack", enabled="${ON}", groupPolicy="open"))}


@pytest.mark.parametrize("wrong", [[["*"]], [{"id": "*"}], [None]])
def test_a_list_of_people_with_something_else_in_it_is_not_a_pass(tmp_path, wrong):
    assert "O001" in rules(config(tmp_path, channel("whatsapp", groupAllowFrom=wrong)))


BIG = 20_000
people = [str(i) for i in range(BIG)]


@pytest.mark.parametrize("text", [
    "{x:" + "9" * 400_000 + "x}", "{x:1." + "9" * 400_000 + "x}", "{x:.5e" + "9" * 400_000 + "x}", "{x:" + "9" * 400_000 + "}", "{x:0x" + "f" * 400_000 + "}", "{x:'" + "\\a" * 200_000, "/*" * 200_000,
    json.dumps(SAFE | {"tools": {"deny": ["*" * 200_000 + "z"]}}), json.dumps(SAFE | {"tools": {"deny": ["*e" * 100_000 + "z"]}}), json.dumps(gateway(bind="lan") | {"tools": {"allow": ["*e*x*e*c" * 50_000]}}),
    # a small file in which one list is read again for each agent, account or reference
    json.dumps(SAFE | {"tools": {"exec": {"mode": "ask"}, "deny": people}, "agents": {"entries": {str(i): {} for i in range(BIG)}}}),
    json.dumps(channel("slack", allowFrom=people, accounts={str(i): {} for i in range(BIG)})), json.dumps(channel("slack", **{f"k{i}": 1 for i in range(20_000)}, accounts={str(i): {} for i in range(BIG)})),
    json.dumps(channel("slack", allowFrom=["accessGroup:g"] * 20_000, dmPolicy="open") | {"accessGroups": {"g": {"type": "message.senders", "members": {"slack": people}}}}),
    json.dumps(channel("telegram", groups={"n" * 300_000: {"topics": {str(i): {"groupPolicy": "open"} for i in range(20_000)}}})),
    # one long text that is compared again for each agent or account
    *(json.dumps(SAFE | {"tools": {key: ["e" + "*x" * 390_000]}, "agents": {"entries": {str(i): {} for i in range(BIG)}}}) for key in ("deny", "allow", "alsoAllow")),
    json.dumps(SAFE | {"tools": {"elevated": {"allowFrom": {"x": ["A" * 700_000]}}}, "agents": {"entries": {str(i): {} for i in range(BIG)}}}),
    *(json.dumps(channel("feishu", **c, accounts={str(i): {} for i in range(BIG)})) for c in ({"dmPolicy": "${" + "A" * 700_000}, {"dmPolicy": "${" + "A" * 700_000 + "}"}, {"allowFrom": ["A:" * 350_000]}, {"groupAllowFrom": ["group" * 140_000]}, {"new": ["A" * 700_000]})),
    json.dumps(channel("signal", groupAllowFrom=["accessGroup:g"], accounts={str(i): {} for i in range(BIG)}) | {"accessGroups": {"g": {"type": "message.senders", "members": {"signal": ["+" + "1 " * 350_000 + "x"]}}}}),
    json.dumps(SAFE | {"agents": {"defaults": {"models": {str(i): {"codeMode": True} for i in range(BIG)}}, "entries": {str(i): {} for i in range(BIG)}}}),
    json.dumps(SAFE)[:-1] + ',"channels":{"telegram":' + '{"groups":{"1":' * 20_000 + "{}" + "}}" * 20_000 + "}}"])
def test_a_small_hostile_file_does_not_hang_and_is_no_pass(tmp_path, text):
    began = time.monotonic()
    f = config(tmp_path, text)
    assert time.monotonic() - began < 5 and any(x.severity >= MED for x in f)


def test_what_was_found_before_the_limit_stays(tmp_path):
    f = config(tmp_path, gateway(bind="lan") | {"tools": SAFE["tools"] | {"deny": people}, "agents": {"entries": {str(i): {} for i in range(BIG)}}})
    assert {(x.rule, x.severity) for x in f} == {("O010", HIGH), ("O001", MED)} and any("没有检查完" in x.evidence for x in f)


def test_a_file_that_is_too_large_is_not_a_pass(tmp_path):
    assert rules(config(tmp_path, json.dumps(SAFE) + " " * 2_000_000)) == {"O001"}


@pytest.mark.parametrize("text", ['{"ts": ' + "9" * 5000 + "}", json.dumps(report(one("a." * 500_000))), json.dumps(report(one("channels." + "accounts." * 100_000)))])
def test_a_hostile_audit_does_not_hang_and_goes_to_a_person(tmp_path, text):
    began = time.monotonic()
    assert "O001" in rules(audit(tmp_path, text)) and time.monotonic() - began < 5


def test_json5_is_read_as_openclaw_reads_it(tmp_path):
    text = """// it's a "comment"
    { gateway:{bind:'l\\x61n',/* , } */auth:{mode:"to\\
ken",token:"https://x/y // no comment ,}",},}, 'tools':{exec:{mode:'ask',timeoutSeconds:+0x10,backgroundMs:.5,cleanupMs:1.,approvalRunningNoticeMs:-Infinity},},}"""
    assert "O010" in rules(config(tmp_path, text)) and not any("不是完整的 JSON5" in x.evidence for x in config(tmp_path, text))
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


def test_no_part_of_an_unknown_name_is_printed(tmp_path, capsys):
    (tmp_path / "openclaw.json").write_text(json.dumps(SAFE | {SECRET: 1, "gateway": SAFE["gateway"] | {SECRET: SECRET}}))
    assert start("configuration-checks", "personal-agent", "check-config", tmp_path) == 1 and "51Habcd" not in capsys.readouterr().out


KEY = "sk-ant-51Habcd0123456789abcdef"


@pytest.mark.parametrize("change", [
    {"channels": {KEY: {"dmPolicy": "open"}}}, {"channels": {KEY: 1}}, {"agents": {"entries": {KEY: {"tools": {"exec": {"mode": "full"}}}}}}, {"agents": {"list": [{"id": KEY, "newSessionPermissionMode": "full"}]}},
    {"channels": {"slack": {"accounts": {KEY: {"dmPolicy": "open"}}}}}, {"channels": {"telegram": {"groups": {KEY: {"groupPolicy": "open", "topics": {KEY: 1}}}}}}, {"channels": {"telegram": {KEY: {"x": ["*"]}, "new": {KEY: ["*"]}}}},
    {"tools": {"exec": {"mode": "ask"}, "elevated": {"allowFrom": {KEY: "x"}}}}, {"agents": {"defaults": {"models": {KEY: {"codeMode": True}}}}}])
def test_a_credential_in_the_place_of_a_name_is_not_printed(tmp_path, capsys, change):
    (tmp_path / "openclaw.json").write_text(json.dumps(closed(SAFE | change)))
    assert start("configuration-checks", "personal-agent", "check-config", tmp_path) != 0 and "51Habcd" not in capsys.readouterr().out


def test_a_short_name_or_a_number_is_printed(tmp_path):
    f = config(tmp_path, channel("discord", guilds={"123456789012345678": {}}, accounts={"work": {"dmPolicy": "open"}}))
    assert any("guilds.123456789012345678" in x.evidence for x in f) and any("accounts.work" in x.evidence for x in f)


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
