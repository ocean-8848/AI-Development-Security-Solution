"""K31 who may send a message to a personal agent of the OpenClaw kind, because a message becomes an instruction. It reads the part `channels` of the configuration for personal_agent.py.

https://docs.openclaw.ai/channels/pairing#dm-policies, https://docs.openclaw.ai/channels/groups and the page of each channel, read on 2026-12-27 at commit 174055317bf9."""
from __future__ import annotations

from inspection_runtime.finding_output import HIGH, LOW, MED

# The pages of these channels use the words below, with "pairing" and "allowlist" as the defaults. Others differ: Twitch without a list lets everybody write, and so does QQ Bot.
KNOWN = {"buzz", "discord", "feishu", "googlechat", "imessage", "irc", "line", "matrix", "mattermost", "msteams", "nextcloud-talk", "nostr", "signal", "slack", "sms", "telegram", "whatsapp", "zalo", "zalouser"}
ALLOW_FROM_IS_FOR_GROUPS_TOO = {"imessage", "msteams", "nextcloud-talk", "signal", "telegram", "whatsapp", "zalo"}  # when groupAllowFrom is not there
LISTS = ("groupAllowFrom", "groupSenderAllowFrom", "users", "roles")
ROOMS = ("groups", "rooms", "guilds", "teams", "channels", "topics")
DM, GROUP = ("pairing", "allowlist", "open", "disabled"), ("open", "allowlist", "disabled")
NOT_SENDERS = {"tools", "toolsBySender", "mediaAllowFrom"}  # what somebody may do who is already let in


def _elsewhere(s, v: object, where: str) -> None:
    """A place that this module does not know, and that seems to let everybody in."""
    s.step()
    if isinstance(v, (dict, list)):
        s.step(len(v))
        for name, x in v.items() if isinstance(v, dict) else enumerate(v, 1):
            if name in ("dmPolicy", "groupPolicy") and x not in DM[:2] + DM[3:] or isinstance(x, list) and any(map(s.wildcard, x)):
                s.unread(f"{where}.{name} 可能对所有人开放，这里不认识它的位置", "这个设置")
            elif name not in NOT_SENDERS:
                _elsewhere(s, x, f"{where}.{str(name)[:60]}")


def _direct(s, c: dict, where: str, free: bool, add) -> bool:
    """Private messages. True when a finding already says that `allowFrom` has a wildcard."""
    dm = s.part(c, "dm", where)
    policy = s.choice(c, "dmPolicy", DM, None, where) or s.choice(dm, "policy", DM, "pairing", where + "dm.")
    lists = [s.senders(c.get("allowFrom"), where + "allowFrom"), s.senders(dm.get("allowFrom"), where + "dm.allowFrom")]
    listed, everyone = any(x[0] for x in lists), any(x[1] for x in lists)
    if policy == "open":  # with a list that has no "*", the list decides who may write
        add("O013", MED if listed and not everyone else HIGH, "任何人都能给 Agent 发私信，消息会成为指令" if everyone or not listed else "私信设为开放，只由名单限制，要由人确认", f"{where}dmPolicy=open。改为 pairing 或 allowlist", "CLD-17")
    elif everyone and policy != "disabled":
        add("O013", HIGH if free else MED, "允许发私信的名单中有通配符，要确认是否任何人都能发", f"{where}allowFrom 有 *。只写自己的编号", "CLD-17")
    return everyone and policy != "disabled"


def _groups(s, name: str, c: dict, where: str, policy: str, limited: bool, told: bool, room: bool, free: bool, add) -> None:
    """One level: the channel, a group, or a topic in it. `limited`: a level above names the people who may write."""
    s.step(1 + len(c))
    own = s.choice(c, "groupPolicy", GROUP, None, where)
    if own == "open":
        add("O013", HIGH if free else MED, "群里的任何人都能指挥 Agent" + ("，它还能直接运行命令" if free else ""), f"{where}groupPolicy=open。改为 allowlist", "CLD-17")
    policy = "disabled" if c.get("enabled") is False else own or policy
    direct = room or name in ALLOW_FROM_IS_FOR_GROUPS_TOO and c.get("groupAllowFrom") is None
    for key in (*LISTS, *(["allowFrom"] if direct else [])):
        listed, everyone = s.senders(c.get(key), where + key)
        limited |= listed and not (name == "feishu" and key == "groupAllowFrom")  # there it names groups and not people
        if everyone and policy != "disabled" and not (told and key == "allowFrom" and not room):
            add("O013", HIGH if free else MED, "群的名单中有通配符，群里的任何人都能指挥 Agent" + ("，它还能直接运行命令" if free else ""), f"{where}{key} 有 *。只写可信的人的编号", "CLD-17")
    seen = {*ROOMS, *LISTS, "allowFrom", "groupPolicy", *([] if room else ["dmPolicy", "dm"])}
    _elsewhere(s, {k: v for k, v in c.items() if k not in seen}, where[:-1])
    if not room:
        _elsewhere(s, {k: v for k, v in s.part(c, "dm", where).items() if k != "allowFrom"}, where + "dm")
    inside = [(f"{where}{k}.{str(i)[:60]}", x) for k in ROOMS for i, x in s.part(c, k, where).items()]
    for at, x in inside:
        if x is None or isinstance(x, dict):
            _groups(s, name, x or {}, at + ".", policy, limited, told, True, free, add)
        else:
            s.unread(f"{at} 下面不是设置", "这个群")
    if room and (not inside or "topics" in c) and not limited and policy == "allowlist":  # Discord and Zalo Personal then let every member write. Others let nobody. With `topics` the group itself is open too
        add("O013", MED, "允许的群没有写成员名单，群里的人可能都能指挥 Agent", f"{where[:-1]}：没有找到限制发信人的名单", "CLD-17")


def channels(s, d: dict, free: bool, add) -> None:
    for name, c in s.part(d, "channels").items():
        where = f"channels.{name[:60]}."
        if name in ("$include", "modelByChannel"):  # the first is reported for the whole file, the second only chooses models
            continue
        if not isinstance(c, dict):
            s.unread(f"{where[:-1]} 下面不是设置", "这个通道")
            continue
        if name not in KNOWN | {"defaults"}:
            s.unread(f"{where[:-1]}：不知道这个通道默认允许谁发消息", "这个通道")
        accounts = s.part(c, "accounts", where)
        base = {k: v for k, v in c.items() if k != "accounts"}
        for at, x in ((where, {}), *((f"{where}accounts.{str(a)[:60]}.", x) for a, x in accounts.items())):
            if not isinstance(x, dict):
                s.unread(f"{at[:-1]} 下面不是设置", "这个账号")
                continue
            s.step(1 + len(base))
            off = c.get("enabled") is False or x.get("enabled") is False
            say = (lambda rule, _severity, title, evidence, control: add(rule, LOW, f"{title}（这个通道已关闭，打开前要改）", evidence, control)) if off else add
            x = base | x | ({"enabled": False} if off else {})  # an account takes over what it does not set itself
            told = name != "defaults" and _direct(s, x, at, free, say)
            _groups(s, name, x, at, "allowlist", False, told, False, free, say)
