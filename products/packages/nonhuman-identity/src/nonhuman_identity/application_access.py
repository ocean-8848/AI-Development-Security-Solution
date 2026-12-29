"""K12 What an outside application may do with the grants it has, and whether it looks like an AI application. Used by application_grants.py.

The scopes are in the documentation of Google (Gmail and Drive API, "Choose scopes") and Microsoft (Graph permissions reference). A scope that no line here knows
is `other`: a person looks, it never counts as harmless."""
from __future__ import annotations

import re
import unicodedata

ACCESS = {"everyone": "对全体员工生效", "admin": "目录与管理", "mail-read": "读邮件", "mail-send": "发邮件", "mail-settings": "改邮箱设置", "files-read": "读文件", "chat": "聊天",
          "calendar": "日历", "contacts": "通讯录", "files-limited": "选定的文件或元数据", "other": "不认识的权限"}
HIGH = {"everyone", "admin", "mail-read", "mail-send", "mail-settings", "files-read", "chat"}
_GOOGLE = {
    "": r"openid|email|profile|userinfo\.(email|profile)",
    "mail-read": r"https://mail\.google\.com/?|gmail\.(readonly|modify|metadata|addons\.current\.message\..+)",
    "mail-send": r"https://mail\.google\.com/?|gmail\.(send|compose|modify|addons\.current\.action\.compose)",  # `modify` may send too
    "mail-settings": r"gmail\.(settings\..+|insert|labels)",
    "files-read": r"(drive|documents|spreadsheets|presentations)(\.readonly)?|drive\.meet\.readonly",
    "files-limited": r"drive\.(file|appdata|appfolder|install|apps\.readonly|(metadata|activity)(\.readonly)?)",
    "calendar": r"calendar(\..+)?", "contacts": r"contacts(\..+)?|directory\.readonly", "chat": r"chat\..+", "admin": r"admin\..+|cloud-platform(\..+)?"}
_ENTRA = {
    "": r"openid|profile|email|offline_access|User\.Read",
    "mail-read": r"Mail(-Advanced)?\.Read.*|Mailbox(Item|Folder)\..+|(IMAP|POP|EWS)\..+|full_access_as_(app|user)",
    "mail-send": r"(Mail|SMTP)\.Send.*|EWS\..+|full_access_as_(app|user)",
    "mail-settings": r"Mailbox(Settings|ConfigItem)\..+",
    "files-limited": r"(Files|Sites)\.(.+\.)?(Selected|AppFolder)",
    "files-read": r"(Files|Sites|Notes)\.(?!(.+\.)?(Selected|AppFolder)$).+",
    "calendar": r"Calendars\..+", "contacts": r"(Contacts|People)\..+|User\.Read(Basic)?\.All", "chat": r"(Chat|ChatMessage|ChannelMessage)\..+",
    "admin": r"(Directory|RoleManagement|AppRoleAssignment|DelegatedPermissionGrant|Application|Group|GroupMember|Policy|DeviceManagement\w*)\..+|User\.ReadWrite\.All"}
_TABLE = {p: {k: re.compile(v, re.I) for k, v in t.items()} for p, t in (("google", _GOOGLE), ("entra", _ENTRA))}

# Only numbers that the vendor publishes itself, opened in 2026-12. Google client ids: no vendor page with one was found, so there a name is all there is.
KNOWN = {
    ("entra", "08ad6f98-a4f8-4635-bb8d-f1a3044760f0"): "M365 MCP Client for Claude",  # support.claude.com/en/articles/12542951
    ("entra", "07c030f6-5743-41b7-ba00-0a6e85f37c17"): "M365 MCP Server for Claude",  # the same page
    ("entra", "9e8e8f66-e7c1-4682-a6dc-1b0d1534a132"): "ChatGPT iOS Intune",  # help.openai.com/en/articles/20001232
}
# Words in the name of an application or its publisher. The application writes its name itself: a guess, in both directions
_WORDS = re.compile(r"(?<![a-z0-9])(chat ?gpt|open ?ai|gpt|claude|anthropic|gemini|copilot|perplexity|deepseek|kimi|grok|mistral|cursor|fireflies|otter|notetaker|llm|ai)(?![a-z])|豆包|通义|文心|人工智能|智能助手")


def access(provider: str, scope: str) -> set[str]:
    """The kinds of ACCESS that one scope gives. Empty: only who the person is."""
    s = scope.removeprefix("https://www.googleapis.com/auth/") if provider == "google" else scope
    return {k for k, r in _TABLE[provider].items() if r.fullmatch(s)} - {""} if any(r.fullmatch(s) for r in _TABLE[provider].values()) else {"other"}


def recognise(provider: str, client: str, name: str, publisher: str) -> str:
    """"id": the vendor publishes this number. "guess": only the name says so. "": does not look like one, which is no proof that it is none."""
    if (provider, client.lower()) in KNOWN:
        return "id"
    plain = "".join(c for c in unicodedata.normalize("NFKC", f"{name} | {publisher}") if unicodedata.category(c) != "Cf").casefold()
    return "guess" if _WORDS.search(plain) else ""
