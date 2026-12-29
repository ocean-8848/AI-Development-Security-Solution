"""K07 the approval rules: who may approve which risk level, and where notices go. Read from a file here; those in force are in the state of call_gateway.py."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from human_approval import reviewers
from inspection_runtime import config_files
from security_policies.trust_risk_matrix import MATRIX

KINDS = ("generic", "feishu", "dingtalk", "wecom", "slack")
SIGNED = ("generic", "feishu", "dingtalk")  # WeCom and Slack robots know no signature: their address is the secret


class ConfigError(ValueError):
    pass


@dataclass
class Config:
    rules: dict           # goes into the shared state, see State.set_rules()
    notify: list[dict]
    passphrase: bool = True

    @property
    def url(self) -> str:
        return self.rules["url"]


def _whole(v, what: str) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or v < 1:
        raise ConfigError(f"{what} 必须是正整数")
    return v


def _known(raw, keys: set, what: str) -> dict:
    if not isinstance(raw, dict):
        raise ConfigError(f"{what} 的格式不对")
    if unknown := set(map(str, raw)) - keys:
        raise ConfigError(f"{what} 中有未知的字段：{'、'.join(sorted(unknown))}")
    return raw


def _loopback(url) -> bool:
    return url.scheme == "http" and url.hostname in ("127.0.0.1", "localhost")


@config_files.named
def load(path: Path) -> Config:
    raw = _known(config_files.mapping(path), {"url", "approve", "daily_limit", "max_chars", "requesters", "person_in_agent",
                                                                 "notify", "passphrase"}, "配置")
    url = str(raw.get("url", "")).rstrip("/").lower()
    url = url.removesuffix(":443" if url.startswith("https:") else ":80")  # browsers leave the usual port out of Host and Origin
    u = urlsplit(url)
    if not (u.scheme == "https" and u.hostname or _loopback(u)) or u.path or u.query or u.fragment or u.username:
        raise ConfigError("url 是员工打开的地址，必须是 https，不带路径。只有本机测试可以用 http://127.0.0.1")
    approve = {}
    for risk, rule in _known(raw.get("approve"), set(MATRIX["T0"]), "approve").items():
        _known(rule, {"roles", "self"}, f"approve 的 {risk}")
        roles, own = rule.get("roles"), rule.get("self", False)
        if not isinstance(roles, list) or not roles or (bad := [str(r) for r in roles if r not in reviewers.ROLES]):
            raise ConfigError(f"{risk} 的 roles 必须是角色列表：{'、'.join(sorted(reviewers.ROLES))}")
        if not isinstance(own, bool) or own and risk == "R3":
            raise ConfigError(f"{risk} 的 self 必须是 true 或 false；R3 不能由发起人自己批准")
        approve[risk] = {"roles": sorted(roles), "self": own}
    asked, inside = raw.get("requesters") or {}, raw.get("person_in_agent") or []
    if not isinstance(asked, dict) or not all(isinstance(x, str) and x for kv in asked.items() for x in kv):
        raise ConfigError("requesters 的格式是 Agent 名称: 人员编号")
    if not isinstance(inside, list) or not all(isinstance(x, str) and x for x in inside):
        raise ConfigError("person_in_agent 必须是 Agent 名称的列表")
    if not isinstance(raw.get("passphrase", True), bool):
        raise ConfigError("passphrase 必须是 true 或 false")
    notify = raw.get("notify") or []
    if not isinstance(notify, list):
        raise ConfigError("notify 必须是列表")
    for n in notify:
        _known(n, {"type", "url", "secret"}, "notify")
        if n.get("type") not in KINDS:
            raise ConfigError(f"notify 的 type 必须是 {'、'.join(KINDS)} 之一")
        # The address of a chat robot is a credential, so it belongs in the vault too. A generic one may be written here.
        if not str(n.get("url", "")).startswith("vault://") and not (n["type"] == "generic" and target_ok(str(n.get("url", "")))):
            raise ConfigError(f"{n['type']} 的 url 必须是 vault:// 引用；generic 也可以直接写 https 地址")
        if (n["type"] in SIGNED) != str(n.get("secret", "")).startswith("vault://"):
            raise ConfigError(f"{n['type']} " + ("需要 secret，写成 vault:// 引用" if n["type"] in SIGNED else "没有签名，不要写 secret"))
    return Config({"url": url, "approve": approve, "daily_limit": _whole(raw.get("daily_limit", 20), "daily_limit"),
                   "max_chars": _whole(raw.get("max_chars", 20_000), "max_chars"), "requesters": asked, "person_in_agent": inside},
                  notify, raw.get("passphrase", True))


def target_ok(url: str) -> bool:
    """A notice may go there: https, or this computer for a test."""
    u = urlsplit(url)
    return bool(u.scheme == "https" and u.hostname or _loopback(u))
