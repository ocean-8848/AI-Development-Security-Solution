"""K30 only the company AI gateway: find the ways a computer can reach model providers without it. Reads files and environment variables; changes nothing.

Reads environment variables, shell start-up files, and the user and project configuration of common AI clients (Claude Code, Codex, Gemini CLI,
OpenCode, Continue, aider). A client that is there and whose address cannot be read gives a finding, never a pass.
The managed configuration paths come from managed_baseline.LIVE. An optional probe tries a TCP connection to the providers' API hosts.
"""
from __future__ import annotations

import json
import os
import socket
import sys
import tomllib
from pathlib import Path
from urllib.parse import urlparse

import yaml

from inspection_runtime.finding_output import HIGH, LOW, MED, Found, conclude
from security_policies import client_settings
from security_policies.provider_catalog import BASE_VARS, KEY_VARS, PROVIDER_HOSTS, RC_FILES, assignments, provider_key
from .managed_baseline import CODEX_DEFAULTS, LIVE, live_path


def _host(url: str) -> str:
    return (urlparse(url if "://" in url else "https://" + url).hostname or "").lower()


def _redact(v: str) -> str:
    return v[:6] + "…" if len(v) > 8 else "…"


class Check:
    def __init__(self, gateway: str):
        self.gateway, self.gw_host, self.f = gateway, _host(gateway), Found()
        self.at_gateway: set[str] = set()  # names of the settings that do point at the gateway

    def key(self, name: str, value: str, where: str) -> None:
        if value and (kind := provider_key(value)):
            self.f.add("E001", HIGH, "电脑上有模型提供商的密钥，可以不经过网关直接调用", where, f"{name}={_redact(value)}（{kind}）", "CLD-42")

    def base(self, name: str, value: str, where: str) -> None:
        if value and _host(value) == self.gw_host:
            self.at_gateway.add(name)
        elif value and not value.startswith("$"):
            self.f.add("E002", HIGH, "客户端的请求地址不是公司网关", where, f"{name}={value}", "CLD-42")

    def pairs(self, pairs: dict, where: str) -> None:
        for k, v in pairs.items():
            v = str(v or "")
            if k in BASE_VARS:
                self.base(k, v, where)
            elif k in KEY_VARS or provider_key(v):
                self.key(k, v, where)


    def unread(self, client: str, where: str, why: str) -> None:
        self.f.add("E006", MED, f"{client} 没有检查，不能说明它走公司网关", where, why, "CLD-42")


def _json(p: Path) -> dict:
    try:
        d = json.loads(p.read_text("utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _files(c: Check, home: Path, project_dirs: list[Path]) -> None:
    """The settings of projects, the clients that only have settings of the user, and everything that cannot be read."""
    used: dict[str, list[tuple[str, str]]] = {}
    configured = set()
    for s in client_settings.settings(home, project_dirs, managed={}):
        if s.error:
            c.unread(s.client, str(s.path), f"配置文件不能读取：{s.error}")
            continue
        own = s.client in ("Gemini CLI", "OpenCode")
        if s.scope == "user" and not own:
            continue  # check() reads it, together with the managed file
        found = client_settings.addresses(s)
        for name, value in found:
            c.base(name, value, str(s.path))
        for name, value in [*(s.data.get("env") or {}).items(), *s.data.get("", [])] if isinstance(s.data.get("env") or {}, dict) else []:
            if name not in BASE_VARS:
                c.pairs({name: value}, str(s.path))
        if own and s.scope == "user":
            used.setdefault(s.client, []).extend(found)
            if s.client == "OpenCode" and (s.data.get("providers") or s.data.get("provider")):
                configured.add(s.client)
    for client in client_settings.present(home):
        where = str(next(home / m for m in client.markers if (home / m).exists()))
        if client.name in client_settings.LOCAL_ONLY:
            continue
        if not client.address:
            c.unread(client.name, where, "工具不知道从哪个文件读取它的模型地址")
        elif client.name in ("Gemini CLI", "OpenCode"):
            values = [v for _, v in used.get(client.name, [])]
            if any(_host(v) == c.gw_host for v in values) or (client.name == "Gemini CLI" and "GOOGLE_GEMINI_BASE_URL" in c.at_gateway):
                c.f.add("E004", LOW, f"{client.name} 的网关地址只写在用户配置中", where, "", "CLD-42")
            elif client.name == "OpenCode" and not configured:
                c.unread(client.name, where, "没有写提供方，实际使用的是登录时选的服务")
            elif client.name == "Gemini CLI" or not values:
                c.f.add("E003", HIGH, f"{client.name} 使用提供方的默认地址，没有指向网关", where, "", "CLD-42")


def _claude_code(c: Check, home: Path, managed: dict[str, Path]) -> None:
    """Claude Code: the managed file wins over the user's. The user's file alone can be changed by the user."""
    if (home / ".claude").is_dir() or (home / ".claude.json").is_file():
        user = _json(home / ".claude" / "settings.json")
        c.pairs(user.get("env") or {}, str(home / ".claude/settings.json"))
        if user.get("apiKeyHelper"):
            c.f.add("E002", MED, "Claude Code 用 apiKeyHelper 取得密钥，需要确认它取的是网关令牌", str(home / ".claude/settings.json"),
                    user["apiKeyHelper"], "CLD-42")
        try:
            m = client_settings.parse(managed["claude"]) if managed["claude"].is_file() else {}
        except (OSError, ValueError):
            m = {}
            c.unread("Claude Code", str(managed["claude"]), "托管配置不能读取")
        menv = m.get("env") or {}
        if _host(str(menv.get("ANTHROPIC_BASE_URL", ""))) == c.gw_host:
            if "customEndpoint" not in (m.get("allowedProviders") or ["customEndpoint"]):
                c.f.add("E004", MED, "托管配置写了网关，但 allowedProviders 不允许它", str(managed["claude"]), m.get("allowedProviders"), "CLD-42")
        elif _host(str((user.get("env") or {}).get("ANTHROPIC_BASE_URL", ""))) == c.gw_host:
            c.f.add("E004", MED, "只在用户配置中指向网关，员工可以改回", str(home / ".claude/settings.json"), "托管配置没有 ANTHROPIC_BASE_URL", "CLD-42")
        elif not m.get("forceLoginOrgUUID"):
            c.f.add("E003", HIGH, "Claude Code 既没有指向网关，也没有锁定公司组织", str(managed["claude"]), "", "CLD-42")


def _codex(c: Check, home: Path, managed: dict[str, Path]) -> None:
    """Codex: the provider in use and its base_url; a key saved by `codex login --api-key`."""
    if (d := home / ".codex").is_dir():
        try:
            cfg = tomllib.loads((d / "config.toml").read_text("utf-8")) if (d / "config.toml").is_file() else {}
        except ValueError:
            cfg = {}  # _files() has reported it
        try:  # the administrator's file wins over the user's (需要核实: whether it also wins for model_provider)
            top = tomllib.loads(managed["codex_defaults"].read_text("utf-8")) if managed.get("codex_defaults") and managed["codex_defaults"].is_file() else {}
        except (ValueError, OSError):
            c.unread("Codex", str(managed["codex_defaults"]), "托管的默认配置不能读取")
            top = {}
        fixed = bool(top.get("model_provider"))
        if fixed:
            cfg = {**cfg, "model_provider": top["model_provider"], "model_providers": {**(cfg.get("model_providers") or {}), **(top.get("model_providers") or {})}}
        name = cfg.get("model_provider", "openai")
        prov = (cfg.get("model_providers") or {}).get(name) or {}
        url = prov.get("base_url") or (cfg.get("openai_base_url") if name == "openai" else "") or ""
        if cfg.get("openai_base_url"):
            c.base("openai_base_url", str(cfg["openai_base_url"]), str(d / "config.toml"))
        for n, p in (cfg.get("model_providers") or {}).items():
            if p.get("base_url"):
                c.base(f"model_providers.{n}.base_url", p["base_url"], str(d / "config.toml"))
        c.pairs(_json(d / "auth.json"), str(d / "auth.json"))
        if _host(url) != c.gw_host:
            try:
                rules = tomllib.loads(managed["codex"].read_text("utf-8")) if managed["codex"].is_file() else {}
            except (ValueError, OSError):
                c.unread("Codex", str(managed["codex"]), "托管配置不能读取")
                rules = {}
            # An empty list stops the login with ChatGPT and leaves the one with an API key, so it names no company workspace
            if not rules.get("allowed_chatgpt_workspaces"):
                c.f.add("E003", HIGH, "Codex 使用的提供方没有指向网关，也没有限定公司的 ChatGPT 工作区", str(d / "config.toml"),
                        f"model_provider={name}", "CLD-42")
            elif rules.get("allowed_login_methods") != ["chatgpt"]:
                c.f.add("E004", MED, "Codex 限定了公司的工作区，但还可以用 API 密钥登录", str(managed["codex"]),
                        'allowed_login_methods 不是 ["chatgpt"]', "CLD-42")
        elif not fixed:
            c.f.add("E004", LOW, "Codex 的网关地址只写在用户配置中", str(d / "config.toml"), "", "CLD-42")


def _continue(c: Check, home: Path) -> None:
    """Continue: user configuration only."""
    for p in (home / ".continue/config.json", home / ".continue/config.yaml"):
        if p.is_file():
            try:
                d = (json.loads if p.suffix == ".json" else yaml.safe_load)(p.read_text("utf-8")) or {}
            except (ValueError, yaml.YAMLError):
                if p.suffix == ".yaml":  # _files() has reported the JSON file
                    c.unread("Continue", str(p), "配置文件不能读取：格式无效")
                continue
            if not isinstance(d, dict):
                c.unread("Continue", str(p), "配置文件不能读取：最外层不是对象")
                continue
            for m in d.get("models") or []:
                if isinstance(m, dict):
                    if m.get("apiBase"):
                        c.base("apiBase", str(m["apiBase"]), str(p))
                    elif m.get("provider") not in (None, "ollama", "lmstudio"):
                        c.f.add("E003", HIGH, "Continue 的模型使用提供方的默认地址，没有指向网关", str(p), f"provider={m.get('provider')}", "CLD-42")
                    c.key("apiKey", str(m.get("apiKey") or ""), str(p))


def _aider(c: Check, home: Path) -> None:
    """aider: user configuration only."""
    if (p := home / ".aider.conf.yml").is_file():
        try:
            d = yaml.safe_load(p.read_text("utf-8")) or {}
        except (ValueError, yaml.YAMLError):
            d = None
        if not isinstance(d, dict):
            c.unread("Aider", str(p), "配置文件不能读取：格式无效")
        else:
            for k, v in d.items():
                if k in ("openai-api-base", "anthropic-api-base"):
                    c.base(k, str(v), str(p))
                elif "key" in k:
                    for x in v if isinstance(v, list) else [v]:
                        c.key(k, str(x), str(p))


def check(home: Path, gateway: str, env: dict | None = None, managed: dict[str, Path] | None = None, project_dirs: list[Path] = ()) -> Found:
    c = Check(gateway)
    c.pairs({k: v for k, v in (env or {}).items() if k in KEY_VARS | BASE_VARS}, "环境变量")
    for rc in RC_FILES:
        if (p := home / rc).is_file():
            c.pairs(assignments(p.read_text("utf-8", "replace")), str(p))
    plat = "darwin" if sys.platform == "darwin" else "linux"
    managed = managed or {**{k: live_path(k, plat) for k in LIVE}, "codex_defaults": Path(CODEX_DEFAULTS)}
    _files(c, home, project_dirs)
    _claude_code(c, home, managed)
    _codex(c, home, managed)
    _continue(c, home)
    _aider(c, home)
    return c.f


def probe(hosts: list[str] = PROVIDER_HOSTS, connect=None, timeout: float = 3.0) -> Found:
    """Try a TCP connection to each provider API host. A connection that works means the network does not block it (USE-08)."""
    f = Found()
    connect = connect or (lambda h: socket.create_connection((h, 443), timeout=timeout).close())
    for h in hosts:
        try:
            connect(h)
        except OSError:
            continue
        f.add("E005", HIGH, "这台电脑可以直接连到模型提供商", h, "443 端口可以建立连接", "USE-08")
    return f


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("check", help="只读检查环境变量、启动文件和 AI 客户端的配置")
    x.add_argument("--gateway", required=True, help="公司 AI 网关地址")
    x.add_argument("--home", type=Path, default=Path.home())
    x.add_argument("--claude", type=Path, help="Claude Code 托管配置的路径（默认按操作系统）")
    x.add_argument("--codex", type=Path, help="Codex requirements.toml 的路径（默认按操作系统）")
    x.add_argument("--codex-defaults", type=Path, help="Codex managed_config.toml 的路径（默认 /etc/codex/managed_config.toml）")
    x.add_argument("--project", type=Path, action="append", default=[], metavar="DIR", help="另外检查这个项目目录；Claude Code 和 Codex 记录过的项目自动检查")
    x.add_argument("--no-env", action="store_true", help="不读当前进程的环境变量")
    x.add_argument("--probe", action="store_true", help="另外尝试连接模型提供商的 API 域名")
    x.add_argument("--format", choices=["text", "json"], default="text")

    def run(a) -> int:
        plat = "darwin" if sys.platform == "darwin" else "linux"
        managed = {k: getattr(a, k) or live_path(k, plat) for k in LIVE}
        managed["codex_defaults"] = a.codex_defaults or Path(CODEX_DEFAULTS)
        if gone := [str(p) for p in a.project if not p.is_dir()]:
            raise ValueError(f"找不到项目目录：{'、'.join(gone)}")
        dirs = list(dict.fromkeys([*a.project, *client_settings.projects(a.home)]))
        f = check(a.home, a.gateway, {} if a.no_env else dict(os.environ), managed, dirs)
        notes = [f"看了本机的用户配置、托管配置和 {len(dirs)} 个项目目录；手机、个人电脑和浏览器网页不在范围内"]
        if a.probe:
            f += probe()
        else:
            notes.append("没有做网络探测：加 --probe 检查能不能直连提供商")
        return conclude(f, "aiclient", f"{a.home} → {a.gateway}", a.format, notes)
    p.set_defaults(fn=run)
