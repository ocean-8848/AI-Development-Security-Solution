"""K30 only the company AI gateway: find the ways a computer can reach model providers without it. Reads files and environment variables; changes nothing.

Reads environment variables, shell start-up files and the user configuration of common AI clients (Claude Code, Codex, Continue, aider).
The managed configuration paths come from baseline.LIVE. An optional probe tries a TCP connection to the providers' API hosts.
"""
from __future__ import annotations

import json
import os
import re
import socket
import sys
import tomllib
from pathlib import Path
from urllib.parse import urlparse

import yaml

from .baseline import LIVE
from .checks import HIGH, LOW, MED, Found, conclude
from .redaction import SECRETS

# Variables that hold a model provider's key, or the address a client sends requests to.
KEY_VARS = {"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "GEMINI_API_KEY", "GOOGLE_API_KEY", "DEEPSEEK_API_KEY",
            "DASHSCOPE_API_KEY", "MOONSHOT_API_KEY", "ZHIPUAI_API_KEY", "MISTRAL_API_KEY", "GROQ_API_KEY", "XAI_API_KEY",
            "OPENROUTER_API_KEY", "AZURE_OPENAI_API_KEY"}
BASE_VARS = {"OPENAI_BASE_URL", "OPENAI_API_BASE", "ANTHROPIC_BASE_URL", "GOOGLE_GEMINI_BASE_URL", "AZURE_OPENAI_ENDPOINT"}
PROVIDER_SECRETS = {"anthropic_key", "openai_key", "google_api_key", "bedrock_key", "zhipu_key"}
PROVIDER_HOSTS = ["api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com", "api.deepseek.com",
                  "dashscope.aliyuncs.com", "api.moonshot.cn", "open.bigmodel.cn", "openrouter.ai"]
RC_FILES = [".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile", ".zshenv", ".config/fish/config.fish"]
_ASSIGN = re.compile(r"^\s*(?:export\s+|set\s+-gx\s+|set\s+-x\s+)?([A-Z][A-Z0-9_]*)[=\s]\s*[\"']?([^\"'\s#]*)", re.M)


def provider_key(value: str) -> str | None:
    """The name of the provider key format the value has, or None. A company gateway token must not look like a provider key."""
    return next((n for n, p in SECRETS if n in PROVIDER_SECRETS and p.search(value or "")), None)


def _host(url: str) -> str:
    return (urlparse(url if "://" in url else "https://" + url).hostname or "").lower()


def _redact(v: str) -> str:
    return v[:6] + "…" if len(v) > 8 else "…"


class Check:
    def __init__(self, gateway: str):
        self.gateway, self.gw_host, self.f = gateway, _host(gateway), Found()

    def key(self, name: str, value: str, where: str) -> None:
        if value and (kind := provider_key(value)):
            self.f.add("E001", HIGH, "电脑上有模型提供商的密钥，可以不经过网关直接调用", where, f"{name}={_redact(value)}（{kind}）", "CLD-42")

    def base(self, name: str, value: str, where: str) -> None:
        if value and not value.startswith("$") and _host(value) != self.gw_host:
            self.f.add("E002", HIGH, "客户端的请求地址不是公司网关", where, f"{name}={value}", "CLD-42")

    def pairs(self, pairs: dict, where: str) -> None:
        for k, v in pairs.items():
            v = str(v or "")
            if k in BASE_VARS:
                self.base(k, v, where)
            elif k in KEY_VARS or provider_key(v):
                self.key(k, v, where)


def _json(p: Path) -> dict:
    try:
        d = json.loads(p.read_text("utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def check(home: Path, gateway: str, env: dict | None = None, managed: dict[str, Path] | None = None) -> Found:
    c = Check(gateway)
    c.pairs({k: v for k, v in (env or {}).items() if k in KEY_VARS | BASE_VARS}, "环境变量")
    for rc in RC_FILES:
        if (p := home / rc).is_file():
            c.pairs(dict(_ASSIGN.findall(p.read_text("utf-8", "replace"))), str(p))
    plat = "darwin" if sys.platform == "darwin" else "linux"
    managed = managed or {k: Path(v[plat]) for k, v in LIVE.items()}

    # Claude Code: the managed file wins over the user's. The user's file alone can be changed by the user.
    if (home / ".claude").is_dir() or (home / ".claude.json").is_file():
        user = _json(home / ".claude" / "settings.json")
        c.pairs(user.get("env") or {}, str(home / ".claude/settings.json"))
        if user.get("apiKeyHelper"):
            c.f.add("E002", MED, "Claude Code 用 apiKeyHelper 取得密钥，需要确认它取的是网关令牌", str(home / ".claude/settings.json"),
                    user["apiKeyHelper"], "CLD-42")
        m = _json(managed["claude"]) if managed["claude"].is_file() else {}
        menv = m.get("env") or {}
        if _host(str(menv.get("ANTHROPIC_BASE_URL", ""))) == c.gw_host:
            if "customEndpoint" not in (m.get("allowedProviders") or ["customEndpoint"]):
                c.f.add("E004", MED, "托管配置写了网关，但 allowedProviders 不允许它", str(managed["claude"]), m.get("allowedProviders"), "CLD-42")
        elif _host(str((user.get("env") or {}).get("ANTHROPIC_BASE_URL", ""))) == c.gw_host:
            c.f.add("E004", MED, "只在用户配置中指向网关，员工可以改回", str(home / ".claude/settings.json"), "托管配置没有 ANTHROPIC_BASE_URL", "CLD-42")
        elif not m.get("forceLoginOrgUUID"):
            c.f.add("E003", HIGH, "Claude Code 既没有指向网关，也没有锁定公司组织", str(managed["claude"]), "", "CLD-42")

    # Codex: the provider in use and its base_url; a key saved by `codex login --api-key`.
    if (d := home / ".codex").is_dir():
        try:
            cfg = tomllib.loads((d / "config.toml").read_text("utf-8")) if (d / "config.toml").is_file() else {}
        except ValueError:
            cfg = {}
        name = cfg.get("model_provider", "openai")
        prov = (cfg.get("model_providers") or {}).get(name) or {}
        url = prov.get("base_url") or ""
        for n, p in (cfg.get("model_providers") or {}).items():
            if p.get("base_url"):
                c.base(f"model_providers.{n}.base_url", p["base_url"], str(d / "config.toml"))
        c.pairs(_json(d / "auth.json"), str(d / "auth.json"))
        if _host(url) != c.gw_host and not (managed["codex"].is_file() and "chatgpt" in managed["codex"].read_text("utf-8", "replace")):
            c.f.add("E003", HIGH, "Codex 使用的提供方没有指向网关，也没有限定公司的 ChatGPT 工作区", str(d / "config.toml"),
                    f"model_provider={name}", "CLD-42")
        elif _host(url) == c.gw_host:
            c.f.add("E004", LOW, "Codex 的网关地址只写在用户配置中", str(d / "config.toml"), "", "CLD-42")

    # Continue and aider: user configuration only.
    for p in (home / ".continue/config.json", home / ".continue/config.yaml"):
        if p.is_file():
            try:
                d = (json.loads if p.suffix == ".json" else yaml.safe_load)(p.read_text("utf-8")) or {}
            except (ValueError, yaml.YAMLError):
                continue
            for m in d.get("models") or []:
                if isinstance(m, dict):
                    if m.get("apiBase"):
                        c.base("apiBase", str(m["apiBase"]), str(p))
                    elif m.get("provider") not in (None, "ollama", "lmstudio"):
                        c.f.add("E003", HIGH, "Continue 的模型使用提供方的默认地址，没有指向网关", str(p), f"provider={m.get('provider')}", "CLD-42")
                    c.key("apiKey", str(m.get("apiKey") or ""), str(p))
    if (p := home / ".aider.conf.yml").is_file():
        d = yaml.safe_load(p.read_text("utf-8")) or {}
        if isinstance(d, dict):
            for k, v in d.items():
                if k in ("openai-api-base", "anthropic-api-base"):
                    c.base(k, str(v), str(p))
                elif "key" in k:
                    for x in v if isinstance(v, list) else [v]:
                        c.key(k, str(x), str(p))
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


def register(sub) -> None:
    p = sub.add_parser("aiclient", help="K30 检查这台电脑能不能绕过公司 AI 网关")
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("check", help="只读检查环境变量、启动文件和 AI 客户端的配置")
    x.add_argument("--gateway", required=True, help="公司 AI 网关地址")
    x.add_argument("--home", type=Path, default=Path.home())
    x.add_argument("--claude", type=Path, help="Claude Code 托管配置的路径（默认按操作系统）")
    x.add_argument("--codex", type=Path, help="Codex requirements.toml 的路径（默认按操作系统）")
    x.add_argument("--no-env", action="store_true", help="不读当前进程的环境变量")
    x.add_argument("--probe", action="store_true", help="另外尝试连接模型提供商的 API 域名")
    x.add_argument("--format", choices=["text", "json"], default="text")

    def run(a) -> int:
        plat = "darwin" if sys.platform == "darwin" else "linux"
        managed = {k: getattr(a, k) or Path(v[plat]) for k, v in LIVE.items()}
        f = check(a.home, a.gateway, {} if a.no_env else dict(os.environ), managed)
        notes = ["只看了本机的用户配置和托管配置；手机、个人电脑和浏览器网页不在范围内"]
        if a.probe:
            f += probe()
        else:
            notes.append("没有做网络探测：加 --probe 检查能不能直连提供商")
        return conclude(f, "aiclient", f"{a.home} → {a.gateway}", a.format, notes)
    p.set_defaults(fn=run)
