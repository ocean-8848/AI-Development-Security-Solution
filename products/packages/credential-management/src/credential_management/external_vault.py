"""K11 external backend: the value stays in HashiCorp Vault (KV v2). credential_vault.py keeps the reference, the allow list and the lease records.

credential_vault.lease() decides first, with the same rules as for a local entry, and only then asks this module. No value is cached, neither on disk nor in
memory: a value that was changed or deleted in Vault is gone with the next request. Whatever goes wrong, there is no value.
"""
from __future__ import annotations

import json
import os
import re
import stat
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from inspection_runtime import config_files
from inspection_runtime.data_types import home, printable
from .secret_errors import BackendError

MAX_ANSWER, MAX_NUMBER = 1_000_000, 2**53
RELOGIN = 5.0        # seconds: a refusal within this time after a login is about the policy, not about an old token
PATH = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*(/[A-Za-z0-9_-][A-Za-z0-9_.-]*)*")


class NoValue(BackendError):
    """Vault answered, and there is no value: the version was deleted, or is older than the ones that Vault keeps, or has no such field, or something that is no text.
    `version`: which one, or 0 when Vault has nothing at this path. `blank`: the field was there and empty, so this version never held a key."""

    def __init__(self, why: str, version: int = 0, blank: bool = False):
        super().__init__(why)
        self.version, self.blank = version, blank


def is_text(value: object) -> bool:
    """JSON can hold half of a character, which no other program can receive and no fingerprint can be made of."""
    try:
        return isinstance(value, str) and bool(value.strip().encode())
    except UnicodeEncodeError:
        return False


def config_file() -> Path:
    return home() / "external-vault.yaml"


def only_owner_writes(p: Path, private: bool = False) -> os.stat_result:
    """A file that decides where secrets go, or (private) that holds one. Other users, and the group that may use the proxy, must not change it.
    On a mount that is read-only here, such as a folder of configuration in a container, nobody next to this process can, and the owner is a user of the host."""
    st = os.stat(p)
    if not private and os.statvfs(p).f_flag & os.ST_RDONLY:
        return st
    if st.st_uid not in (0, os.getuid()) or stat.S_IMODE(st.st_mode) & (0o077 if private else 0o022):
        raise ValueError(f"{p}：只有运行这个工具的用户可以{'读写（chmod 600）' if private else '修改（chmod go-w）'}")
    return st


@dataclass(frozen=True)
class Config:
    address: str
    auth: str                 # token_file or approle
    token_file: str = ""
    role_id: str = ""
    secret_id_file: str = ""
    mount: str = "approle"    # where AppRole is mounted
    namespace: str = ""
    ca_file: str = ""
    timeout: float = 3

    @classmethod
    def load(cls, path: Path) -> "Config":
        only_owner_writes(path)
        try:
            raw = yaml.safe_load(path.read_text("utf-8"))
        except yaml.YAMLError as e:
            raise ValueError(config_files.broken(e, path)) from e
        if not isinstance(raw, dict) or set(raw) - {"address", "auth", "namespace", "ca_file", "timeout"} or not isinstance(raw.get("auth"), dict):
            raise ValueError("external-vault.yaml 需要 address 和 auth，可以有 namespace、ca_file、timeout")
        u, auth = urlsplit(str(raw.get("address", ""))), dict(raw["auth"])
        if u.scheme != "https" or not u.hostname or u.path not in ("", "/") or u.query or u.fragment or u.username is not None:
            raise ValueError("external-vault.yaml：address 必须是 https://主机:端口")
        kind, timeout = auth.pop("type", None), raw.get("timeout", 3)
        need, may = {"token_file": ({"path"}, set()), "approle": ({"role_id", "secret_id_file"}, {"mount"})}.get(kind, (None, set()))
        if need is None or not need <= set(auth) <= need | may or any(not isinstance(v, str) or not v for v in auth.values()):
            raise ValueError("external-vault.yaml：auth 是 {type: token_file, path: 文件} 或 {type: approle, role_id: 编号, secret_id_file: 文件}。令牌和 secret_id 不写在这里")
        if not PATH.fullmatch(auth.get("mount", "approle")) or not re.fullmatch(r"[A-Za-z0-9_./-]*", str(raw.get("namespace", ""))):
            raise ValueError("external-vault.yaml：mount 或 namespace 无效")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 10:
            raise ValueError("external-vault.yaml：timeout 是 10 秒以内的正数")
        near = lambda f: str(path.parent / f) if f else ""
        if raw.get("ca_file"):
            only_owner_writes(Path(near(raw["ca_file"])))
        return cls(f"https://{u.netloc}", kind, near(auth.get("path", "")), auth.get("role_id", ""), near(auth.get("secret_id_file", "")), auth.get("mount", "approle"),
                   str(raw.get("namespace", "")), near(raw.get("ca_file", "")), timeout)


class Client:
    def __init__(self, cfg: Config):
        import httpx2
        import ssl
        self.cfg, self.lock = cfg, threading.Lock()
        self.token, self.since, self.until = "", 0.0, 0.0   # AppRole only: a token of Vault, in memory
        # trust_env=False: no proxy, no .netrc and no VAULT_* from the environment. A redirect is refused: it would carry the token to another host.
        self.http = httpx2.Client(base_url=cfg.address, verify=ssl.create_default_context(cafile=cfg.ca_file or None), trust_env=False, follow_redirects=False,
                                  timeout=cfg.timeout, limits=httpx2.Limits(max_connections=64, max_keepalive_connections=16),
                                  headers={"X-Vault-Request": "true", "Accept-Encoding": "identity", **({"X-Vault-Namespace": cfg.namespace} if cfg.namespace else {})})

    def _ask(self, method: str, path: str, token: str = "", body: dict | None = None) -> tuple[int, dict]:
        import httpx2
        end, data = time.monotonic() + 2 * self.cfg.timeout, bytearray()
        try:
            with self.http.stream(method, path, headers={"X-Vault-Token": token} if token else {}, json=body) as r:
                for part in r.iter_raw():  # as it arrives: with a size it would wait for that many bytes, and the time limit below would not be reached
                    data += part
                    if len(data) > MAX_ANSWER or time.monotonic() > end:
                        raise BackendError("Vault 的回答过大或过慢")
        except (httpx2.HTTPError, httpx2.InvalidURL, OSError) as e:  # the type only
            raise BackendError(f"无法连接 Vault（{type(e).__name__}）") from None
        try:
            out = json.loads(data) if r.status_code in (200, 404) else {}  # 404: a deleted version comes with its number
        except (ValueError, RecursionError):
            out = None
        if r.status_code == 404 and not isinstance(out, dict):
            out = {}
        if not isinstance(out, dict):
            raise BackendError("Vault 的回答无法读取")
        return r.status_code, out

    @staticmethod
    def _file(path: str) -> str:
        try:
            only_owner_writes(Path(path), private=True)
            value = Path(path).read_text("ascii").strip()
        except (OSError, ValueError) as e:
            raise BackendError(str(e) if type(e) is ValueError else f"无法读取 {path}") from None
        if not re.fullmatch(r"[\x21-\x7e]{1,4096}", value):
            raise BackendError(f"{path} 的内容不是一个令牌")
        return value

    def _login(self, refused: str = "") -> str:
        """`refused`: the token that Vault just refused. One thread logs in, the others wait and take its token."""
        if self.cfg.auth == "token_file":  # read each time: Vault Agent or a person replaces it
            return self._file(self.cfg.token_file)
        with self.lock:
            now = time.monotonic()
            if self.token and now < self.until and not (refused == self.token and now - self.since > RELOGIN):
                return self.token
            self.token = ""
            status, out = self._ask("POST", f"/v1/auth/{self.cfg.mount}/login", body={"role_id": self.cfg.role_id, "secret_id": self._file(self.cfg.secret_id_file)})
            auth = out.get("auth")
            if status != 200 or not isinstance(auth, dict) or not isinstance(auth.get("client_token"), str) or not re.fullmatch(r"[\x21-\x7e]{1,4096}", auth["client_token"]) or type(auth.get("lease_duration")) is not int or not 0 <= auth["lease_duration"] < MAX_NUMBER:
                raise BackendError(f"Vault 拒绝了 AppRole 登录（{status}）")
            self.token, self.since, self.until = auth["client_token"], now, now + (auth["lease_duration"] * 2 / 3 or 3600)
            return self.token

    def read(self, mount: str, path: str, field: str, version: int = 0) -> tuple[str, int, float]:
        """(value, version, time when this version was written). `version`: an older one that Vault still has."""
        token, asked, address = self._login(), version, f"/v1/{mount}/data/{path}" + (f"?version={version}" if version else "")
        status, out = self._ask("GET", address, token)
        if status == 403 and (new := self._login(token)) != token:
            status, out = self._ask("GET", address, new)
        if status == 404:
            try:
                there = out["data"]["metadata"]["version"]
            except (KeyError, TypeError):
                there = 0
            raise NoValue("Vault 中没有这个条目，或当前版本已删除", asked or (there if type(there) is int and 0 < there < MAX_NUMBER else 0))
        if status != 200:
            raise BackendError({403: "Vault 的策略不允许读取，或令牌已失效", 503: "Vault 已封存或不可用"}.get(status, f"Vault 返回 {status}"))
        try:
            data, meta = out["data"]["data"], out["data"]["metadata"]
            version, made = meta["version"], datetime.fromisoformat(re.sub(r"\.\d+", "", meta["created_time"])).timestamp()
            if type(version) is not int or not 0 < version < MAX_NUMBER:
                raise BackendError("Vault 的回答无法读取")
            if asked not in (0, version):
                raise BackendError("Vault 回答的不是所要的版本")
            if meta.get("destroyed") or meta.get("deletion_time"):
                raise NoValue("Vault 中的值已删除", version)
            if field not in data:
                raise NoValue("Vault 的条目中没有这个字段", version)
            value = data[field]
        except (KeyError, TypeError, ValueError, OverflowError) as e:
            if isinstance(e, BackendError):  # it is a ValueError too
                raise
            raise BackendError("Vault 的条目中没有这个字段，或挂载点不是 KV v2") from None
        if not is_text(value):
            raise NoValue("Vault 中的值为空，或不是文字", version, value is None or isinstance(value, str) and not value.strip())
        return value, version, made


_client: tuple[tuple, Client] | None = None
_lock = threading.Lock()


def client() -> Client:
    """One client for each state of external-vault.yaml and its CA file, so a change works from the next request without a restart."""
    global _client
    p = config_file()

    def stamp(f):
        try:
            s = os.stat(f)
        except FileNotFoundError:
            return str(f)
        return str(f), s.st_mtime_ns, s.st_size, s.st_ino, s.st_mode, s.st_uid
    try:
        with _lock:
            if _client and _client[0] == (stamp(p), stamp(_client[1].cfg.ca_file or p)):
                return _client[1]
            first = stamp(p)
            cfg = Config.load(p)
            _client = ((first, stamp(cfg.ca_file or p)), Client(cfg))
            return _client[1]
    except FileNotFoundError as e:
        raise BackendError(f"没有 {e.filename}") from None
    except (OSError, ValueError) as e:  # ssl.SSLError is an OSError
        raise BackendError(f"外部密钥库的配置无效：{printable(str(e), 200)}") from None
