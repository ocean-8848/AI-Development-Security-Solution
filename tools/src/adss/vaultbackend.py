"""K11 external backend: the value stays in HashiCorp Vault (KV v2). ADSS keeps the reference, the allow list and the lease records.

secretstore.lease() decides first, with the same rules as for a local entry, and only then asks Vault. No value is cached, neither on disk nor in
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

from . import secretstore
from .models import home, printable
from .secretstore import SecretError
from .store import db, emit

MAX_ANSWER = 1_000_000
RELOGIN = 5.0        # seconds: a refusal within this time after a login is about the policy, not about an old token
_PATH = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*(/[A-Za-z0-9_-][A-Za-z0-9_.-]*)*")


class BackendError(SecretError):
    """Vault did not give the value. The text is for the operator and never holds a token or an answer of Vault."""


def config_file() -> Path:
    return home() / "vault.yaml"


def only_owner_writes(p: Path, private: bool = False) -> os.stat_result:
    """A file that decides where secrets go, or (private) that holds one. Other users, and the group that may use the proxy, must not change it.
    On a mount that is read-only here, such as ./config of the pilot deployment, nobody next to this process can, and the owner is a user of the host."""
    st = os.stat(p)
    if not private and os.statvfs(p).f_flag & os.ST_RDONLY:
        return st
    if st.st_uid not in (0, os.getuid()) or stat.S_IMODE(st.st_mode) & (0o077 if private else 0o022):
        raise ValueError(f"{p}：只有运行 ADSS 的用户可以{'读写（chmod 600）' if private else '修改（chmod go-w）'}")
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
            raise ValueError("vault.yaml 不是有效的 YAML") from e
        if not isinstance(raw, dict) or set(raw) - {"address", "auth", "namespace", "ca_file", "timeout"} or not isinstance(raw.get("auth"), dict):
            raise ValueError("vault.yaml 需要 address 和 auth，可以有 namespace、ca_file、timeout")
        u, auth = urlsplit(str(raw.get("address", ""))), dict(raw["auth"])
        if u.scheme != "https" or not u.hostname or u.path not in ("", "/") or u.query or u.fragment or u.username is not None:
            raise ValueError("vault.yaml：address 必须是 https://主机:端口")
        kind, timeout = auth.pop("type", None), raw.get("timeout", 3)
        need, may = {"token_file": ({"path"}, set()), "approle": ({"role_id", "secret_id_file"}, {"mount"})}.get(kind, (None, set()))
        if need is None or not need <= set(auth) <= need | may or any(not isinstance(v, str) or not v for v in auth.values()):
            raise ValueError("vault.yaml：auth 是 {type: token_file, path: 文件} 或 {type: approle, role_id: 编号, secret_id_file: 文件}。令牌和 secret_id 不写在这里")
        if not _PATH.fullmatch(auth.get("mount", "approle")) or not re.fullmatch(r"[A-Za-z0-9_./-]*", str(raw.get("namespace", ""))):
            raise ValueError("vault.yaml：mount 或 namespace 无效")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 10:
            raise ValueError("vault.yaml：timeout 是 10 秒以内的正数")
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
                for part in r.iter_raw(65536):
                    data += part
                    if len(data) > MAX_ANSWER or time.monotonic() > end:
                        raise BackendError("Vault 的回答过大或过慢")
        except (httpx2.HTTPError, httpx2.InvalidURL, OSError) as e:  # the type only
            raise BackendError(f"无法连接 Vault（{type(e).__name__}）") from None
        try:
            out = json.loads(data) if r.status_code == 200 else {}
        except (ValueError, RecursionError):
            out = None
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
            if status != 200 or not isinstance(auth, dict) or not isinstance(auth.get("client_token"), str) or not isinstance(auth.get("lease_duration"), int):
                raise BackendError(f"Vault 拒绝了 AppRole 登录（{status}）")
            self.token, self.since, self.until = auth["client_token"], now, now + (auth["lease_duration"] * 2 / 3 or 3600)
            return self.token

    def read(self, mount: str, path: str, field: str) -> tuple[str, int, float]:
        """(value, version, time when this version was written)."""
        token = self._login()
        status, out = self._ask("GET", f"/v1/{mount}/data/{path}", token)
        if status == 403 and (new := self._login(token)) != token:
            status, out = self._ask("GET", f"/v1/{mount}/data/{path}", new)
        if status != 200:
            raise BackendError({403: "Vault 的策略不允许读取，或令牌已失效", 404: "Vault 中没有这个条目，或当前版本已删除", 503: "Vault 已封存或不可用"}.get(status, f"Vault 返回 {status}"))
        try:
            data, meta = out["data"]["data"], out["data"]["metadata"]
            version, made = meta["version"], datetime.fromisoformat(re.sub(r"\.\d+", "", meta["created_time"])).timestamp()
            value = data[field]
        except (KeyError, TypeError, ValueError):
            raise BackendError("Vault 的条目中没有这个字段，或挂载点不是 KV v2") from None
        if not isinstance(value, str) or not value or not isinstance(version, int) or meta.get("destroyed") or meta.get("deletion_time"):
            raise BackendError("Vault 中的值为空、不是文字，或已删除")
        return value, version, made


_client: tuple[tuple, Client] | None = None
_lock = threading.Lock()


def client() -> Client:
    """One client for each state of vault.yaml and its CA file, so a change works from the next request without a restart."""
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


def link(name: str, path: str, field: str, allow: list[str], mount: str = "secret", max_age_days: int = 90, tenant: str = "", **meta) -> int:
    """Register a reference, after one successful read. A local entry of this name moves: its encrypted values are erased here.
    Returns the version. An entry that was disabled comes back only with a value that was written to Vault afterwards."""
    if not secretstore.REF.fullmatch(f"vault://{name}") or not _PATH.fullmatch(path) or not _PATH.fullmatch(mount) or not field or not allow:
        raise SecretError("名称、路径、字段或授权无效")
    if bad := set(meta) - secretstore.META:
        raise SecretError(f"未知字段：{sorted(bad)}")
    value, version, made = client().read(mount, path, field)
    now, fp = time.time(), secretstore.fingerprint(value)
    del value
    with db(secretstore.SCHEMA) as c:
        old = c.execute("SELECT * FROM vault WHERE name=?", (name,)).fetchone()
        m = c.execute("SELECT * FROM vault_meta WHERE name=?", (name,)).fetchone()
        was = c.execute("SELECT * FROM vault_ext WHERE name=?", (name,)).fetchone()
        if m and m["tenant"] != tenant:
            raise SecretError("不能改变密钥所属的客户")
        if c.execute("SELECT 1 FROM vault_old WHERE name=? AND fp=? AND fp<>''", (name, fp)).fetchone():
            raise SecretError("这个值已经退役，请在提供方生成新的密钥")
        if old and old["state"] == "disabled" and (made <= was["stopped"] if was else m and m["fp"] == fp):
            raise SecretError("条目已停用。先在提供方吊销，把新值写入 Vault，再登记")
        info = json.loads(m["meta"]) if m else {}
        if old and not was:
            c.execute("UPDATE vault_old SET box=x'', state=CASE state WHEN 'grace' THEN 'moved' ELSE state END WHERE name=?", (name,))
            if m and m["fp"] != fp:
                secretstore._retire(c, old, m["fp"], "leaked" if old["state"] == "disabled" else "moved", 0, info.pop("upstream", ""))
        c.execute("INSERT OR REPLACE INTO vault VALUES(?,x'',?,?,?,'active')", (name, json.dumps(allow), made, max_age_days))
        c.execute("INSERT OR REPLACE INTO vault_meta VALUES(?,'',?,?,?)", (name, tenant, m["created"] if m else now, json.dumps(info | meta, ensure_ascii=False)))
        c.execute("INSERT OR REPLACE INTO vault_ext VALUES(?,?,?,?,?,0)", (name, mount, path, field, version))
    emit("secret_linked", "secrets", name=name, agents=allow, tenant=tenant, path=f"{mount}/{path}#{field}", version=version)
    return version


def add_actions(s) -> None:
    x = s.add_parser("link", help="登记外部 Vault（KV v2）中的条目。值留在 Vault，这里只保存引用。连接写在 $ADSS_HOME/vault.yaml")
    x.add_argument("name")
    x.add_argument("--path", required=True, help="条目在挂载点中的路径，不带 data/")
    x.add_argument("--field", required=True)
    x.add_argument("--mount", default="secret")
    x.add_argument("--agent", action="append", required=True)
    x.add_argument("--max-age", type=int, default=90, help="轮换周期（天）")
    x.add_argument("--tenant", default="")
    for k in sorted(secretstore.META):
        x.add_argument(f"--{k}")
    s.add_parser("link-check", help="登录外部 Vault，逐个读取登记的条目。只显示版本，不显示值")


def _link(a) -> int:
    v = link(a.name, a.path, a.field, a.agent, a.mount, a.max_age, a.tenant, **{k: getattr(a, k) for k in secretstore.META if getattr(a, k)})
    print(f"已登记 {a.name}，Vault 中的版本 {v}")
    return 0


def _check(a) -> int:
    with db(secretstore.SCHEMA) as c:
        linked = [dict(r) for r in c.execute("SELECT * FROM vault_ext ORDER BY name")]
    bad = 0
    for r in linked:
        try:
            print(f"{r['name']}  正常  版本 {client().read(r['mount'], r['path'], r['field'])[1]}")
        except BackendError as e:
            bad += 1
            print(f"{r['name']}  {e}")
    print(f"{len(linked)} 个外部条目，{bad} 个问题")
    return 2 if bad else 0


ACTIONS = {"link": _link, "link-check": _check}
