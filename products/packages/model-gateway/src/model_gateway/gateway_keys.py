"""K06 the keys of one person: stop all of them with one command and look whether they are dead, here and in a LiteLLM behind it.

Here the access of the person is stopped, so every token that they have or get is refused. LiteLLM is asked through its management interface:
GET /key/list and POST /key/block, read in its documentation and source on 2026-12-26 (docs.litellm.ai/docs/proxy/virtual_keys).
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlsplit

from conversation_records import conversation_sessions
from execution_control import stop_reasons
from human_approval import reviewers
from inspection_runtime.data_types import printable
from inspection_runtime.state_store import db, emit, rows
from .other_tools import vault

KIND, ROLES, READER = "gateway_user", ("security", "admin"), "adss-model-gateway"
SCHEMA = "CREATE TABLE IF NOT EXISTS gw_backend_keys(user TEXT, key_hash TEXT, case_id TEXT, PRIMARY KEY(user, key_hash))"  # the keys that this tool blocked, and no others


class BackendError(RuntimeError):
    pass


@dataclass
class LiteLLM:
    url: str
    admin_key: str  # vault:// reference

    def __post_init__(self):
        u = urlsplit(self.url)
        if u.scheme != "https" and u.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise BackendError("LiteLLM 的地址必须是 https，或者在本机")
        if not self.admin_key.startswith("vault://"):
            raise BackendError("管理密钥写成 vault://<名称>，先保存它：credential-management put <名称> --agent adss-model-gateway")

    def _call(self, method: str, path: str, **kw) -> dict:
        import httpx2
        try:
            r = httpx2.request(method, self.url.rstrip("/") + path, headers={"Authorization": f"Bearer {vault().resolve(self.admin_key, READER)}"}, timeout=15, **kw)
            if r.status_code != 200:
                raise BackendError(f"LiteLLM 返回 {r.status_code}")
            got = r.json()
        except (httpx2.HTTPError, ValueError, vault().SecretError) as e:
            raise BackendError(f"无法使用 LiteLLM 的管理接口：{type(e).__name__}") from e
        if not isinstance(got, dict):
            raise BackendError("LiteLLM 返回的格式无法识别")
        return got

    def keys(self, user: str) -> dict[str, bool]:
        """hash of each key of this person -> blocked."""
        out, page = {}, 1
        while page <= 100:
            got = self._call("GET", "/key/list", params={"user_id": user, "return_full_object": "true", "size": 100, "page": page})
            for k in got.get("keys") if isinstance(got.get("keys"), list) else [None]:
                if not isinstance(k, dict) or not isinstance(k.get("token"), str):
                    raise BackendError("LiteLLM 返回的密钥清单无法识别")
                if k.get("user_id") == user:
                    out[k["token"]] = k.get("blocked") is True
            if page >= int(got.get("total_pages") or 1):
                return out
            page += 1
        raise BackendError("密钥过多，没有读完")

    def block(self, key: str, on: bool) -> None:
        self._call("POST", "/key/block" if on else "/key/unblock", json={"key": key})


def backend(url: str = "", admin_key: str = "") -> LiteLLM | None:
    url = url or os.environ.get("ADSS_LITELLM_URL", "")
    return LiteLLM(url, admin_key or os.environ.get("ADSS_LITELLM_ADMIN_KEY", "")) if url else None


def blocked(user: str) -> list[str]:
    """Why the gateway refuses this person. It asks at every request, so a token that is still valid does not help."""
    with db(SCHEMA):
        return stop_reasons.reasons(KIND, user)


def _person(user: str) -> str:
    """An alert only has the pseudonym. The command works on it without showing who it is."""
    return conversation_sessions.person_of(user) if user.startswith("员工-") else user


def block(user: str, by: str, reason: str, case: str = "", to: LiteLLM | None = None) -> list[str]:
    """Stop every key of one person. Returns what is still open, see open_keys()."""
    reviewers.require(by, "停用一个人的网关密钥", *ROLES)
    if not reason.strip():
        raise ValueError("需要写明原因")
    user = _person(user)
    with db(SCHEMA):
        stop_reasons.add(KIND, user, reason, case)
    done, wrong = 0, ""
    if to:
        try:
            for key, off in to.keys(user).items():
                if not off:
                    to.block(key, True)
                    done += 1
                    with db(SCHEMA) as c:
                        c.execute("INSERT OR REPLACE INTO gw_backend_keys VALUES(?,?,?)", (user, key, case))
        except BackendError as e:  # the gateway here is closed already; the rest stays open and is said so
            wrong = str(e)
    left = open_keys(user, to)
    emit("gateway_keys_blocked", "modelgw", subject=conversation_sessions.pseudonym(user), user=by, reason=printable(reason), backend=bool(to), keys=done, verified=not left, error=wrong)
    return left


def open_keys(user: str, to: LiteLLM | None = None) -> list[str]:
    """Look again: what of this person still works. Empty: nothing."""
    user = _person(user)
    left = [] if blocked(user) else ["本网关仍然接受这个人的令牌"]
    if to:
        try:
            left += [f"LiteLLM 中的密钥 {k[:8]}… 仍然可用" for k, off in to.keys(user).items() if not off]
        except BackendError as e:
            left.append(f"没有核实 LiteLLM 中的密钥：{e}")
    return left


def unblock(user: str, by: str, case: str = "", to: LiteLLM | None = None) -> list[str]:
    """Take back the reason of this case, or the ones given by hand. Keys in LiteLLM that somebody else blocked stay blocked. Returns the reasons that are left."""
    reviewers.require(by, "恢复一个人的网关密钥", *ROLES)
    user = _person(user)
    with db(SCHEMA) as c:
        left = stop_reasons.lift(KIND, user, case)
        mine = [] if left else rows(c.execute("SELECT key_hash FROM gw_backend_keys WHERE user=?", (user,)))
    if mine and not to:
        left = ["LiteLLM 中的密钥仍然停用：没有配置它的地址（--litellm）"]
    for r in mine if to else []:
        to.block(r["key_hash"], False)
        with db(SCHEMA) as c:
            c.execute("DELETE FROM gw_backend_keys WHERE user=? AND key_hash=?", (user, r["key_hash"]))
    emit("gateway_keys_unblocked", "modelgw", subject=conversation_sessions.pseudonym(user), user=by, left=left)
    return left


def arguments(p) -> None:
    s = p.add_subparsers(dest="step", required=True)
    for name, text in (("block", "停用一个人的全部网关密钥，并核实已经失效"), ("status", "核实一个人的密钥是否都已经失效"), ("unblock", "调查结束后恢复")):
        x = s.add_parser(name, help=text)
        x.add_argument("--user", required=True, help="人员编号，或告警中的化名")
        x.add_argument("--by", required=True, help="安全人员，本人在终端登录")
        x.add_argument("--litellm", default="", help="LiteLLM 的地址，默认读取 ADSS_LITELLM_URL")
        x.add_argument("--admin-key", default="", help="它的管理密钥，写成 vault://<名称>，默认读取 ADSS_LITELLM_ADMIN_KEY")
        if name == "block":
            x.add_argument("--reason", required=True)


def run(a) -> int:
    reviewers.login(a.by)
    to = backend(a.litellm, a.admin_key)
    if a.step == "unblock":
        left = unblock(a.user, a.by, to=to)
        print(f"还有其他停用原因：{'；'.join(printable(x, 200) for x in left)}" if left else "已恢复")
        return 1 if left else 0
    if a.step == "status":
        reviewers.require(a.by, "核实一个人的网关密钥", *ROLES)
    left = block(a.user, a.by, a.reason, to=to) if a.step == "block" else open_keys(a.user, to)
    print("\n".join(left) if left else "这个人的密钥都已失效" + ("（本网关和 LiteLLM）" if to else "（本网关）"))
    if not to:
        print("没有配置 LiteLLM。使用它时加上 --litellm 和 --admin-key，否则它的密钥没有停用")
    return 1 if left else 0
