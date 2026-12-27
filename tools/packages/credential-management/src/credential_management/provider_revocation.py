"""K11 ends a key at OpenAI or Anthropic through their admin interfaces. Nothing here was tried against the real providers, only against a server that answers as their documentation says.

Read on 2026-12-26:
- OpenAI, delete a project API key: https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/projects/subresources/api_keys/methods/delete
  "Deletes an API key from the project, including keys owned by service accounts": users and service accounts have the same call, the service account and its other keys stay.
- OpenAI, retrieve a project API key: the same address with methods/retrieve. Only with include_disabled=true does a revoked key still show, as `inactive` with `deleted_at`.
  `inactive` alone may also mean expired or disabled. A key whose metadata is no longer kept answers 404, like a wrong number: that is no confirmation.
- Anthropic, update and retrieve an API key: https://platform.claude.com/docs/en/api/beta/organization/api_keys/update and …/retrieve
- Anthropic, https://platform.claude.com/docs/en/manage-claude/api-keys: `inactive` can be turned on again, a deleted key is `archived` and that is permanent. So only `archived` counts.
Neither interface is used to make a new key; Anthropic has no call for it.
"""
from __future__ import annotations

import json
import os
import re
import threading
from dataclasses import dataclass

from human_approval import reviewers
from inspection_runtime.data_types import printable
from inspection_runtime.state_store import emit, now_iso
from . import credential_vault, key_matching
from .secret_errors import BackendError, SecretError

# In the code on purpose: who could choose the address would receive the admin key.
HOSTS = {"openai": "https://api.openai.com", "anthropic": "https://api.anthropic.com"}
# Not ANTHROPIC_API_KEY, which the documentation uses for both kinds: an ordinary key stands there on most computers.
ADMIN_KEY = {"openai": "OPENAI_ADMIN_KEY", "anthropic": "ANTHROPIC_ADMIN_KEY"}
AGENT = "provider-revocation"   # the --agent of link-external provider-admin/openai and provider-admin/anthropic
NUMBER = {"openai": re.compile(r"(proj_[A-Za-z0-9_-]{1,100})/(key_[A-Za-z0-9_-]{1,100})"), "anthropic": re.compile(r"()(apikey_[A-Za-z0-9]{1,100})")}
TIMEOUT, MAX_ANSWER = 10.0, 1_000_000
WHY = {401: "管理密钥无效", 403: "管理密钥没有权限", 404: "没有找到这个密钥。编号可能写错，不表示它已吊销", 429: "请求过多，稍后再试"}


@dataclass(frozen=True)
class State:
    name: str
    place: str      # the project or the workspace
    kind: str
    last_used: str
    status: str
    ended: bool     # for good
    hint: str       # the first and last characters of the value, as the provider shows them


def _target(upstream: str) -> tuple[str, str, str]:
    for who, form in NUMBER.items():
        if (m := form.fullmatch(upstream or "")) and key_matching.number(upstream):  # only then a number at two values is noticed
            return who, m[1], m[2]
    raise SecretError("登记的提供方编号不能用于自动吊销（可能没有登记）。OpenAI 写成 proj_…/key_…，Anthropic 写成 apikey_…。其他提供方：在控制台吊销，再运行 confirm-revocation")


def _admin_key(who: str) -> str:
    name = f"provider-admin/{who}"
    if not (value := os.environ.get(ADMIN_KEY[who], "")):
        if name not in {x["name"] for x in credential_vault.externals()}:
            raise SecretError(f"没有管理密钥。设置环境变量 {ADMIN_KEY[who]}，或用 link-external {name} --agent {AGENT} 登记外部 Vault 中的条目")
        value = credential_vault.lease(name, AGENT)[1]
    if not re.fullmatch(r"[\x21-\x7e]{8,4096}", value):  # a line break would start another header
        raise SecretError("管理密钥的格式不对")
    return value


def _http(who: str, admin: str):
    import httpx2
    import ssl
    # As in external_vault.py: no proxy and no .netrc from the environment, and no redirect. Each of them could carry the admin key to another host.
    head = {"Authorization": f"Bearer {admin}"} if who == "openai" else {"x-api-key": admin, "anthropic-version": "2026-10-21"}
    return httpx2.Client(base_url=HOSTS[who], verify=ssl.create_default_context(), trust_env=False, follow_redirects=False, timeout=TIMEOUT, headers=head | {"Accept-Encoding": "identity"})


def _receive(http, method: str, path: str, body: dict | None) -> bytes:
    """The time limits of the client are for one read. A server that sends a byte now and then would never reach them, so another thread waits for the answer."""
    import httpx2
    got, end = [], BackendError("提供方的回答过大或过慢")

    def ask() -> None:
        data = bytearray()
        try:
            with http.stream(method, path, json=body) as r:
                if r.status_code != 200:
                    raise BackendError(f"提供方返回 {r.status_code}" + (f"：{WHY[r.status_code]}" if r.status_code in WHY else ""))
                for part in r.iter_raw():
                    data += part
                    if len(data) > MAX_ANSWER:
                        raise end
            got.append(bytes(data))
        except (httpx2.HTTPError, httpx2.InvalidURL, OSError) as e:  # the type only
            got.append(BackendError(f"没有得到提供方的回答（{type(e).__name__}）"))
        except BaseException as e:  # raised again below, in the thread of the caller
            got.append(e)
    t = threading.Thread(target=ask, daemon=True)
    t.start()
    t.join(2 * TIMEOUT)
    out = got[0] if got else end
    if isinstance(out, BaseException):
        raise out
    return out


def _ask(http, method: str, path: str, body: dict | None = None) -> dict:
    """The answer to a request that worked. The text of an error is never shown: it is from outside and could repeat what was sent."""
    data = _receive(http, method, path, body)
    try:
        out = json.loads(data)
    except (ValueError, RecursionError):
        out = None
    if not isinstance(out, dict):
        raise BackendError("提供方的回答无法读取")
    return out


def _path(who: str, project: str, key: str) -> str:
    return f"/v1/organization/projects/{project}/api_keys/{key}" if who == "openai" else f"/v1/organizations/api_keys/{key}"


def _read(http, who: str, project: str, key: str) -> State:
    out = _ask(http, "GET", _path(who, project, key) + ("?include_disabled=true" if who == "openai" else ""))
    kind, known = (out.get("object"), {"active", "inactive"}) if who == "openai" else (out.get("type"), {"active", "inactive", "archived", "expired"})
    status = out.get("status")
    if out.get("id") != key or kind != {"openai": "organization.project.api_key", "anthropic": "api_key"}[who] or not isinstance(status, str) or status not in known:
        raise BackendError("提供方的回答不是这个密钥的状态")
    part = lambda name: out[name] if isinstance(out.get(name), dict) else {}
    text = lambda x: printable(x, 120) if isinstance(x, str) and x else "没有给出"
    if who == "anthropic":  # it does not say when a key was used
        hint = text(out.get("partial_key_hint"))
        return State(text(out.get("name")), text(part("scope").get("workspace_id") or part("scope").get("type")), text(out.get("key_type")), "没有给出", status, status == "archived", hint)
    used, gone = (x if type(x) is int and 0 < x < 1e11 else 0 for x in (out.get("last_used_at"), out.get("deleted_at")))
    return State(text(out.get("name")), project, text(part("owner").get("type")), now_iso(used)[:16] + " UTC" if used else "没有给出", status, status == "inactive" and gone > 0, text(out.get("redacted_value")))


def _end(http, who: str, project: str, key: str) -> None:
    if who == "anthropic":
        _ask(http, "POST", _path(who, project, key), {"status": "archived"})  # what it says is not used: the state is read afterwards
    elif (out := _ask(http, "DELETE", _path(who, project, key))).get("deleted") is not True or out.get("id") != key:
        raise BackendError("提供方没有确认删除")


def revoke(item: str) -> str:
    """Show the key as the provider sees it, let the person at the terminal confirm, end it, and read the state again. Returns "" only when the provider shows that the
    key ended for good, else the reason why this is not known; then it stays in the list of open revocations. So does every item of an entry in the external Vault, until a person confirms it. `item`: a number of that list, or the name of a disabled entry."""
    reviewers.here("在提供方吊销密钥", *credential_vault.REVOKERS)
    old = credential_vault.revocation(item)
    if old["doubt"]:  # it could end a healthy key, and report the leaked one as revoked
        raise SecretError(f"{old['doubt']}。没有联系提供方。在提供方控制台按值的首尾找到这个密钥并吊销，再运行 confirm-revocation {item}")
    who, project, key = _target(old["upstream"])
    with _http(who, _admin_key(who)) as http:
        now = _read(http, who, project, key)
        print(f"条目 {old['name']}，提供方 {who}\n  名称 {now.name}\n  值的首尾 {now.hint}\n  编号 {key.partition('_')[0]}_…{key[-4:]}\n  项目或工作区 {now.place}\n  类型 {now.kind}\n  最后使用 {now.last_used}\n  状态 {now.status}")
        if old["used_by"]:
            print(f"  注意：正在使用的条目 {'、'.join(old['used_by'])} 是同一个密钥，吊销后也会失效")
        for p in old["places"]:
            print(f"  使用位置 {p['id']}  {p['name']}  {p['platform']}  {p['purpose']}  负责人 {p['owner']}")
        if now.ended:  # an earlier call whose answer was lost, or somebody did it in the console. Or the number is the one of an older key: only a person can see that
            if not reviewers.human_confirms(item, "提供方显示这个密钥已经吊销。对照名称和值的首尾：它是要吊销的那个密钥时才确认。编号写错时，泄露的密钥仍然有效。"):
                raise SecretError("没有得到终端前的人确认，没有记为已吊销")
            return _finish(old, credential_vault.begin_revocation(item, old["upstream"]), who, "")
        if not reviewers.human_confirms(item, "对照名称和值的首尾，确认它是要吊销的那个密钥。吊销后不能恢复，使用它的程序会立即失败。"):
            raise SecretError("没有得到终端前的人确认，没有吊销")
        number = credential_vault.begin_revocation(item, old["upstream"])  # before the call: whatever happens to this program, the work is on the list
        try:
            _end(http, who, project, key)
            now = _read(http, who, project, key)
            why = "" if now.ended else f"提供方显示的状态是 {now.status}，不是永久吊销"
        except BackendError as e:
            why = str(e)
    return _finish(old, number, who, why)


def _finish(old: dict, number: str, who: str, why: str) -> str:
    if not why and old["external"]:
        why = f"提供方显示编号 {credential_vault.shown_number(old['upstream'])} 已永久吊销，但{credential_vault.BY_A_PERSON} {number}"
    if why:
        emit("provider_revocation_unconfirmed", "secrets", name=old["name"], old=number, provider=who, reason=why)
    else:
        credential_vault.confirm_revoked(number, "provider")
    return why
