"""K07 signed notices to chat robots about requests that wait for a person. A notice carries a link, the tool, the risk level and the agent, never an argument.

An error here never approves anything, and the gateway never waits for a robot.

Approval through a chat callback (a button on a card in Feishu, DingTalk, WeCom or Slack) is NOT offered, for four reasons. A card cannot
show the full arguments, so people would approve what they have not read. A callback proves that the chat platform sent it, not that this
person logged in here: a chat account, a bot token or a wrongly checked signature would be enough. Agents often have tools for the same
chat, so an agent could reach its own approval. And copies of the arguments would stay in the chat history. So a notice carries a link only.
"""
from __future__ import annotations

import asyncio
import base64
import hmac
import html
import logging
import time
from collections import deque
from urllib.parse import quote_plus, urlencode

from inspection_runtime.data_types import printable
from inspection_runtime.state_store import canonical, db, emit
from .approval_rules import SIGNED, Config, ConfigError, target_ok
from .call_gateway import State
from .other_tools import vault

LOG = logging.getLogger("tool_gateway.approval_notices")
AGENT = "approvals"               # the name under which this service leases its secrets from the vault
NOTICES_PER_MINUTE = 15           # for each channel. Robots of DingTalk and WeCom accept 20
TRIES = 5
SCHEMA = "CREATE TABLE IF NOT EXISTS gate_notices(id TEXT, channel TEXT, tries INTEGER, done INTEGER, next REAL, PRIMARY KEY(id, channel))"


def message(kind: str, n: dict, secret: str, now: float) -> tuple[bytes, dict, dict]:
    """(body, headers, query) for one robot. n: tool, risk, agent, link."""
    text = f"ADSS 审批：{n['agent']} 请求调用 {n['tool']}（{n['risk']}）。请登录后查看并决定：{n['link']}"
    head, query = {"Content-Type": "application/json; charset=utf-8"}, {}
    mac = lambda key, msg: hmac.digest(key.encode(), msg, "sha256")
    if kind == "generic":
        body = {"event": "approval_request", **n}
        raw, ts = canonical(body).encode(), str(int(now))
        return raw, head | {"X-ADSS-Timestamp": ts, "X-ADSS-Signature": "sha256=" + mac(secret, ts.encode() + b"." + raw).hex()}, {}
    if kind == "feishu":  # the key is time and secret, the message is empty
        ts = str(int(now))
        body = {"timestamp": ts, "sign": base64.b64encode(mac(f"{ts}\n{secret}", b"")).decode(), "msg_type": "text", "content": {"text": text}}
    elif kind == "dingtalk":
        ts = str(round(now * 1000))
        query = {"timestamp": ts, "sign": base64.b64encode(mac(secret, f"{ts}\n{secret}".encode())).decode()}
        body = {"msgtype": "text", "text": {"content": text}}
    elif kind == "wecom":
        body = {"msgtype": "text", "text": {"content": text}}
    else:
        body = {"text": html.escape(text, quote=False), "unfurl_links": False, "unfurl_media": False}  # & < > start a link or a mention
    return canonical(body).encode(), head, query


def _post(url: str, body: bytes, head: dict) -> None:
    import httpx2
    r = httpx2.post(url, content=body, headers=head, timeout=5, follow_redirects=False)  # a redirect would take the link elsewhere
    if not 200 <= r.status_code < 300:
        raise RuntimeError(f"HTTP {r.status_code}")
    try:
        answer = r.json()
    except ValueError:
        return  # Slack answers with the text ok
    if isinstance(answer, dict) and (code := answer.get("errcode", answer.get("code", 0))) not in (0, None):
        raise RuntimeError(f"返回码 {printable(str(code), 20)}")  # robots report an error with status 200


class Notifier:
    """Looks for new requests by itself. The gateway knows nothing of it, so a slow or broken robot cannot hold up or change a decision."""

    def __init__(self, cfg: Config, post=_post):
        self.cfg, self.post, self.sent = cfg, post, {}

    def once(self) -> None:
        state = State()
        with db(write=False) as c:
            ready = c.execute("SELECT 1 FROM sqlite_master WHERE name='gate_notices'").fetchone()
        if not ready:
            with db(SCHEMA):
                pass
        with db(write=False) as c:  # most rounds find nothing new. They take no write lock from the gateway
            known = {(r["id"], r["channel"]): r for r in c.execute("SELECT * FROM gate_notices")}
        for n, ch in enumerate(self.cfg.notify):
            name, window = f"{n}:{ch['type']}", self.sent.setdefault(n, deque())
            for rid, d, _ in state.pending():
                now = time.time()
                while window and window[0] < now - 60:
                    window.popleft()
                if len(window) >= NOTICES_PER_MINUTE:
                    break
                row = known.get((rid, name))
                tries = row["tries"] if row else 0
                if row and (row["done"] or tries >= TRIES or row["next"] > now):
                    continue
                with db() as c:
                    c.execute("INSERT OR REPLACE INTO gate_notices VALUES(?,?,?,0,?)", (rid, name, tries + 1, now + 15 * 2 ** tries))
                window.append(now)
                if drill := state.drill(rid):  # the page shows it first. Another risk level here would give the test away
                    d = drill[0]
                try:
                    self.send(ch, {"tool": printable(d["tool"], 80), "risk": d["risk"], "agent": printable(d["agent"], 80), "link": f"{self.cfg.url}/r/{rid}"}, now)
                    with db() as c:
                        c.execute("UPDATE gate_notices SET done=1 WHERE id=? AND channel=?", (rid, name))
                except Exception as e:  # never the text of the error: it can hold the address, and that is a credential
                    LOG.warning("通知失败（%s）：%s", name, type(e).__name__)
                    if tries + 1 == TRIES:
                        emit("approval_notice_failed", "gate", id=rid, channel=name, error=type(e).__name__)

    def send(self, ch: dict, n: dict, now: float) -> None:
        url, secret = (vault().resolve(ch.get(k) or "", AGENT) for k in ("url", "secret"))
        if not target_ok(url) or ch["type"] in SIGNED and not secret:
            raise ConfigError("通知地址必须是 https")
        body, head, query = message(ch["type"], n, secret, now)
        self.post(url + (("&" if "?" in url else "?") + urlencode(query, quote_via=quote_plus) if query else ""), body, head)

    async def run(self) -> None:
        while True:
            try:
                await asyncio.to_thread(self.once)
            except Exception as e:
                LOG.error("通知出错：%s", type(e).__name__)
            await asyncio.sleep(2)
