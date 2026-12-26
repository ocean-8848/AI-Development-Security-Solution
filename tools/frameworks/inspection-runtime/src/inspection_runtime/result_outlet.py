"""The results of every check, on their way to other systems: a file, a signed webhook, Kafka, and a ticket for each serious finding.

A check hands over one envelope. It is written to a table on this computer first and sent after that, so a receiver that is down never stops a check. What was not
delivered goes out with the next check, or with `python -m inspection_runtime.result_outlet send`. The same envelope can arrive twice: its `id` stays the same, and the
receiver drops the second one by it. RESULT_OUTLET names the configuration, see tools/examples/result-outlet.yaml. Without it nothing is kept and nothing is sent.

Code never leaves here: an envelope says which rule failed in which line, not what the line is, because a hole that is not repaired yet is confidential."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from urllib.parse import quote, urlsplit

from . import code_owners, config_files
from .data_types import Finding, Severity, printable
from .state_store import canonical, db, emit, in_transaction, now_iso, rows, sha
from .tool_links import optional_package

SCHEMA = """CREATE TABLE IF NOT EXISTS result_outbox(n INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT, sink TEXT, body TEXT, state TEXT, tries INTEGER, due REAL, note TEXT, at REAL, UNIQUE(id, sink));
CREATE TABLE IF NOT EXISTS result_findings(id TEXT PRIMARY KEY, tool TEXT, object TEXT, source TEXT, file TEXT, basis TEXT, state TEXT, ticket TEXT, first REAL, last REAL);"""
SINKS = ("file", "webhook", "kafka", "tickets")
ACTIONS = ("open", "still_open", "close")
MAX_TRIES = 20            # answers with an error. A receiver that does not answer at all is tried for ever
LEASE, WAIT = 60, 5       # seconds: one process sends a row at a time; how long a check waits for a receiver
REFUSED = (400, 404, 410, 413, 422)  # the same body will not be accepted later either


class NotSent(RuntimeError):
    """`final`: the receiver said no to this content. `counts`: the receiver answered."""

    def __init__(self, why: str, final: bool = False, counts: bool = True):
        super().__init__(why)
        self.final, self.counts = final, counts


# ---------- the envelope ----------

def finding_id(tool: str, target: str, local: str) -> str:
    return sha(f"{tool}|{target}|{local}")[:20]


def envelope(run: str, tool: str, target: str, result: str, findings: list[dict], version: str = "", covered: tuple[str, ...] = ("rule",), **more) -> dict:
    """What every tool sends. `findings`: id, rule, severity, title, file, line, control, owner, owner_from, source.
    `covered`: the sources that looked at everything in this run. Only their findings can disappear."""
    return {"envelope_version": 1, "id": run, "time": now_iso(), "tool": tool, "object": printable(target, 300), "version": version, "result": result, "covered": list(covered), "findings": findings, **more}


def _commit(top: Path) -> str:
    r = subprocess.run(["git", "-C", str(top), "-c", "core.fsmonitor=false", "describe", "--always", "--abbrev=40", "--exclude=*", "--dirty"], capture_output=True, text=True, timeout=30)
    return r.stdout.strip() if not r.returncode else ""


def from_check(run: str, tool: str, target: str, result: str, findings: list[Finding], version: str = "", **more) -> dict:
    """The envelope of a check of files or settings. In a repository the owners come from its CODEOWNERS, and the version is its commit.
    The number of a finding has no line in it, so it stays when lines above it change."""
    try:
        place = Path(target)
        top = code_owners.repository(place) if place.exists() else None
        found = (top, text) if top and (text := code_owners.text_of(top)) else None
        version = version or (_commit(top) if top else "")
        base = place.resolve() if place.is_dir() else place.resolve().parent
    except (OSError, ValueError, subprocess.SubprocessError):
        found, base = None, Path(".")
    out, seen = [], {}
    for f in findings:
        key = f"{f.rule}|{f.file}|{' '.join(f.evidence.split())}"
        seen[key] = seen.get(key, 0) + 1
        who = []
        if found and (p := base / f.file).is_relative_to(found[0]):
            who = code_owners.owners(found[1], p.relative_to(found[0]).as_posix())
        out.append({"id": finding_id(tool, target, f"{key}|{seen[key]}"), "rule": f.rule, "severity": f.severity.name, "title": printable(f.title), "file": printable(f.file, 300), "line": f.line,
                    "control": f.control, "owner": " ".join(who), "owner_from": "code_owners" if who else "", "source": "rule"})
    return envelope(run, tool, target, result, out, version, **more)


# ---------- the configuration ----------

@config_files.named
def load(path: Path) -> dict:
    d = config_files.mapping(path)
    if bad := set(d) - set(SINKS):
        raise ValueError(f"未知的出口：{'、'.join(map(str, bad))}。可以写 {'、'.join(SINKS)}")
    if not d:
        raise ValueError("没有写任何出口")
    if w := d.get("webhook"):
        _address(w["url"])
        if len(os.environ.get(w["secret_env"], "")) < 16:
            raise ValueError(f"webhook 的签名密钥要放在变量 {w['secret_env']} 中，至少 16 个字符")
    if k := d.get("kafka"):
        if not k["topic"] or not isinstance(k["config"], dict):
            raise ValueError("kafka 要有 topic 和 config")
    if t := d.get("tickets"):
        if not t.get("open") or set(t) - {*ACTIONS, "id_field", "least"}:
            raise ValueError(f"tickets 要有 open，还可以写 still_open、close、id_field 和 least")
        t["least"] = Severity[str(t.get("least", "high")).upper()]
        for a in ACTIONS:
            if t.get(a):
                _address(t[a]["url"])
    return d


def _address(url: str) -> None:
    u = urlsplit(str(url))
    if not u.hostname or u.username or u.scheme != "https" and not (u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost")):
        raise ValueError(f"地址必须是 https，并且不能带账号：{u.hostname or url}")


# ---------- keep ----------

def _put(c, id_: str, sink: str, body: dict) -> None:
    c.execute("INSERT OR IGNORE INTO result_outbox(id, sink, body, state, tries, due, note, at) VALUES(?,?,?,'waiting',0,0,'',?)", (id_, sink, canonical(body), time.time()))


def keep(cfg: dict, env: dict, basis: dict[str, str]) -> None:
    """The envelope for each sink, and which findings are new, still there or gone. `basis`: file -> what was looked at in it."""
    now, mine = time.time(), {f["id"]: f for f in env["findings"]}
    with db(SCHEMA) as c:
        old = {r["id"]: r for r in rows(c.execute("SELECT * FROM result_findings WHERE tool=? AND object=? AND state='open'", (env["tool"], env["object"])))}
        # A finding is closed by a later run that looked and did not find it. Models do not say the same twice, so theirs also needs a change in the file
        gone = [r for i, r in old.items() if i not in mine and r["source"] in env["covered"] and (r["source"] == "rule" or basis.get(r["file"], "") != r["basis"])]
        for r in gone:
            c.execute("UPDATE result_findings SET state='closed', last=? WHERE id=?", (now, r["id"]))
        for i, f in mine.items():
            c.execute("INSERT INTO result_findings VALUES(?,?,?,?,?,?,'open','',?,?) ON CONFLICT(id) DO UPDATE SET state='open', last=excluded.last, basis=excluded.basis",
                      (i, env["tool"], env["object"], f["source"], f["file"], basis.get(f["file"], ""), now, now))
        env["closed"] = sorted(r["id"] for r in gone)
        for sink in SINKS[:3]:
            if cfg.get(sink):
                _put(c, env["id"], sink, env)
        if t := cfg.get("tickets"):
            about = {k: env[k] for k in ("tool", "object", "version")} | {"link": env.get("link", "")}
            for i, f in mine.items():
                if Severity[f["severity"]] >= t["least"]:
                    _put(c, f"{env['id']}:{i}", "tickets", {"action": "still_open" if i in old else "open", **about, **f})
            for r in gone:
                _put(c, f"{env['id']}:{r['id']}", "tickets", {"action": "close", **about, "id": r["id"]})


def publish(make: Callable[[], dict], basis: dict[str, str] | None = None) -> None:
    """The one call of a check; `make` returns its envelope and is not asked when there is no outlet. Whatever goes wrong here is said on stderr; the check keeps its own result."""
    if not (name := os.environ.get("RESULT_OUTLET")):
        return
    try:
        cfg = load(Path(name))
        keep(cfg, make(), basis or {})
        if not in_transaction():  # the caller holds the database: the next check sends it
            send(cfg)
    except Exception as e:  # noqa: BLE001 - a check must not fail because its result cannot be sent
        print(f"检查结果没有送出：{printable(str(e) or type(e).__name__, 300)}", file=sys.stderr)


# ---------- send ----------

def signature(secret: str, id_: str, at: str, body: bytes) -> str:
    """As in Standard Webhooks and in GitLab 19: the number, the time and the body are signed, so none of them can be changed or sent again later."""
    key = base64.b64decode(secret[6:]) if secret.startswith("whsec_") else secret.encode()
    return "v1," + base64.b64encode(hmac.new(key, f"{id_}.{at}.".encode() + body, hashlib.sha256).digest()).decode()


def _call(method: str, url: str, headers: dict, body: bytes):
    import httpx2
    try:
        r = httpx2.request(method, url, content=body, headers={"content-type": "application/json", **headers}, timeout=WAIT, follow_redirects=False)
    except httpx2.HTTPError as e:
        raise NotSent(f"没有连上：{type(e).__name__}", counts=False) from e
    if not 200 <= r.status_code < 300:
        raise NotSent(f"返回 {r.status_code}", final=r.status_code in REFUSED)
    return r


def _to_file(cfg: str, id_: str, body: str) -> None:
    import fcntl
    p = Path(cfg).expanduser()
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(os.open(p, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600), "a", encoding="utf-8") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.write(body + "\n")


def _to_webhook(cfg: dict, id_: str, body: str) -> None:
    at, data = str(int(time.time())), body.encode()
    _call("POST", cfg["url"], {"webhook-id": id_, "webhook-timestamp": at, "webhook-signature": signature(os.environ[cfg["secret_env"]], id_, at, data)}, data)


def _to_kafka(cfg: dict, id_: str, body: str) -> None:
    """One message, waited for. The key is the number of the envelope. Tested with a stand-in for the producer, never with a real Kafka."""
    with optional_package("confluent-kafka"):
        from confluent_kafka import Producer
    answers = []
    p = Producer({"client.id": "result-outlet", "enable.idempotence": True, **cfg["config"]})
    p.produce(cfg["topic"], value=body.encode(), key=id_.encode(), on_delivery=lambda err, msg: answers.append(err))
    if p.flush(WAIT) or not answers:
        raise NotSent("Kafka 没有在时限内确认", counts=False)
    if answers[0] is not None:
        raise NotSent(f"Kafka 拒绝：{printable(str(answers[0]), 200)}")


def _fill(x, values: dict[str, str], address: bool = False):
    """`{field}` in a template. The values come from a repository that anybody can write to: one line, no backtick, and no more fields inside them."""
    if isinstance(x, dict):
        return {k: _fill(v, values) for k, v in x.items()}
    if isinstance(x, list):
        return [_fill(v, values) for v in x]
    if not isinstance(x, str):
        return x
    clean = lambda v: quote(v, safe="") if address else printable(v, 300).replace("`", "'")
    return re.sub(r"\{(\w+)\}", lambda m: clean(values[m[1]]) if m[1] in values else m[0], x)


def _to_tickets(cfg: dict, id_: str, body: str) -> None:
    f = json.loads(body)
    if not (t := cfg.get(f["action"])):
        return
    with db(SCHEMA, write=False) as c:
        got = c.execute("SELECT ticket FROM result_findings WHERE id=?", (f["id"],)).fetchone()
    values = {k: str(v) for k, v in f.items()} | {"ticket": got["ticket"] if got else ""}
    if f["action"] != "open" and not values["ticket"] and "{ticket}" in json.dumps(t):
        return  # the ticket was never made
    headers = {k: os.environ[v[4:]] if str(v).startswith("env:") else str(v) for k, v in (t.get("headers") or {}).items()}
    r = _call(t.get("method", "POST"), _fill(t["url"], values, address=True), headers, json.dumps(_fill(t.get("body") or {}, values), ensure_ascii=False).encode())
    if f["action"] == "open" and cfg.get("id_field"):
        try:
            number = str(r.json()[cfg["id_field"]])
        except (ValueError, KeyError, TypeError) as e:
            raise NotSent(f"回答中没有工单编号 {cfg['id_field']}", final=True) from e  # it was made: asking again would make another one
        with db(SCHEMA) as c:
            c.execute("UPDATE result_findings SET ticket=? WHERE id=?", (number, f["id"]))


def _claim(sink: str, now: float) -> dict | None:
    """The oldest row of a sink. While it waits for its next try the newer ones wait too, so a ticket is never closed before it was opened."""
    with db(SCHEMA) as c:
        got = rows(c.execute("SELECT * FROM result_outbox WHERE sink=? AND state='waiting' ORDER BY n LIMIT 1", (sink,)))
        if not got or got[0]["due"] > now:
            return None
        c.execute("UPDATE result_outbox SET due=? WHERE n=?", (now + LEASE, got[0]["n"]))
        return got[0]


def send(cfg: dict, limit: int = 200) -> int:
    """What is due, oldest first. A sink that fails is left alone until its next try. Returns how many were delivered."""
    done, to = 0, {"file": _to_file, "webhook": _to_webhook, "kafka": _to_kafka, "tickets": _to_tickets}
    for sink in SINKS:
        for _ in range(limit if cfg.get(sink) else 0):
            now = time.time()
            if not (j := _claim(sink, now)):
                break
            try:
                to[sink](cfg[sink], j["id"], j["body"])
                state, note, due, tries = "sent", "", 0, j["tries"]
            except Exception as e:  # noqa: BLE001 - one receiver must not stop the others
                counts, final = not isinstance(e, NotSent) or e.counts, isinstance(e, NotSent) and e.final
                tries = j["tries"] + counts
                state = "refused" if final or tries >= MAX_TRIES else "waiting"
                note, due = printable(str(e) or type(e).__name__, 300), now + min(30 * 2 ** min(tries, 7), 3600)
            with db(SCHEMA) as c:  # the content of a delivered row is not needed any more
                c.execute("UPDATE result_outbox SET state=?, note=?, due=?, tries=?, body=CASE ? WHEN 'sent' THEN '' ELSE body END WHERE n=?", (state, note, due, tries, state, j["n"]))
            if state == "refused":
                emit("result_undelivered", "outlet", id=j["id"], sink=sink, note=note)
            elif state == "waiting":
                print(f"检查结果暂时没有送到 {sink}：{note}。已经保存，下一次检查时补发", file=sys.stderr)
                break
            else:
                done += 1
    return done


def catch_up() -> None:
    """For a service: what is due goes out also when there is nothing to check."""
    if name := os.environ.get("RESULT_OUTLET"):
        try:
            send(load(Path(name)))
        except Exception as e:  # noqa: BLE001 - as in publish
            print(f"检查结果没有送出：{printable(str(e) or type(e).__name__, 300)}", file=sys.stderr)


def status() -> list[dict]:
    with db(SCHEMA) as c:
        return rows(c.execute("SELECT sink, state, count(*) AS n, max(note) AS note FROM result_outbox GROUP BY sink, state ORDER BY sink, state"))


def again() -> int:
    """For a person who has repaired the receiver: everything that was refused or waits is due now."""
    with db(SCHEMA) as c:
        return c.execute("UPDATE result_outbox SET state='waiting', due=0, tries=0 WHERE state='refused' OR state='waiting'").rowcount


def main(argv: list[str]) -> int:
    if argv not in (["send"], ["status"], ["retry"]):
        print("用法：python -m inspection_runtime.result_outlet send|status|retry\nsend 补发到期的结果，status 查看数量，retry 把被拒绝的结果也重新发送", file=sys.stderr)
        return 3
    try:
        if argv != ["status"]:
            cfg = load(Path(os.environ["RESULT_OUTLET"])) if os.environ.get("RESULT_OUTLET") else None
            if not cfg:
                raise ValueError("没有设置变量 RESULT_OUTLET：它写出口配置文件的位置")
            if argv == ["retry"]:
                again()
            print(f"送出 {send(cfg)} 条")
    except (OSError, ValueError, KeyError) as e:
        print(f"错误：{printable(str(e), 600)}", file=sys.stderr)
        return 3
    left = status()
    for r in left:
        print(f"{r['sink']}\t{ {'waiting': '等待', 'sent': '已送出', 'refused': '被拒绝'}[r['state']]}\t{r['n']}\t{r['note']}")
    return 1 if any(r["state"] != "sent" for r in left) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
