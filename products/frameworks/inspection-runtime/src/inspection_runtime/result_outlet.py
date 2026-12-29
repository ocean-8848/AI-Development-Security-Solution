"""The results of every check, on their way to other systems: a file, a signed webhook, Kafka, and a ticket for each serious finding.

A check hands over one envelope. It is written to a table on this computer first and sent after that, so a receiver that is down never stops a check. What was not
delivered goes out with the next check, or with `python -m inspection_runtime.result_outlet send`. The table has an upper limit, and what waits for a day or does not fit is an alert. The same envelope can arrive twice: its `id` stays the same, and the
receiver drops the second one by it. RESULT_OUTLET names the configuration, see products/examples/result-outlet.yaml. Without it nothing is kept and nothing is sent.
Only an administrator chooses where results go: the configuration lies outside every repository, and an address may not lead to this computer or into a private network unless `internal_hosts` names the host.
The proxy variables of the process (HTTPS_PROXY, ALL_PROXY) are not read: whoever sets a variable of a pipeline would see every result. A company that needs a proxy writes `proxy` in the configuration.

Code never leaves here: an envelope says which rule failed in which line, not what the line is, because a hole that is not repaired yet is confidential."""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import stat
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
CREATE TABLE IF NOT EXISTS result_findings(id TEXT PRIMARY KEY, tool TEXT, object TEXT, source TEXT, file TEXT, basis TEXT, state TEXT, ticket TEXT, first REAL, last REAL);
CREATE TABLE IF NOT EXISTS result_outlet_trouble(sink TEXT, kind TEXT, n INTEGER, told INTEGER, PRIMARY KEY(sink, kind));"""
SINKS = ("file", "webhook", "kafka", "tickets")
ACTIONS = ("open", "still_open", "close")
STATES = {"waiting": "等待", "sent": "已送出", "refused": "被拒绝", "dropped": "没有保存"}
MAX_TRIES = 20            # answers with an error. A receiver that does not answer at all is tried for ever
LEASE, WAIT = 60, 5       # seconds: one process sends a row at a time; how long a check waits for a receiver
MAX_WAITING, MAX_BYTES = 5_000, 200_000_000  # of one sink. What comes after that is counted and not kept
LATE = 86400              # seconds that the oldest row may wait before it is an alert
KEEP_SENT = 30 * 86400    # how long the row of a delivered result stays. It has no content any more
# Addresses of clouds that hand out credentials to the computer that asks. `internal_hosts` does not open them
METADATA = {ipaddress.ip_address(x) for x in ("169.254.169.254", "168.63.129.16", "100.100.100.200", "fd00:ec2::254", "fd20:ce::254")}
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

def _outside(path: Path, checked: Path) -> None:
    try:
        top = code_owners.repository(checked) if checked.exists() else None
    except (OSError, ValueError):
        return  # the object of a check that is no path, such as group/app!7
    if top and path.resolve().is_relative_to(top):
        raise ValueError(f"出口配置在被检查的仓库 {top.name} 中，能提交代码的人就能改它。把它放到仓库之外，由管理员管理")


def _of_the_administrator(path: Path) -> None:
    """A check often runs inside a repository that anybody can write to. A file from there must not say where the results go."""
    if not path.is_absolute():
        raise ValueError("RESULT_OUTLET 要写绝对路径。相对路径会指向被检查的仓库中的文件")
    _outside(path, Path.cwd())
    if path.exists() and path.stat().st_mode & stat.S_IWOTH:
        raise ValueError("所有用户都能修改出口配置：chmod o-w")


@config_files.named
def load(path: Path) -> dict:
    _of_the_administrator(path)
    d = config_files.mapping(path)
    inside = d.pop("internal_hosts", None) or []
    if not isinstance(inside, list) or not all(isinstance(x, str) and re.fullmatch(r"[\w.:-]+", x) for x in inside):
        raise ValueError("internal_hosts 是主机名的列表，不支持通配符")
    proxy = d.pop("proxy", None) or ""
    if bad := set(d) - set(SINKS):
        raise ValueError(f"未知的出口：{'、'.join(map(str, bad))}。可以写 {'、'.join(SINKS)}，还可以写 internal_hosts 和 proxy")
    if not d:
        raise ValueError("没有写任何出口")
    inside = frozenset(x.lower().rstrip(".") for x in inside)
    if proxy:
        _proxy(proxy, inside)
    if d.get("file") and not Path(d["file"]).expanduser().is_absolute():
        raise ValueError("file 要写绝对路径，或者以 ~ 开头")
    if w := d.get("webhook"):
        w["inside"], w["proxy"] = inside, proxy
        _address(w["url"], inside)
        if len(os.environ.get(w["secret_env"], "")) < 16:
            raise ValueError(f"webhook 的签名密钥要放在变量 {w['secret_env']} 中，至少 16 个字符")
    if k := d.get("kafka"):
        if not k["topic"] or not isinstance(k["config"], dict):
            raise ValueError("kafka 要有 topic 和 config")
        k["inside"] = inside
        for server in _brokers(k["config"]):
            _literal(server[0], inside)
    if t := d.get("tickets"):
        if not t.get("open") or set(t) - {*ACTIONS, "id_field", "least"}:
            raise ValueError(f"tickets 要有 open，还可以写 still_open、close、id_field 和 least")
        t["least"] = Severity[str(t.get("least", "high")).upper()]
        t["inside"], t["proxy"] = inside, proxy
        for a in ACTIONS:
            if t.get(a):
                _address(t[a]["url"], inside)
    return d


def _brokers(config: dict) -> list[tuple[str, int]]:
    out = [urlsplit(f"//{x.strip().rpartition('://')[2]}") for x in str(config.get("bootstrap.servers", "")).split(",") if x.strip()]
    return [(u.hostname or "", u.port or 9092) for u in out]


def _address(url: str, inside: frozenset[str]) -> None:
    u = urlsplit(str(url))
    if not u.hostname or u.username or u.scheme != "https" and not (u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost")):
        raise ValueError(f"地址必须是 https，并且不能带账号：{u.hostname or url}")
    if "{" in u.netloc or "%" in u.netloc:
        raise ValueError("主机名中不能有字段：结果中的文字不能决定送到哪里")
    _literal(u.hostname, inside)


def _proxy(url: str, inside: frozenset[str]) -> None:
    u = urlsplit(str(url))
    if u.scheme != "http" or not u.hostname or not u.port or u.username or u.path.strip("/") or u.query:
        raise ValueError("proxy 要写成 http://主机名:端口，不能带账号。发往 https 地址的内容在代理中仍然是加密的")
    _literal(u.hostname, inside)


def _literal(host: str, inside: frozenset[str]) -> None:
    """What the text alone shows: a number or a name of this computer. A name of another host is resolved when the connection is made, because its answer can change."""
    host = host.lower().rstrip(".")
    try:
        found = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            found = [ipaddress.ip_address(socket.inet_aton(host))]  # 2130706433, 0x7f.1 and 127.1 are 127.0.0.1 too
        except OSError:
            found = [ipaddress.ip_address("127.0.0.1")] if host == "localhost" or host.endswith(".localhost") else []
    for x in found:
        if not _allowed(x, host in inside):
            raise ValueError(f"{host} 是{NOT_OUTSIDE}")


NOT_OUTSIDE = "本机、私有网络或云的元数据地址。公司内网的接收端写进 internal_hosts"


def _allowed(ip, inside: bool) -> bool:
    """A public address, or one inside when the administrator named the host. Link-local addresses and the metadata services are never allowed."""
    if ip.version == 6 and (hidden := ip.ipv4_mapped or ip.sixtofour or (ip.teredo or (None, None))[1] or (ipaddress.ip_address(int(ip) & 0xFFFFFFFF) if ip in ipaddress.ip_network("64:ff9b::/96") else None)):
        return _allowed(hidden, inside)
    if ip in METADATA or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    return inside or ip.is_global


def _resolved(host: str, port: int, inside: frozenset[str]) -> list[str]:
    """The addresses of a host, all of them allowed. The caller connects to one of these and does not ask again, so another answer to a second question changes nothing."""
    try:
        found = list(dict.fromkeys(x[4][0].partition("%")[0] for x in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))
    except (OSError, UnicodeError) as e:
        raise NotSent(f"解析不了 {host}", counts=False) from e
    if bad := [x for x in found if not _allowed(ipaddress.ip_address(x), host.lower().rstrip(".") in inside)]:
        raise NotSent(f"没有发送：{host} 解析到 {bad[0]}，是{NOT_OUTSIDE}", final=True)
    return found


# ---------- keep ----------

def _put(c, id_: str, sink: str, body: dict) -> None:
    text = canonical(body)
    n, size = c.execute("SELECT count(*), coalesce(sum(length(body)), 0) FROM result_outbox WHERE sink=? AND state<>'sent'", (sink,)).fetchone()
    if n >= MAX_WAITING or size + len(text) > MAX_BYTES:
        _trouble(c, sink, "full", f"暂存已满（{n} 条），新的结果没有保存", id_)
        return
    c.execute("UPDATE result_outlet_trouble SET told=0 WHERE sink=? AND kind='full'", (sink,))
    c.execute("INSERT OR IGNORE INTO result_outbox(id, sink, body, state, tries, due, note, at) VALUES(?,?,?,'waiting',0,0,'',?)", (id_, sink, text, time.time()))


def _trouble(c, sink: str, kind: str, note: str, id_: str) -> None:
    """Count it, and say it once until it is over."""
    told = c.execute("SELECT told FROM result_outlet_trouble WHERE sink=? AND kind=?", (sink, kind)).fetchone()
    c.execute("INSERT INTO result_outlet_trouble VALUES(?,?,1,1) ON CONFLICT(sink, kind) DO UPDATE SET n=n+1, told=1", (sink, kind))
    if not told or not told["told"]:
        emit("result_undelivered", "outlet", id=id_, sink=sink, note=note)
        print(f"检查结果的出口 {sink}：{note}", file=sys.stderr)


def keep(cfg: dict, env: dict, basis: dict[str, str]) -> None:
    """The envelope for each sink, and which findings are new, still there or gone. `basis`: file -> what was looked at in it."""
    now, mine = time.time(), {f["id"]: f for f in env["findings"]}
    with db(SCHEMA) as c:
        c.execute("DELETE FROM result_outbox WHERE state='sent' AND at<?", (now - KEEP_SENT,))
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


def publish(make: Callable[[], dict], basis: dict[str, str] | None = None, now: bool = True) -> None:
    """The one call of a check; `make` returns its envelope and is not asked when there is no outlet. Whatever goes wrong here is said on stderr; the check keeps its own result.
    `now=False`: keep it and send nothing, for a caller that somebody waits for. catch_up() sends it later."""
    if not (name := os.environ.get("RESULT_OUTLET")):
        return
    try:
        cfg = load(Path(name))
        env = make()
        _outside(Path(name), Path(env["object"]))
        keep(cfg, env, basis or {})
        if now and not in_transaction():  # the caller holds the database: the next check sends it
            send(cfg)
    except Exception as e:  # noqa: BLE001 - a check must not fail because its result cannot be sent
        print(f"检查结果没有送出：{printable(str(e) or type(e).__name__, 300)}", file=sys.stderr)


# ---------- send ----------

def signature(secret: str, id_: str, at: str, body: bytes) -> str:
    """As in Standard Webhooks and in GitLab 19: the number, the time and the body are signed, so none of them can be changed or sent again later."""
    key = base64.b64decode(secret[6:]) if secret.startswith("whsec_") else secret.encode()
    return "v1," + base64.b64encode(hmac.new(key, f"{id_}.{at}.".encode() + body, hashlib.sha256).digest()).decode()


def _call(method: str, url: str, headers: dict, body: bytes, inside: frozenset[str], proxy: str = ""):
    """The connection goes to the address that was checked. The name stays in the Host header and in the certificate that is asked for.
    With a proxy of the administrator the proxy gets the name, because many of them allow by name; what is in `internal_hosts` is reached without it."""
    import httpx2
    u = httpx2.URL(url)
    host = u.host
    port = u.port or (443 if u.scheme == "https" else 80)
    headers = {"content-type": "application/json", **headers, "host": u.netloc.decode()}
    if proxy and host.lower().rstrip(".") not in inside:
        try:
            _resolved(host, port, inside)
        except NotSent as e:
            if e.final:
                raise  # a computer behind a proxy often cannot resolve names outside. An answer that is not allowed still counts
        p = httpx2.URL(proxy)
        ways = [(url, p.copy_with(host=ip), {}) for ip in _resolved(p.host, p.port, inside)]
    else:
        ways = [(u.copy_with(host=ip), None, {"sni_hostname": host}) for ip in _resolved(host, port, inside)]
    context = httpx2.create_ssl_context()  # SSL_CERT_FILE counts here: a company has its own authority, and that variable alone moves no connection
    for i, (to, through, more) in enumerate(ways):
        try:
            with httpx2.Client(timeout=WAIT, follow_redirects=False, trust_env=False, verify=context, proxy=through) as c:
                r = c.request(method, to, content=body, headers=headers, extensions=more)
            break
        except httpx2.ConnectError as e:
            if i + 1 == len(ways):
                raise NotSent(f"没有连上{'代理' if through else ''}：{type(e).__name__}", counts=False) from e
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
    _call("POST", cfg["url"], {"webhook-id": id_, "webhook-timestamp": at, "webhook-signature": signature(os.environ[cfg["secret_env"]], id_, at, data)}, data, cfg["inside"], cfg["proxy"])


def _to_kafka(cfg: dict, id_: str, body: str) -> None:
    """One message, waited for. The key is the number of the envelope. Tested with a stand-in for the producer, never with a real Kafka.
    The client connects by itself, also to other brokers that the first one names, so only the addresses in the configuration are checked."""
    for host, port in _brokers(cfg["config"]):
        _resolved(host, port, cfg["inside"])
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
    r = _call(t.get("method", "POST"), _fill(t["url"], values, address=True), headers, json.dumps(_fill(t.get("body") or {}, values), ensure_ascii=False).encode(), cfg["inside"], cfg["proxy"])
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
                if state == "sent":
                    c.execute("DELETE FROM result_outlet_trouble WHERE sink=? AND kind='late'", (sink,))
                elif state == "waiting" and now - j["at"] > LATE:
                    _trouble(c, sink, "late", f"最早的一条结果已经等了 {(now - j['at']) / 3600:.0f} 小时：{note}", j["id"])
                c.execute("UPDATE result_outbox SET state=?, note=?, due=?, tries=?, body=CASE ? WHEN 'sent' THEN '' ELSE body END WHERE n=?", (state, note, due, tries, state, j["n"]))
            if state == "refused":
                emit("result_undelivered", "outlet", id=j["id"], sink=sink, note=note)
            elif state == "waiting":
                print(f"检查结果暂时没有送到 {sink}：{note}。已经保存，下一次检查时补发", file=sys.stderr)
                break
            else:
                done += 1
    return done


def catch_up(limit: int = 200) -> None:
    """For a service: what is due goes out also when there is nothing to check."""
    if name := os.environ.get("RESULT_OUTLET"):
        try:
            send(load(Path(name)), limit)
        except Exception as e:  # noqa: BLE001 - as in publish
            print(f"检查结果没有送出：{printable(str(e) or type(e).__name__, 300)}", file=sys.stderr)


def undelivered(id_: str) -> bool:
    """Whether an envelope, or a ticket that belongs to it, has not arrived at every sink."""
    with db(SCHEMA) as c:
        return not (got := [r["state"] for r in c.execute("SELECT state FROM result_outbox WHERE id=? OR substr(id, 1, ?)=?", (id_, len(id_) + 1, f"{id_}:"))]) or any(x != "sent" for x in got)


def open_findings(tool: str, target: str) -> set[str]:
    """The numbers of the findings of this object that the receivers were told about and that are not closed."""
    with db(SCHEMA) as c:
        return {r["id"] for r in c.execute("SELECT id FROM result_findings WHERE tool=? AND object=? AND state='open'", (tool, printable(target, 300)))}


def status() -> list[dict]:
    with db(SCHEMA) as c:
        return rows(c.execute("SELECT sink, state, count(*) AS n, max(note) AS note FROM result_outbox GROUP BY sink, state "
                              "UNION ALL SELECT sink, 'dropped', n, '暂存已满时没有保存' FROM result_outlet_trouble WHERE kind='full' ORDER BY sink, state"))


def again(by: str | None, reviewers) -> int:
    """For a person who has repaired the receiver: everything that was refused or waits is due now. `reviewers` is the module of human-approval, which is above this part: the command is there, too."""
    reviewers.require(by, "重新发送检查结果", "security", "admin")
    with db(SCHEMA) as c:
        emit("result_retry", "outlet", user=by)
        return c.execute("UPDATE result_outbox SET state='waiting', due=0, tries=0 WHERE state='refused' OR state='waiting'").rowcount


def main(argv: list[str]) -> int:
    if argv not in (["send"], ["status"]):
        print("用法：python -m inspection_runtime.result_outlet send|status\nsend 补发到期的结果，status 查看数量。被拒绝的结果由人重新发送：python -m human_approval.result_retry --by <人员>", file=sys.stderr)
        return 3
    try:
        if argv != ["status"]:
            cfg = load(Path(os.environ["RESULT_OUTLET"])) if os.environ.get("RESULT_OUTLET") else None
            if not cfg:
                raise ValueError("没有设置变量 RESULT_OUTLET：它写出口配置文件的位置")
            print(f"送出 {send(cfg)} 条")
    except (OSError, ValueError, KeyError) as e:
        print(f"错误：{printable(str(e), 600)}", file=sys.stderr)
        return 3
    left = status()
    for r in left:
        print(f"{r['sink']}\t{STATES[r['state']]}\t{r['n']}\t{r['note']}")
    return 1 if any(r["state"] != "sent" for r in left) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
