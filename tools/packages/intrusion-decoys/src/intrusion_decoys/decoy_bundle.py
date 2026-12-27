"""K34 decoys: checks the configuration of one decoy and makes the one file that the decoy gets. It holds made-up content and hashes, no address of our own network except the names in `look`."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import time
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path
from urllib.parse import urlsplit

from human_approval import reviewers
from inspection_runtime import config_files
from inspection_runtime.state_store import db, emit, today
from . import decoy_credentials, example_look

SCHEMA = "CREATE TABLE IF NOT EXISTS decoy_sites(name TEXT PRIMARY KEY, probe_path TEXT, person TEXT, at REAL);"
KNOWN_DAYS, PLACED = 90, 50  # how long a scanner may be registered; credentials that lead to one decoy, so that state.json keeps its size
# Programs that say their own name. Everybody can write another one, so this is a hint for the report and never decides anything
CLIENTS = {"artex": ["artex"], "nikto": ["nikto"], "nmap": ["nmap scripting engine"], "nuclei": ["nuclei"], "sqlmap": ["sqlmap"]}
PATHS = ("notes", "config", "inner", "list", "maze")
LOOK = {"title", "server", "paths", "fields", "words", "key_header", "key_prefix", "gateway_host", "database_host", "not_found", "delay_seconds"}
USUAL_HEADERS = {"accept", "connection", "content-length", "content-type", "cookie", "expect", "host", "te", "trailer", "transfer-encoding", "upgrade", "user-agent", "x-real-ip"}


@dataclass(frozen=True)
class Site:
    name: str
    public: bool
    url: str
    known: list[tuple]  # (network, who, last day)
    look: dict

    def registered(self, source: str, day: str) -> str:
        """Who said that this address is theirs, on this day."""
        net = ipaddress.ip_network(source)
        return next((who for known, who, until in self.known if known.version == net.version and net.subnet_of(known) and day <= until), "")


def _need(ok: object, text: str) -> None:
    if not ok:
        raise ValueError(text)


def _known(x: object) -> tuple:
    _need(isinstance(x, dict) and set(x) == {"source", "who", "until"}, "known 的每一项写 source、who 和 until")
    net, until = ipaddress.ip_network(str(x["source"])), x["until"] if isinstance(x["until"], date) else date.fromisoformat(str(x["until"]))
    _need(net.version == 4 or net.prefixlen <= 64, f"known 中的 {net}：IPv6 按 /64 记录来源，写 /64 或更大的范围")
    _need(until <= today() + timedelta(days=KNOWN_DAYS), f"known 中的 {net}：until 最长 {KNOWN_DAYS} 天")
    _need(isinstance(x["who"], str) and x["who"].strip(), f"known 中的 {net}：who 必填")
    return net, x["who"], until.isoformat()


def _look(look: object) -> dict:
    _need(isinstance(look, dict) and set(look) == LOOK, f"look 要有且只有这些项：{'、'.join(sorted(LOOK))}")
    line = lambda k, n: _need(isinstance(look[k], str) and re.fullmatch(rf"[ -~]{{1,{n}}}", look[k]) and look[k].strip() == look[k], f"look.{k}：1 至 {n} 个英文字符，首尾没有空格")
    line("title", 60), line("server", 40), line("not_found", 60)
    paths, fields, words, delay = (look[k] for k in ("paths", "fields", "words", "delay_seconds"))
    _need(isinstance(paths, dict) and set(paths) == set(PATHS) and all(isinstance(v, str) and re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,30}", v) for v in paths.values()) and len(set(paths.values())) == len(PATHS),
          f"look.paths：{'、'.join(PATHS)} 各写一个不同的名称，只含小写字母、数字和 . _ -")
    _need(isinstance(fields, list) and 4 <= len(fields) <= 8 and all(isinstance(v, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,15}", v) for v in fields) and len(set(fields)) == len(fields),
          "look.fields：4 至 8 个不同的名称，小写，最多 16 个字符")
    _need(isinstance(words, list) and 30 <= len(words) <= 2000 and all(isinstance(v, str) and re.fullmatch(r"[a-z]{2,16}", v) for v in words) and len(set(words)) == len(words),
          "look.words：30 至 2000 个不同的英文单词，小写，最多 16 个字母")
    _need(isinstance(look["key_header"], str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{2,40}", look["key_header"]) and look["key_header"].lower() not in USUAL_HEADERS, "look.key_header：一个自己的请求头名称")
    decoy_credentials.check_prefix(look["key_prefix"] if isinstance(look["key_prefix"], str) else "")
    for k in ("gateway_host", "database_host"):
        _need(isinstance(look[k], str) and decoy_credentials.HOST.fullmatch(look[k]), f"look.{k}：写本企业自己的主机名")
    _need(isinstance(delay, list) and len(delay) == 2 and all(type(v) in (int, float) for v in delay) and 0 <= delay[0] <= delay[1] <= 8, "look.delay_seconds：两个数，从小到大，0 至 8")
    return look


@config_files.named
def load(path: Path) -> Site:
    d = config_files.mapping(path)
    _need(set(d) <= {"name", "view", "url", "known", "look"}, f"不认识的字段：{'、'.join(sorted(map(str, set(d) - {'name', 'view', 'url', 'known', 'look'})))}")
    _need(isinstance(d["name"], str) and decoy_credentials.DECOY.fullmatch(d["name"]), "name 只含小写字母、数字和 -，2 至 41 个字符")
    _need(d["view"] in ("public", "internal"), "view 是 public 或 internal")
    url = urlsplit(d["url"] if isinstance(d["url"], str) else "")
    _need(url.hostname and not (url.path.strip("/") or url.query or url.fragment or url.username) and (url.scheme == "https" or url.scheme == "http" and url.hostname == "127.0.0.1"),
          "url 写 https:// 加主机名，没有路径。只有 127.0.0.1 可以用 http")
    known = d.get("known") or []
    _need(isinstance(known, list), "known 是一个列表")
    return Site(d["name"], d["view"] == "public", d["url"].rstrip("/"), [_known(x) for x in known], _look(d["look"]))


def bundle(site: Site, out: Path) -> dict:
    """Each run makes a new seed, new addresses and two new credentials. The old ones stay known."""
    who = reviewers.here("生成诱饵", "admin", "security")
    if same := example_look.still_there(site.look):
        raise ValueError(f"这些值仍与示例相同：{'、'.join('look.' + x for x in same)}。示例是公开的，来访者能认出它。全部改为自己的值")
    with db(SCHEMA) as c:
        placed = decoy_credentials.placed_for(site.name)
        if len(placed) > PLACED:
            raise ValueError(f"指向这个诱饵的凭证有 {len(placed)} 个，最多 {PLACED} 个。把一部分指向另一个诱饵")
        key = decoy_credentials.issue_shown(site.name, "gateway-key", host=site.look["gateway_host"], prefix=site.look["key_prefix"])
        login = decoy_credentials.issue_shown(site.name, "database", host=site.look["database_host"])
        mine = [r for r in decoy_credentials.recognised() if r["decoy"] == site.name]
        made = {"version": 1, "name": site.name, "look": site.look, "seed": secrets.token_hex(32), "key": secrets.token_hex(32), "probe": "/" + secrets.token_hex(12),
                "shown": {"gateway-key": key["value"], "database": login["text"].partition("=")[2]}, "shown_marks": sorted(h for r in mine if r["shown"] for h in r["hashes"]),
                "placed": {h: r["id"] for r in mine if not r["shown"] for h in r["hashes"]}, "clients": CLIENTS}
        c.execute("INSERT OR REPLACE INTO decoy_sites VALUES(?,?,?,?)", (site.name, made["probe"], who, time.time()))
        _write_private(out, json.dumps(made, indent=1))
    emit("decoy_bundled", "decoys", decoy=site.name, user=who, credentials=[key["id"], login["id"]], placed=len(placed))
    return {"credentials": [key["id"], login["id"]], "placed": len(placed)}


def _write_private(out: Path, text: str) -> None:
    """The only place with the values. Nobody else may read it, not even for the moment before a chmod."""
    new = out.with_name(out.name + ".new")
    new.unlink(missing_ok=True)
    with open(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(new, out)


def probe_path(name: str) -> str:
    with db(SCHEMA) as c:
        r = c.execute("SELECT probe_path FROM decoy_sites WHERE name=?", (name,)).fetchone()
    if not r:
        raise ValueError(f"还没有为诱饵 {name} 运行 intrusion-decoys bundle")
    return r["probe_path"]


def arguments(p) -> None:
    p.add_argument("config", type=Path, help="诱饵的配置，先用 intrusion-decoys example 生成")
    p.add_argument("--out", type=Path, required=True, help="诱饵端使用的文件，含诱饵凭证的原文")
    reviewers.by_option(p)
    p.set_defaults(fn=run)


def run(a) -> int:
    site = load(a.config)
    reviewers.login_as(a.by)
    r = bundle(site, a.out)
    print(f"已写入 {a.out}，只有当前账号能读。发放了 {'、'.join(r['credentials'])}，另认识 {r['placed']} 个放在别处的凭证\n部署后先运行 intrusion-decoys probe，再运行 collect")
    return 0
