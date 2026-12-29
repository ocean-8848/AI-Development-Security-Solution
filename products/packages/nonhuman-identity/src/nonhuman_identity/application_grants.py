"""K12 grants that people gave to outside applications (OAuth, cloud to cloud): which AI applications may read mail and files without an approval, and is a removed grant gone.

Nothing here talks to Google or Microsoft. An administrator exports, removes, and exports again. A grant is gone only when a later export speaks about it: for Google, a list
that has this person in it without the application; for Entra, the answer 404 to the question for this one grant, because a Graph list does not say whom it leaves out.
Everything else stays "not checked". An export that is older than another one, or the same file again, may show that a grant is there, never that one is gone.
What an export is known to lack, or what the files cannot show to be there, is `unread`: the import and the report then return 1, whatever was found. `gaps` are the other limits.
The time of an export is what the person who imports it says; a file is refused when it contradicts that."""
from __future__ import annotations

import csv
import io
import json
import re
import shlex
import sys
import time
from datetime import date
from pathlib import Path
from urllib.parse import quote

from human_approval import reviewers
from inspection_runtime import config_files
from inspection_runtime.data_types import existing, printable
from inspection_runtime.finding_output import read
from inspection_runtime.state_store import db, emit, now_iso, rows, sha, timestamp, today
from .application_access import ACCESS, HIGH, access, recognise

# `person` "" is everybody. `client` "": the export did not say. `asked`: when somebody wanted it removed. `gone`: when an export last showed that it is.
# `returned`: how often it came back since it was asked for. `asked` stays then, so that no approval and no low access hides it
SCHEMA = """CREATE TABLE IF NOT EXISTS application_grants(provider TEXT, tenant TEXT, item TEXT, client TEXT, name TEXT, publisher TEXT, person TEXT, scopes TEXT, path TEXT,
seen REAL, asked REAL, gone REAL, returned INTEGER DEFAULT 0, PRIMARY KEY(provider, tenant, item));
CREATE TABLE IF NOT EXISTS application_grant_imports(digest TEXT PRIMARY KEY, provider TEXT, tenant TEXT, kind TEXT, at REAL, mark TEXT, gaps TEXT, by TEXT, unread TEXT, people INTEGER);"""
DECIDERS = ("security", "admin")
GRAPH = "https://graph.microsoft.com/v1.0"
GRAPH_APP = "00000003-0000-0000-c000-000000000000"  # Microsoft Graph has this appId in every tenant, and another object id in each: it tells tenants apart
BATCH = 20  # requests in one JSON batch, Microsoft Graph documentation
SLACK = 60  # seconds between two clocks
STATES = {"returned": "删除后又出现", "still": "要求删除后仍在", "unchecked": "要求删除后没有核对", "gone": "已确认删除"}
GROUPS = {"unapproved": "⛔ 没有批准的 AI 应用", "expired": "🟡 批准已过复核日期", "excess": "🟡 权限超出批准", "unknown": "🟡 不认识的应用，权限高或不认识，交人工判断", "pending": "🟡 其他要求删除、还没有确认的应用"}
# A filter or a limit saved in gam.cfg drops grants, but not the row of a person without any: such a file looks whole. The GAM wiki (gam.cfg) gives '' and 0 as "none"
GOOGLE_EXPORT = 'gam config csv_output_users_audit true csv_output_row_filter "" csv_output_row_drop_filter "" csv_output_row_limit 0 redirect csv tokens.csv all users print tokens'
# What no file shows. It is said with every result, because it also decides whether "no application found" is true
CONDITIONS = {"google": "Google 的结果和“已确认删除”有一个前提：导出时没有按行筛选，没有限制行数，文件没有被截断或重新排序。工具从文件中看不出来，请用这个导出命令："
                        f"{GOOGLE_EXPORT}。没有导出的人不在结果中",
              "entra": "Entra 的结果有一个前提：每份名单都从第一页取起，合成的文件没有漏页，查询时没有加 $filter，员工授权不是逐个应用或逐个人查询后合成的。工具从文件中看不出来。没有导出的 API 不在结果中"}
TOKEN = ("clientId", "displayText", "anonymous", "nativeApp", "userKey", "scopes")  # all are empty in the row that GAM writes for a person without grants
PREVENT = "预防：确认员工不能自己授权。Google 看管理控制台的“API 控件”，Entra 看“用户同意设置”"


# ---------- reading an export ----------

ONE_FILE = "从第一页取到没有 @odata.nextLink 为止，把各页的 value 合成一个文件，保留第一页的 @odata.context，再导入"


def _start(provider: str, kind: str, tenant: str, files: list[Path], at: float) -> tuple[str, str]:
    """Refuse a file whose time cannot be true. Returns its digest, and why it cannot prove that something is gone ("" when it can)."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,99}", tenant):
        raise ValueError("--tenant 只含字母、数字、点和连字符")
    if at > time.time() + SLACK:
        raise ValueError("--exported-at 在将来。写明时区，例如 2026-12-26T10:30+08:00")
    if at > min(f.stat().st_mtime for f in files) + SLACK:
        raise ValueError("文件的修改时间早于 --exported-at，时间不对，或者拿错了文件")
    digest = sha("".join(sorted(sha(f.read_bytes()) for f in files)))
    with db(SCHEMA) as c:
        if old := c.execute("SELECT * FROM application_grant_imports WHERE digest=?", (digest,)).fetchone():
            same = f"和 {now_iso(old['at'])[:16]} UTC 的导出完全相同"
            if kind == "check" or (old["provider"], old["tenant"], old["kind"]) != (provider, tenant, kind):
                raise ValueError(f"{same}，不能当作新的导出")
            return digest, same  # the old file by mistake, or a grant that came back exactly as it was
        last = c.execute("SELECT max(at) FROM application_grant_imports WHERE provider=? AND tenant=? AND kind=?", (provider, tenant, kind)).fetchone()[0]
    older = "" if not last or at > last else f"这份导出{'和已经导入的时间相同，不比它新' if at == last else '比已经导入的更早'}（{now_iso(last)[:16]} UTC）"
    if older and kind == "check":
        raise ValueError(older)
    return digest, older


def _word(x: object, what: str) -> str:
    """An id that goes into a command later. Hostile text is quoted there; what no provider writes is refused here."""
    if not isinstance(x, str) or not re.fullmatch(r"[\x21-\x7e]{1,400}", x) or x.startswith("-"):
        raise ValueError(f"不能识别的{what}：{printable(str(x), 80)}")
    return x


def _keep(digest: str, weak: str, provider: str, tenant: str, at: float, found: dict[str, dict], covered: set[str], gaps: list[str], unread: list[str], by: str, mark: str = "", people: int = 0,
          last: str = "") -> dict:
    """`covered`: the people about whom this list says everything. What it does not name of anybody else stays as it was.
    `weak`: why this list closes nothing. `last`: the person at the end of the file, who may have had more rows."""
    if weak:
        covered, gaps = set(), [f"{weak}：只用来看哪些授权还在，没有用它确认任何删除", *gaps]
    with db(SCHEMA) as c:
        known = {r["item"]: r for r in rows(c.execute("SELECT * FROM application_grants WHERE provider=? AND tenant=?", (provider, tenant)))}

        def news(i: str) -> bool:
            """Whether this list is newer than what is known. An answer 404 was about one path; a grant with another path is not the one that it saw go."""
            old = known.get(i)
            return not old or at > old["seen"] and (at > (old["gone"] or 0) or found[i]["path"] != old["path"])
        new = {i: g for i, g in found.items() if news(i)}
        opened = [i for i in new if i in known and known[i]["gone"]]
        back = [i for i in opened if known[i]["asked"]]
        for i, g in new.items():
            c.execute("INSERT INTO application_grants(provider, tenant, item, client, name, publisher, person, scopes, path, seen) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET "
                      "name=excluded.name, publisher=excluded.publisher, scopes=excluded.scopes, path=excluded.path, seen=excluded.seen",
                      (provider, tenant, i, g["client"], g["name"], g["publisher"], g["person"], g["scopes"], g["path"], at))
        c.executemany("UPDATE application_grants SET gone=NULL, returned=returned+(asked IS NOT NULL) WHERE provider=? AND tenant=? AND item=?", [(provider, tenant, i) for i in opened])
        absent = [i for i, g in known.items() if i not in found and g["person"] in covered and at > max(g["seen"], g["asked"] or 0)]  # also what was gone before: an older list then cannot open it
        gone = [i for i in absent if not known[i]["gone"]]
        if last and not weak and (n := sum(i not in found and g["person"] == last and bool(g["asked"]) and not g["gone"] for i, g in known.items())):
            gaps = [*gaps, f"名单的最后一人有 {n} 项要删除的授权没有出现。后面的行可能被截掉了，没有用它确认。再导出一次，让另一个人排在最后，例如 gam users \"此人 另一人\" print tokens"]
        c.executemany("UPDATE application_grants SET gone=? WHERE provider=? AND tenant=? AND item=?", [(at, provider, tenant, i) for i in absent])
        c.execute("INSERT OR IGNORE INTO application_grant_imports VALUES(?,?,?,'list',?,?,?,?,?,?)",
                  (digest, provider, tenant, at, mark, json.dumps(gaps, ensure_ascii=False), by, json.dumps(unread, ensure_ascii=False), people))
        out = {"grants": len(found), "gone": len(gone), "returned": len(back)}
        # Of the whole tenant, as `list` shows it: this import is the check after a removal, so it must not look clean while one is open. What came back just now is in `returned`
        states = [_state(g) for g in rows(c.execute("SELECT * FROM application_grants WHERE provider=? AND tenant=?", (provider, tenant)))]
        waiting = {"still": states.count("still") + states.count("returned") - len(back), "unchecked": states.count("unchecked")}
        emit("application_grants_imported", "identity", provider=provider, tenant=tenant, user=by, **out)
    return {**out, **waiting, "gaps": gaps, "unread": unread, "back": sorted({(found[i]["client"], found[i]["name"]) for i in back})}


def import_google(path: Path, tenant: str, at: float, by: str) -> dict:
    """CSV of GAM `print tokens`: one row for each person and application. `tenant` is a domain of the company."""
    reviewers.require(by, "导入应用授权", *DECIDERS)
    with config_files.naming(path):
        digest, weak = _start("google", "list", tenant, [path], at)
        try:
            text = path.read_text("utf-8-sig")
            table = csv.DictReader(io.StringIO(text, newline=""), strict=True)
            head, lines = table.fieldnames or [], list(table)
        except csv.Error as e:
            raise ValueError(f"不是合法的 CSV：{e}") from e
        if not lines:
            raise ValueError("没有内容。一份空的名单不能证明没有授权")
        if "users" in head or "tokenCount" in head:
            raise ValueError("这是汇总。要每人一行的名单，不加 aggregateusersby 和 usertokencounts")
        if lack := {"user", "clientId", "displayText", "scopes"} - set(head):
            raise ValueError(f"缺少列：{'、'.join(sorted(lack))}")
        if any(v is None for r in lines for v in r.values()):  # GAM writes every column, also for a person without grants
            raise ValueError("有的行列数不够，文件可能只写了一半。请重新导出")
        people, unclear, found, empty, last, scattered = set(), set(), {}, False, "", False
        for r in lines:
            person = _word(r["user"], "人员").lower()
            scattered = scattered or person != last and person in people
            people.add(person)
            last = person
            if not any(r.get(k) for k in (*TOKEN, None)):  # None: more fields than columns
                empty = True
                continue
            if not r["clientId"] or r.get(None):
                unclear.add(person)  # some application, nobody knows which: it may be the one that shall be gone
            client, name = _word(r["clientId"], "应用编号") if r["clientId"] else "", r["displayText"] or ""
            g = found.setdefault(f"{client or f' {name}'} {person}", {"client": client, "name": name, "publisher": "", "person": person, "scopes": {}, "path": ""})
            g["scopes"] |= dict.fromkeys(re.split(r"[\s,;|]+", r["scopes"] or ""))  # GAM lets the administrator choose what stands between them
        for g in found.values():
            g["scopes"] = " ".join(g["scopes"]).strip()
        if not any(p.endswith("@" + tenant.lower()) for p in people):
            raise ValueError(f"没有一个人属于 {tenant}：这是另一个租户的导出，或者 --tenant 不是公司的域名")
        # With `clientid …`, GAM leaves out everybody without that application, and the rows of the others say nothing about a second one. Then the file has one application and no empty row
        whole = empty or len({g["client"] for g in found.values()} - {""}) > 1
        gaps, unread = [], [] if whole else ["名单中只有一个应用，可能是筛选过的，没有用它确认任何删除"]
        if not text.endswith("\n"):  # cut inside the last column, or saved by another program: nobody can tell
            whole = False
            unread.append("最后一行没有结束，文件可能只写了一半，没有用它确认任何删除")
        if unclear:
            unread.append(f"{len(unclear)} 人有不能识别的行，例如没有应用编号。没有用它确认这些人的任何删除，交人工查看")
        if not empty:
            gaps.append("没有“无授权人员”的行：删掉唯一授权的人不会出现在名单里，只能算没有核对")
        if scattered:  # GAM writes the rows of one person together. Sorted in another way, a file that was cut lacks a row of anybody
            whole = False
            gaps.append("同一个人的行没有排在一起，文件可能重新排序过，看不出有没有缺行，没有用它确认任何删除")
        # A cut between two rows leaves no trace, except that it can only be at the end: with the last person. An empty row there is all that GAM writes about somebody
        last = last if any(g["person"] == last for g in found.values()) else ""
        return _keep(digest, weak, "google", tenant, at, found, people - unclear - {last} if whole else set(), gaps, unread, by, people=len(people), last=last if whole else "")


# The part of @odata.context after `#`, and the address that gives it. Many lists of Graph look alike, above all an empty one: `appRoleAssignments` is what an application may do itself,
# `appRoleAssignedTo` is who has a role at it. After the name there may be the chosen fields in brackets.
LISTS = {"grants": ("oauth2PermissionGrants", "/oauth2PermissionGrants"), "principals": ("servicePrincipals", "/servicePrincipals"),
         "roles": (r"servicePrincipals\('([^'/]+)'\)/appRoleAssignedTo", "/servicePrincipals/{资源的对象编号}/appRoleAssignedTo")}


def _pages(files: list[Path], kind: str) -> list[tuple[dict, str]]:
    """The answers of Graph as they were saved, one for each file, and what each says that it is: the API of a list of roles, "all" for the others, "" when it does not say.
    An answer that says that it is another list is refused."""
    out, (name, address) = [], LISTS[kind]
    for f in files:
        with config_files.naming(f):
            page = json.loads(read(f, 100_000_000).removeprefix("\ufeff"))
            if not isinstance(page, dict) or not isinstance(page.get("value"), list) or not all(isinstance(x, dict) for x in page["value"]):
                raise ValueError("要 Microsoft Graph 的原始回答：有 value 列表的 JSON")
            for n, x in enumerate(page["value"], 1):
                try:
                    json.dumps(x, ensure_ascii=False).encode()
                except UnicodeEncodeError:
                    raise ValueError(f"value 的第 {n} 项有不能保存的字符（单独的代理字符）。请重新导出") from None
            if any(k.lower().endswith("deltalink") for k in page):
                raise ValueError(f"这是增量查询（delta）的回答，可能只有变化的部分。请导出 GET {address}")
            api, context = "", page.get("@odata.context")
            if context is not None:
                said = str(context).partition("$metadata#")[2]
                if not (m := re.fullmatch(name + r"(?:\([^'/]*\))?", said)):
                    raise ValueError(f"这是另一份名单：{printable(said, 100) or '@odata.context 不能识别'}。请导出 GET {address}")
                api = m[1].lower() if m.re.groups else "all"
                if kind == "roles" and any(_word(x["resourceId"], "资源编号").lower() != api for x in page["value"]):
                    raise ValueError(f"@odata.context 写的 API 和 value 中的 resourceId 不同。每个 API 一个文件，请导出 GET {address}")
            out.append((page, api))
    return out


def _whole(pages: list[dict]) -> bool:
    """Whether these are one whole list. The link in a page does not say which page it leads to, so with several files nobody can see that one between them is missing:
    only a single file without a link counts, and not when it gives a larger number itself."""
    return len(pages) == 1 and not any(v for k, v in pages[0].items() if k.lower().endswith("nextlink")) and pages[0].get("@odata.count", len(pages[0]["value"])) == len(pages[0]["value"])


def _unread_grants(pages: list[dict]) -> list[str]:
    """What is missing from the grants of people. /servicePrincipals/{id}/oauth2PermissionGrants says the same `#oauth2PermissionGrants` as the list of the whole tenant, and
    for /users/{id}/ nothing promises another word. Those lists have one application or one person in them, or nothing: such a list is never taken for the whole one."""
    given = [g for p in pages for g in p["value"]]
    clients, people = ({str(g.get(k)) for g in given} for k in ("clientId", "principalId"))
    few = len(clients) < 2 or len(people) == 1 and people != {"None"}  # None: for everybody, which the list of one person does not have
    return [*([] if _whole(pages) else [f"员工授权的名单不完整，或者看不出是否完整：有 {len(pages)} 个文件。{ONE_FILE}"]),
            *(["员工授权的名单是空的，或者只含一个应用或一个人。只查一个应用或一个人时也是这样，看不出是不是全部。核对导出地址是 GET /oauth2PermissionGrants"] if few else [])]


def _unread_roles(pages: list[tuple[dict, str]], graph: str) -> list[str]:
    """What is missing from the lists of app roles. There is one list for each API, and each has its own last page."""
    lists = {}
    for p, api in pages:
        if api:
            lists.setdefault(api, []).append(p)
    cut = [i for i, own in lists.items() if not _whole(own)]
    return [*([f"{len(cut)} 个 API 的应用权限名单不完整，或者看不出是否完整：{'、'.join(printable(i, 60) for i in sorted(cut)[:5])}。{ONE_FILE}"] if cut else []),
            *([] if graph.lower() in lists else ["应用权限中没有 Microsoft Graph 的名单，它管公司的邮件和文件。请导出它的 appRoleAssignedTo，地址中写它的对象编号"])]


def import_entra(grants: list[Path], principals: list[Path], roles: list[Path], tenant: str, at: float, by: str) -> dict:
    """The pages of GET /oauth2PermissionGrants, /servicePrincipals and /servicePrincipals/{resource}/appRoleAssignedTo."""
    reviewers.require(by, "导入应用授权", *DECIDERS)
    digest, weak = _start("entra", "list", tenant, [*grants, *principals, *roles], at)
    grant_pages, sp_pages, role_pages = _pages(grants, "grants"), _pages(principals, "principals"), _pages(roles, "roles")
    given, sps, assigned = ([x for p, _ in pages for x in p["value"]] for pages in (grant_pages, sp_pages, role_pages))
    found = {}

    def add(kind: str, client: str, resource: str, person: str, right: str, scopes: str, path: str) -> None:
        a = apps[client]
        app = _word(a.get("appId"), "应用编号").lower()
        name, publisher = a["displayName"] or "", (a["verifiedPublisher"] or {}).get("displayName") or ""  # without these fields nothing shows that it is an AI application
        if not all(isinstance(x, str) for x in (name, publisher, scopes)):
            raise ValueError("名称或权限不是文字")
        # The item is what was granted, not the id of the grant: a new consent for the same thing is the old grant come back
        found[f"{kind} {app} {resource} {person or '*'} {right}".strip()] = {
            "client": app, "name": name, "publisher": publisher, "person": person, "scopes": scopes, "path": path}
    with config_files.naming("Microsoft Graph 的导出"):
        apps = {x["id"]: x for x in sps}
        # A missing page of this list needs no other check: every principal that a grant names has to be here
        if odd := [x["principalType"] for x in assigned if x["principalType"] not in ("User", "Group", "ServicePrincipal")]:
            raise ValueError(f"不认识的 principalType：{printable(str(odd[0]), 40)}")
        assigned = [x for x in assigned if x["principalType"] == "ServicePrincipal"]  # a user or a group in such a list may only log in to the application
        if lack := {i for g in given for i in (g["clientId"], g["resourceId"])}.union(i for x in assigned for i in (x["principalId"], x["resourceId"])) - apps.keys():
            raise ValueError(f"服务主体的名单不完整，缺 {len(lack)} 个。导出 /servicePrincipals 的全部页")
        mark = _tenant_mark([x["id"] for x in sps if x.get("appId") == GRAPH_APP], tenant)
        nameless = sum(not said for _, said in (*grant_pages, *sp_pages, *role_pages))
        unread = [f"{nameless} 个文件没有 @odata.context，看不出是哪份名单。请保留 Microsoft Graph 的原始回答"] if nameless else []
        unread += _unread_grants([p for p, _ in grant_pages])
        unread += _unread_roles(role_pages, mark) if roles else ["没有读应用权限：管理员直接给应用的权限，不经过员工，可能覆盖全公司的邮件。导出 appRoleAssignedTo 后加 --app-roles"]
        for g in given:
            if g["consentType"] not in ("Principal", "AllPrincipals"):
                raise ValueError(f"不认识的 consentType：{printable(str(g['consentType']), 40)}")
            person = _word(g["principalId"], "人员") if g["consentType"] == "Principal" else ""
            add("delegated", g["clientId"], g["resourceId"], person, "", g.get("scope") or "", f"/oauth2PermissionGrants/{quote(_word(g['id'], '授权编号'), safe='')}")
        for x in assigned:
            names = {r["id"]: r.get("value") or "" for r in apps[x["resourceId"]].get("appRoles") or []}
            add("role", x["principalId"], x["resourceId"], "", x["appRoleId"], names.get(x["appRoleId"]) or f"role:{x['appRoleId']}",
                f"/servicePrincipals/{quote(_word(x['resourceId'], '资源编号'), safe='')}/appRoleAssignedTo/{quote(_word(x['id'], '授权编号'), safe='')}")
    return _keep(digest, weak, "entra", tenant, at, found, set(), ["应用权限只含导入的这些 API"] if roles else [], unread, by, mark)


def _tenant_mark(ids: list[str], tenant: str) -> str:
    """The object id of Microsoft Graph in this tenant; it has to be the one from the first import, and no other name may have it."""
    if len(ids) != 1:
        raise ValueError("服务主体的名单中没有 Microsoft Graph，不能确认是哪个租户。导出 /servicePrincipals 的全部页")
    with db(SCHEMA) as c:
        old = c.execute("SELECT mark FROM application_grant_imports WHERE provider='entra' AND tenant=? AND kind='list' LIMIT 1", (tenant,)).fetchone()
        other = c.execute("SELECT tenant FROM application_grant_imports WHERE provider='entra' AND tenant<>? AND mark=? LIMIT 1", (tenant, ids[0])).fetchone()
    if old and old["mark"] != ids[0]:
        raise ValueError(f"这是另一个租户的导出，不是 {tenant}")
    if other:
        raise ValueError(f"这个租户已经用名称 {other['tenant']} 导入过。--tenant 写同一个名称")
    return ids[0]


# ---------- removing ----------

def remove(provider: str, tenant: str, client: str, by: str) -> list[str]:
    """Write down that the grants of this application shall go. Returns the lines for the administrator: shell commands of GAM, or requests to Graph."""
    reviewers.require(by, "要求删除应用授权", *DECIDERS)
    client = client.lower() if provider == "entra" else client
    if not client:
        raise ValueError("没有应用编号，写不出删除命令。在管理控制台中查看这个应用")
    with db(SCHEMA) as c:
        found = rows(c.execute("SELECT * FROM application_grants WHERE provider=? AND tenant=? AND client=? AND gone IS NULL ORDER BY path, person", (provider, tenant, client)))
        if not found:
            raise ValueError(f"没有这个应用的授权：{printable(client, 100)}。用 application-grants list 核对应用编号和租户")
        c.executemany("UPDATE application_grants SET asked=?, returned=0 WHERE provider=? AND tenant=? AND item=?", [(time.time(), provider, tenant, g["item"]) for g in found])
        emit("application_grants_removal", "identity", provider=provider, tenant=tenant, client=printable(client), grants=len(found), user=by)
    return [shlex.join(["gam", "user", g["person"], "delete", "token", "clientid", client]) if provider == "google" else f"DELETE {GRAPH}{g['path']}" for g in found]


def _waiting(tenant: str) -> list[dict]:
    """The grants of Entra that shall be gone. None is an error: a mistyped name of the tenant looks the same, and must not end as a check without findings."""
    with db(SCHEMA) as c:
        found = rows(c.execute("SELECT * FROM application_grants WHERE provider='entra' AND tenant=? AND asked IS NOT NULL AND gone IS NULL ORDER BY seen, path", (tenant,)))
    if not found:
        raise ValueError(f"{printable(tenant)} 没有等待核对的删除。核对 --tenant 的写法，或者先运行 application-grants remove")
    return found


def check_request(tenant: str) -> tuple[dict, int]:
    """The body for POST $batch that asks for each grant that shall be gone, and how many did not fit. The first question shows which tenant answers."""
    found = _waiting(tenant)
    now = found[:BATCH - 1]
    return {"requests": [{"id": "tenant", "method": "GET", "url": f"/servicePrincipals(appId='{GRAPH_APP}')?$select=id"},
                         *({"id": g["path"].rpartition("/")[2], "method": "GET", "url": g["path"]} for g in now)]}, len(found) - len(now)


def _answered(body: object, at: float) -> float:
    """The time of an answer. An error of Graph has its own date (UTC), and the earlier one counts."""
    e = body.get("error") if isinstance(body, dict) else None
    inner = (e.get("innerError") or e.get("innererror")) if isinstance(e, dict) else None
    try:
        return min(at, timestamp(inner["date"]))
    except (KeyError, TypeError, ValueError):
        return at


def import_check(path: Path, tenant: str, at: float, by: str) -> dict:
    """The answer to check_request(). Only 404 says that a grant is gone; 403 or 429 say nothing."""
    reviewers.require(by, "导入应用授权", *DECIDERS)
    with config_files.naming(path):
        digest, _ = _start("entra", "check", tenant, [path], at)
        waiting = _waiting(tenant)  # before the file counts as used
        answers = {r["id"]: r for r in json.loads(read(path).removeprefix("\ufeff"))["responses"]}
        control = answers.pop("tenant", {})
        if control.get("status") != 200:
            raise ValueError("没有“tenant”这一条的回答，不能确认是哪个租户。用 application-grants check-request 的完整内容重新查询")
        mark = _tenant_mark([control["body"]["id"]], tenant)
        out = {"gone": 0, "still": 0, "unchecked": 0}
        with db(SCHEMA) as c:
            for g in waiting:
                r = answers.get(g["path"].rpartition("/")[2], {})
                when, status = _answered(r.get("body"), at), r.get("status")
                fresh = when > max(g["seen"], g["asked"])
                what = {404: "gone", 200: "still"}.get(status, "unchecked") if fresh else "unchecked"
                out[what] += 1
                if what != "unchecked":
                    c.execute(f"UPDATE application_grants SET {'gone' if what == 'gone' else 'seen'}=? WHERE provider='entra' AND tenant=? AND item=?", (when, tenant, g["item"]))
            c.execute("INSERT INTO application_grant_imports VALUES(?,'entra',?,'check',?,?,'[]',?,'[]',0)", (digest, tenant, at, mark, by))
            emit("application_grants_checked", "identity", tenant=tenant, user=by, **out)
    return out


# ---------- the report ----------

def approved(path: Path) -> dict[tuple[str, str], set[str] | None]:
    """{(provider, client id): access}. None: past its date, so somebody has to look again (USE-14)."""
    out = {}
    with config_files.naming(path):
        for x in config_files.mapping(path)["applications"]:
            allowed, until = set(x["access"]), x["until"]
            if x["provider"] not in ("google", "entra") or type(until) is not date or allowed - (ACCESS.keys() - {"other"}):
                raise ValueError(f"{printable(str(x['name']))}：provider 写 google 或 entra，until 写日期，access 从这些中选：{'、'.join(k for k in ACCESS if k != 'other')}")
            out[(x["provider"], str(x["client-id"]).lower())] = allowed if until >= today() else None
    return out


def _state(g: dict) -> str:
    if g["gone"]:
        return "gone"
    if not g["asked"]:
        return ""
    return "returned" if g["returned"] else "still" if g["seen"] > g["asked"] else "unchecked"


def applications(ok: Path) -> list[dict]:
    """One entry for each application of a tenant. `people` are identifiers of accounts only behind `who`."""
    allowed, out = approved(ok), {}
    with db(SCHEMA) as c:
        found = rows(c.execute("SELECT * FROM application_grants ORDER BY provider, tenant, client, seen, item"))
        last = {(r["provider"], r["tenant"]): r["at"] for r in c.execute("SELECT provider, tenant, max(at) AS at FROM application_grant_imports WHERE kind='list' GROUP BY provider, tenant")}
    for g in found:
        a = out.setdefault((g["provider"], g["tenant"], g["client"] or f" {g['name']}"), {  # without a number each name is one application, and none is approved
            "provider": g["provider"], "tenant": g["tenant"], "client": g["client"], "known": "", "who": set(), "everyone": False, "access": set(), "state": {}, "old": 0, "open": 0})
        a["name"], a["publisher"] = g["name"], g["publisher"]  # of the newest
        a["known"] = a["known"] or recognise(g["provider"], g["client"], g["name"], g["publisher"])
        if s := _state(g):
            a["state"][s] = a["state"].get(s, 0) + 1
        if g["gone"]:
            continue
        a["open"] += 1
        a["old"] += g["seen"] < last[(g["provider"], g["tenant"])]
        may = set().union(*(access(g["provider"], s) for s in g["scopes"].split())) if g["scopes"].split() else {"other"}
        if g["person"]:
            a["who"].add(g["person"])
        else:
            a["everyone"] = True
            may |= {"everyone"} if may else set()
        a["access"] |= may
    for (provider, _, client), a in out.items():
        have = allowed.get((provider, client.lower()))
        beyond = a["access"] - (have or set())
        a["group"] = "expired" if (provider, client.lower()) in allowed and have is None else ("excess" if beyond else "approved") if have is not None \
            else "unapproved" if a["known"] else "unknown" if a["access"] & (HIGH | {"other"}) or not a["client"] else "low"
        if a["group"] in ("approved", "low") and a["state"].keys() & {"returned", "still", "unchecked"}:
            a["group"] = "pending"
        a |= {"people": len(a["who"]), "who": sorted(a["who"]), "access": [k for k in ACCESS if k in a["access"]], "beyond": [k for k in ACCESS if k in beyond] if have is not None else []}
    return sorted(out.values(), key=lambda a: (not a["everyone"], -a["people"], a["provider"], a["tenant"], a["client"]))


def imports() -> list[dict]:
    """The newest export of each tenant. What was not read stays open until a whole export names at least as many people: a whole export of one person does not make up for it."""
    out = {}
    with db(SCHEMA) as c:
        found = rows(c.execute("SELECT provider, tenant, at, gaps, unread, people FROM application_grant_imports WHERE kind='list' ORDER BY provider, tenant, at, rowid"))
    for r in found:
        r |= {"gaps": json.loads(r["gaps"]), "unread": json.loads(r["unread"])}
        need = r["people"] if r["unread"] else 0
        if (old := out.get((r["provider"], r["tenant"]))) and old["unread"] and (r["unread"] or r["people"] < old["need"]):
            need = max(need, old["need"])
            if not r["unread"]:
                r["unread"] = old["unread"]
                r["gaps"].append("没有读完的是更早的一份导出。最新的一份人更少，不能代替它")
        out[(r["provider"], r["tenant"])] = {**r, "need": need}
    return [{k: v for k, v in r.items() if k != "need"} for r in out.values()]


def conditions(read_from: list[dict]) -> list[str]:
    return [CONDITIONS[p] for p in sorted({r["provider"] for r in read_from})]


def _named(client: str, name: str) -> str:
    """The application writes its name itself and can write our words into it: so the name is always the last thing on its line."""
    return f"{printable(client, 400) or '（没有应用编号）'}  应用自己写的名称：{printable(name, 80) or '（没有名称）'}"


def _limits(r: dict) -> list[str]:
    return [*(f"[没有读完] {x}。交人工处理" for x in r.get("unread", [])), *(f"[没有核对] {g}" for g in r.get("gaps", []))]


def text(found: list[dict], read_from: list[dict], names: bool) -> str:
    out = [f"{r['provider']}  {r['tenant']}  {now_iso(r['at'])[:16]} UTC 的导出" + (f"，含 {r['people']} 人" if r["people"] else "") + "".join(f"\n   {x}" for x in _limits(r)) for r in read_from]
    for group, title in GROUPS.items():
        here = [a for a in found if a["group"] == group and a["open"]]
        out.append(f"{title}：{len(here)} 个")
        for a in here:
            by = {"id": "，厂商公布的编号", "guess": "，按名称猜测"}.get(a["known"], "")
            who = "、".join(x for x in ("全体员工" if a["everyone"] else "", f"{a['people']} 人" if a["people"] else "") if x)
            out.append(f"   {a['provider']} {a['tenant']}{by}  {who}  权限：{'、'.join(ACCESS[k] for k in a['access']) or '只有基本资料'}"
                       + (f"  超出：{'、'.join(ACCESS[k] for k in a['beyond'])}" if a["beyond"] else "") + "".join(f"  {STATES[s]} {n}" for s, n in a["state"].items())
                       + (f"  最新的导出没有提到 {a['old']} 项" if a["old"] else ""))
            out.append(f"      {_named(a['client'], a['name'])}")
            if names and a["who"]:
                out.append(f"      {'、'.join(printable(p) for p in a['who'])}")
    n = lambda g: sum(a["group"] == g and a["open"] > 0 for a in found)
    out.append(f"其他：已批准 {n('approved')} 个；不像 AI 应用、权限低 {n('low')} 个；已确认删除 {sum(a['state'].get('gone', 0) for a in found)} 项授权")
    return "\n".join([*out, *conditions(read_from), PREVENT])


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)

    def importing(name: str, about: str):
        x = s.add_parser(name, help=about)
        x.add_argument("--tenant", required=True, help="Google 写公司的域名；Entra 写自己取的名称，每次相同")
        x.add_argument("--exported-at", required=True, metavar="时间", help="开始导出的时间，例如 2026-12-26T10:30+08:00。不写时区算 UTC")
        x.add_argument("--by", required=True, help="办理的安全人员或管理员")
        return x
    importing("import-google", f"导入 GAM 的名单。没有读完，或者要求删除的授权没有确认时，返回 1。导出命令：{GOOGLE_EXPORT}").add_argument("file", type=Path)
    x = importing("import-entra", "导入 Microsoft Graph 的名单。没有读完，或者要求删除的授权没有确认时，返回 1")
    x.add_argument("--grants", type=Path, nargs="+", required=True, help="GET /oauth2PermissionGrants。有多页时把各页的 value 合成一个文件，保留 @odata.context：分成多个文件时看不出中间有没有缺页"), x.add_argument("--principals", type=Path, nargs="+", required=True, help="GET /servicePrincipals，每页一个文件")
    x.add_argument("--app-roles", type=Path, nargs="+", default=[], help="GET /servicePrincipals/{资源的对象编号}/appRoleAssignedTo，每个 API 一个文件，至少导出 Microsoft Graph 的。不是 appRoleAssignments")
    importing("import-check", "导入 check-request 的回答：只有它能确认 Entra 的授权已经删除").add_argument("file", type=Path)
    x = s.add_parser("list", help="没有批准的 AI 应用、超出批准的权限和要人工判断的应用；有任何一个，或者名单没有读完时，返回 1")
    x.add_argument("--approved", type=Path, required=True, help=f"批准的应用，见 products/examples/approved-applications.yaml。access 可以写：{'、'.join(f'{k}（{v}）' for k, v in ACCESS.items() if k != 'other')}")
    x.add_argument("--format", choices=["text", "json"], default="text"), x.add_argument("--names", action="store_true", help="列出人员。要写 --by"), x.add_argument("--by", help="security 或 admin，在终端登录")
    x = s.add_parser("remove", help="登记要删除的应用，并写出管理员要运行的命令。本工具不连接 Google 和 Microsoft")
    x.add_argument("client", help="应用编号"), x.add_argument("--provider", choices=["google", "entra"], required=True), x.add_argument("--tenant", required=True), x.add_argument("--by", required=True, help="办理的安全人员或管理员")
    s.add_parser("check-request", help="写出核对 Entra 删除结果的查询").add_argument("--tenant", required=True)

    def show(a) -> int:
        if a.names:
            if not a.by:
                raise ValueError("--names 要同时写 --by，并在终端登录")
            reviewers.login(a.by)
            reviewers.require(a.by, "查看人员", *DECIDERS)
        found, read_from = applications(a.approved), imports()
        if not read_from:
            raise ValueError("还没有导入任何名单。先运行 application-grants import-google 或 import-entra")
        if a.names:
            emit("application_grants_read", "identity", user=a.by, names=True)
        if a.format == "json":
            print(json.dumps({"imports": read_from, "applications": [{k: v for k, v in x.items() if k != "who" or a.names} for x in found], "conditions": conditions(read_from)}, ensure_ascii=False, indent=2))
        else:
            print(text(found, read_from, a.names))
        return 1 if any(x["group"] in GROUPS and x["open"] for x in found) or any(r["unread"] for r in read_from) else 0

    def go(a) -> int:
        if a.action == "list":
            return show(a)
        a.tenant = a.tenant.lower()  # a domain in other letters is the same tenant
        if a.action == "check-request":
            ask, left = check_request(a.tenant)
            print(json.dumps(ask, ensure_ascii=False, indent=2))
            print(f"用 POST {GRAPH}/$batch 发送，把回答存成文件，再运行 import-check。" + (f"还有 {left} 项，导入后再运行一次" if left else ""), file=sys.stderr)
            return 0
        for f in [a.file] if a.action in ("import-google", "import-check") else [*a.grants, *a.principals, *a.app_roles] if a.action == "import-entra" else []:
            existing(f)
        try:
            at = timestamp(a.exported_at) if a.action != "remove" else 0
        except ValueError:
            raise ValueError("--exported-at 不是时间。例如 2026-12-26T10:30+08:00") from None
        reviewers.login(a.by)
        if a.action == "remove":
            print("\n".join(remove(a.provider, a.tenant, a.client, a.by)))
            # Not beside the commands: the whole output may be pasted into a shell, and there a `#` is not always a comment
            print("由管理员核对后运行。这些命令含人员账号，不要转发。运行后：" + (f"{GOOGLE_EXPORT}，再运行 import-google" if a.provider == "google" else "application-grants check-request。已经发出的访问令牌在到期前仍然有效"), file=sys.stderr)
            return 0
        r = import_google(a.file, a.tenant, at, a.by) if a.action == "import-google" else import_check(a.file, a.tenant, at, a.by) if a.action == "import-check" \
            else import_entra(a.grants, a.principals, a.app_roles, a.tenant, at, a.by)
        waiting = f"仍在 {r['still']}，没有核对 {r['unchecked']}"
        print(f"确认删除 {r['gone']}，{waiting}" if a.action == "import-check" else f"读到 {r['grants']} 项授权，确认删除 {r['gone']}，删除后又出现 {r['returned']}。其他要求删除的授权：{waiting}")
        for client, name in r.get("back", []):
            print(f"   {_named(client, name)}")
        for x in _limits(r):
            print(x)
        if a.action != "import-check":
            print(CONDITIONS["google" if a.action == "import-google" else "entra"])
        return 1 if r.get("unread") or r.get("returned") or r.get("still") or r.get("unchecked") else 0
    p.set_defaults(fn=go)
