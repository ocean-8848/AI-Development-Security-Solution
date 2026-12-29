"""Runs inside the containers of test_pilot_deployment.py: `serve` is the internal system, `seed` prepares the pilot, `check` is the user."""
import asyncio
import json
import re
import sys
import time
from html import unescape
from pathlib import Path
from urllib.parse import urljoin

D = "pilot.test"
AUD = f"https://release.{D}"
PW = "correct horse battery"


def serve():
    from fastmcp import FastMCP
    from fastmcp.server.dependencies import get_http_headers
    from starlette.responses import JSONResponse

    from nonhuman_identity import agent_identities
    srv = FastMCP("release")

    def caller(scope):  # what an internal system has to do: accept only the exchanged token
        t = get_http_headers(include={"authorization"}).get("authorization", "")
        c = agent_identities.check(t.removeprefix("Bearer "), AUD, scope)
        return f"{c['sub']} via {c['act']['sub']}"

    @srv.tool(name="list")
    def releases() -> str:
        return "release 42 for " + caller("release:read")

    @srv.tool
    def deploy_prod(version: str) -> str:
        return f"deployed {version} for " + caller("release:deploy-prod")

    @srv.custom_route("/api/{path:path}", methods=["GET"])
    async def api(request):
        return JSONResponse({"secret_ok": request.headers.get("authorization") == "Bearer real-secret-0123456789", "path": request.url.path})
    srv.run(transport="http", host="127.0.0.1", port=9000, path="/mcp", allowed_hosts=[f"release.{D}"])


def seed():
    from ai_asset_registry import asset_intake
    from credential_management import credential_vault
    from human_approval import reviewers
    from nonhuman_identity import agent_identities
    from tool_gateway import approval_rules, call_gateway
    reviewers.add("root", "root", "admin", "000", PW)
    for pid, role in (("ann", "employee"), ("bob", "security")):
        reviewers.add(pid, pid, role, "000", PW, by="root")
        reviewers.sign_in(pid, PW)
    card = {"type": "agent", "owners": {"business": "ann", "technical": "ann"}, "max_data_level": "L2", "max_operation_level": "R1", "public": False,
            "affects_people_or_money": False, "in_business_process": False, "reads_t4": False, "local_mcp": False, "policy_gateway": True, "kill_switch": "tool-gateway policy kill",
            "reasons": {"exposure": "one team", "affects_people_or_money": "reads only", "in_business_process": "a pilot"}}
    out = {}
    for name, mode, grants in (("mcp-hub", "obo", {AUD: ["release:read"]}), ("coding-agent", "service", {"adss-cred-proxy": ["use:tickets"]})):
        aid = asset_intake.add({**card, "name": name})
        state = asset_intake.approve(aid, "bob")
        assert state == "approved", state
        out[name] = agent_identities.create(name, aid, "ann", grants, mode)
    credential_vault.put("company-login/web", "web-secret-0123456789", ["company-login"])
    credential_vault.put("tickets/agent", "real-secret-0123456789", ["adss-cred-proxy"])
    call_gateway.State().set_rules(approval_rules.load(Path("/config/approval-rules.yaml")).rules, "root")
    print(json.dumps(out))


def ok(what, cond, note=""):
    print("ok  " if cond else "FAIL", what, "" if cond else note, flush=True)
    if not cond:
        raise SystemExit(1)


async def tool(token, name, args=None):
    from fastmcp import Client
    from fastmcp.client.auth import BearerAuth
    async with Client(f"https://mcp.{D}/mcp", auth=BearerAuth(token)) as c:
        r = await c.call_tool(name, args or {}, raise_on_error=False)
        return r.is_error, r.content[0].text


def check(agent_token):
    import httpx2

    from human_approval import reviewers
    from inspection_runtime.state_store import Audit
    from nonhuman_identity import agent_identities
    from tool_gateway import call_gateway
    web = httpx2.Client(timeout=20)
    r = web.post(f"https://mcp.{D}/mcp", json={})
    ok("no login: 401 and the way to the provider", r.status_code == 401 and "resource_metadata" in r.headers["www-authenticate"], r.headers)

    def login(who):
        r = web.post(f"https://login.{D}/token", auth=("mcp-client", "mcp-secret-0123456789"),
                     data={"grant_type": "password", "username": f"{who}@{D}", "password": "password", "scope": "openid groups"})
        return r.json()["id_token"]
    ann = login("ann")
    bad, text = asyncio.run(tool(ann, "release_list"))
    ok("a tool works and the system sees person and gateway", not bad and text == "release 42 for ann via mcp-hub", text)
    jit = agent_identities.request_jit("mcp-hub", AUD, "release:deploy-prod", "ann", "pilot")
    reviewers.sign_in("bob", PW)
    agent_identities.approve_jit(jit, "bob")
    bad, text = asyncio.run(tool(ann, "release_deploy_prod", {"version": "43"}))
    ok("R3 waits and names the page", bad and f"https://approve.{D}/r/" in text, text)
    rid = re.search(r"/r/(\w+)", text)[1]

    def person(who):
        c = httpx2.Client(timeout=20)
        url = f"https://approve.{D}/login/company?then=/r/{rid}"
        for _ in range(12):
            r = c.get(url)
            if "location" in r.headers:
                url = urljoin(url, r.headers["location"])
            elif 'name="password"' in r.text:
                r = c.post(urljoin(url, unescape(re.search(r'action="([^"]*)"', r.text)[1])), data={"login": f"{who}@{D}", "password": "password"})
                url = urljoin(url, r.headers["location"])
            else:
                break
        ok(f"{who} is logged in on the page", "已登录" in r.text, r.text[-400:])
        return c, c.get(f"https://approve.{D}/r/{rid}").text

    c, page = person("ann")
    ok("the requester cannot approve", "你不能批准" in page, page[-600:])
    c, page = person("bob")
    field = lambda n: re.search(rf'name="{n}" value="([^"]*)"', page)[1]
    r = c.post(f"https://approve.{D}/r/{rid}", headers={"origin": f"https://approve.{D}"},
               data={"csrf": field("csrf"), "stamp": field("stamp"), "answer": "approve", "word": "release.deploy_prod"})
    ok("another person approves", r.status_code == 303, r.text)
    ok("the cookies are for https only", all("__Host-" in x.name for x in c.cookies.jar if "session" in x.name))
    bad, text = asyncio.run(tool(ann, "release_deploy_prod", {"version": "44"}))
    ok("the approval is not for other arguments", bad, text)
    bad, text = asyncio.run(tool(ann, "release_deploy_prod", {"version": "43"}))
    ok("the approved call runs", not bad and text.startswith("deployed 43 for ann"), text)
    bad, text = asyncio.run(tool(ann, "release_deploy_prod", {"version": "43"}))
    ok("and only once", bad, text)

    use = {"X-ADSS-Token": agent_token}
    r = web.get(f"https://cred.{D}/tickets/api/issues", headers=use)
    ok("the proxy adds the real secret", r.status_code == 200 and r.json()["secret_ok"], r.text)
    ok("another path is refused", web.get(f"https://cred.{D}/tickets/api/users", headers=use).status_code == 403)
    ok("no token, no access", web.get(f"https://cred.{D}/tickets/api/issues").status_code == 401)
    for a in ("mcp-hub", "coding-agent"):
        call_gateway.State().kill(a, "test")
    time.sleep(1)
    bad, text = asyncio.run(tool(ann, "release_list"))
    ok("the kill switch stops the gateway", bad and "已停用" in text, text)
    ok("and the proxy", web.get(f"https://cred.{D}/tickets/api/issues", headers=use).status_code in (401, 403))
    n, broken = Audit().verify()
    log = Audit().path.read_text()
    ok(f"the audit chain of three services is whole ({n} events)", n > 10 and broken is None)
    ok("no login token and no secret in the log", ann not in log and "real-secret" not in log and agent_token not in log)
    print("DONE")


if __name__ == "__main__":
    try:
        {"serve": serve, "seed": seed, "check": check}[sys.argv[1]](*sys.argv[2:])
    except Exception as e:  # noqa: BLE001 - the text goes into the report of the test
        print("FAIL", repr(e)[:800])
        raise
