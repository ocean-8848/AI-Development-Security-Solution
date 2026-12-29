"""K02 The one central service for what computers report. Computers write with their own credential; people and tools read with a token, and every question is logged.

    POST /v1/reports     the inventory of a computer          X-Device, X-Signature: HMAC-SHA256 of the body
    POST /v1/enroll      a new computer changes its enrollment token for a credential of its own
    POST /v1/problems    the collector could not make its report. Signed like a report
    POST /v1/telemetry   events of agents and Hooks           the same. Stored for the next stage
    GET  /v1/affected    ?ref=npm:postmark-mcp@1.0.16         Authorization: Bearer <read token> with the scope `affected`. &format=csv: the list for a ticket system
    GET  /v1/coverage                                         the same, with the scope `coverage`

An answer names people, computers and accounts only for a token that also has the scope `names`: who has what installed is a map for an attacker too.
"""
from __future__ import annotations

from inspection_runtime.data_types import printable
from inspection_runtime.state_store import emit, now_iso
from . import approved_standard, collector_health, device_registry, impact_query, report_store


def coverage(fresh_hours: float = device_registry.FRESH_HOURS, unread_runs: int = collector_health.UNREAD_RUNS) -> dict:
    """How many of the company's computers have reported lately. Without the list of MDM the total is not known."""
    everyone = device_registry.devices(fresh_hours)
    known = [d for d in everyone.values() if d["state"] != "revoked"]
    expected = [d for d in known if d["expected"]]
    fresh = [d for d in expected if d["state"] == "fresh"]
    late = [{"device": d["device"], "person": d["person"], "state": d["state"], "last": now_iso(d["last"])[:16] if d["last"] else "", "expected": d["expected"]} for d in known if d["state"] != "fresh"]
    return {"collectors": collector_health.versions(everyone), "troubles": collector_health.troubles(everyone, unread_runs), "expected": len(expected), "fresh": len(fresh), "percent": round(100 * len(fresh) / len(expected), 1) if expected else None,
            "late": sorted(late, key=lambda x: (x["last"], x["device"])), "unlisted": sorted(d["device"] for d in known if not d["expected"]) if expected else [], "failed": report_store.failed_sources(),
            "standard": [{k: x[k] for k in ("device", "account", "version", "sha256", "origin", "owner", "places")} for x in report_store.standards()],
            "approved_standard": next((x["hook"] for x in approved_standard.approved()), None)}


def counts(c: dict) -> dict:
    """The coverage without a person or a computer in it."""
    places = [x for s in c["standard"] for x in s["places"]]
    return {k: c[k] for k in ("expected", "fresh", "percent", "approved_standard", "collectors")} | {"troubles": {k: n for k in collector_health.KINDS if (n := sum(x["kind"] == k for x in c["troubles"]))}} | {k: len(c[k]) for k in ("late", "unlisted", "failed")} | \
        {"standard": {f"{client}:{state}": sum((x["client"], x["state"]) == (client, state) for x in places) for client, state in sorted({(x["client"], x["state"]) for x in places})}}


def app():
    from starlette.applications import Starlette
    from starlette.concurrency import run_in_threadpool
    from starlette.responses import JSONResponse, PlainTextResponse
    from starlette.routing import Route

    async def body(request) -> bytes:
        out = bytearray()
        async for part in request.stream():
            out += part
            if len(out) > report_store.MAX_BODY:
                raise ValueError("报告过大")
        return bytes(out)

    def writer(receive):
        async def go(request):
            try:
                raw = await body(request)
                return JSONResponse(await run_in_threadpool(receive, request.headers.get("x-device", ""), raw, request.headers.get("x-signature", "")))
            except report_store.Refused as e:
                return JSONResponse({"error": str(e)}, 401)
            except ValueError as e:
                return JSONResponse({"error": str(e)}, 413 if str(e) == "报告过大" else 422)
        return go

    def question(name: str, answer):
        async def go(request):
            scheme, _, token = request.headers.get("authorization", "").partition(" ")
            known = await run_in_threadpool(device_registry.reader, token) if scheme.lower() == "bearer" and token else None
            if not known:
                return JSONResponse({"error": "需要有效的读取令牌"}, 401)
            who, scopes = known
            ref, names = printable(request.query_params.get("ref", ""), 200), "names" in scopes
            await run_in_threadpool(lambda: emit("inventory_read", "shadow", reader=who, question=name, ref=ref, names=names, allowed=name in scopes))
            if name not in scopes:
                return JSONResponse({"error": f"这个令牌的范围不包括 {name}"}, 403)
            try:
                found = await run_in_threadpool(answer, ref, names, request.query_params.get("format", "json"))
                return PlainTextResponse(found, media_type="text/csv") if isinstance(found, str) else JSONResponse(found)
            except ValueError as e:
                return JSONResponse({"error": str(e)}, 422)
        return go

    def affected(ref: str, names: bool, form: str):
        if form not in ("json", "csv"):
            raise ValueError("format 写 json 或 csv")
        r = impact_query.affected(ref)
        r = r if names else impact_query.without_names(r)
        return impact_query.as_csv(r) if form == "csv" else impact_query.as_check(r)

    def covered(ref: str, names: bool, form: str) -> dict:
        return coverage() if names else counts(coverage())

    async def health(_):
        return JSONResponse({"ok": True})

    return Starlette(routes=[Route("/healthz", health), Route("/v1/reports", writer(report_store.receive), methods=["POST"]), Route("/v1/problems", writer(report_store.receive_problem), methods=["POST"]),
                             Route("/v1/enroll", writer(report_store.receive_joining), methods=["POST"]), Route("/v1/telemetry", writer(report_store.receive_events), methods=["POST"]),
                             Route("/v1/affected", question("affected", affected)), Route("/v1/coverage", question("coverage", covered))])
