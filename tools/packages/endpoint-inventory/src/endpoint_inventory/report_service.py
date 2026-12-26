"""K02 The one central service for what computers report. Computers write with their own credential; people and tools read with a token, and every question is logged.

    POST /v1/reports     the inventory of a computer          X-Device, X-Signature: HMAC-SHA256 of the body
    POST /v1/telemetry   events of agents and Hooks           the same. Stored for the next stage
    GET  /v1/affected    ?ref=npm:postmark-mcp@1.0.16         Authorization: Bearer <read token>
    GET  /v1/coverage                                         the same
"""
from __future__ import annotations

from inspection_runtime.state_store import emit, now_iso
from . import device_registry, impact_query, report_store


def coverage(fresh_hours: float = device_registry.FRESH_HOURS) -> dict:
    """How many of the company's computers have reported lately. Without the list of MDM the total is not known."""
    known = [d for d in device_registry.devices(fresh_hours).values() if d["state"] != "revoked"]
    expected = [d for d in known if d["expected"]]
    fresh = [d for d in expected if d["state"] == "fresh"]
    late = [{"device": d["device"], "person": d["person"], "state": d["state"], "last": now_iso(d["last"])[:16] if d["last"] else "", "expected": d["expected"]} for d in known if d["state"] != "fresh"]
    return {"expected": len(expected), "fresh": len(fresh), "percent": round(100 * len(fresh) / len(expected), 1) if expected else None,
            "late": sorted(late, key=lambda x: (x["last"], x["device"])), "unlisted": sorted(d["device"] for d in known if not d["expected"]) if expected else [], "failed": report_store.failed_sources(),
            "standard": [{k: x[k] for k in ("device", "account", "version", "sha256", "origin", "owner", "places")} for x in report_store.standards()]}


def app():
    from starlette.applications import Starlette
    from starlette.concurrency import run_in_threadpool
    from starlette.responses import JSONResponse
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
            who = await run_in_threadpool(device_registry.reader, token) if scheme.lower() == "bearer" and token else None
            if not who:
                return JSONResponse({"error": "需要有效的读取令牌"}, 401)
            try:
                ref = request.query_params.get("ref", "")
                await run_in_threadpool(lambda: emit("inventory_read", "shadow", reader=who, question=name, ref=ref[:200]))
                return JSONResponse(await run_in_threadpool(answer, ref))
            except ValueError as e:
                return JSONResponse({"error": str(e)}, 422)
        return go

    async def health(_):
        return JSONResponse({"ok": True})

    return Starlette(routes=[Route("/healthz", health), Route("/v1/reports", writer(report_store.receive), methods=["POST"]), Route("/v1/telemetry", writer(report_store.receive_events), methods=["POST"]),
                             Route("/v1/affected", question("affected", lambda ref: impact_query.as_check(impact_query.affected(ref)))), Route("/v1/coverage", question("coverage", lambda _: coverage()))])
