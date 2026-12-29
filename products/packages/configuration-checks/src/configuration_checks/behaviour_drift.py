"""K26 declared against observed behaviour of one agent: its hosts, tools, models and call rate."""
from __future__ import annotations


from inspection_runtime import config_files
from inspection_runtime.finding_output import HIGH, MED, Found, path_check
from inspection_runtime.state_store import Audit
from security_policies.text_security import host_matches


def drift(agent: str, declared: dict, events: list[dict] | None = None) -> Found:
    """declared: {hosts: [...], tools: [...], models: [...], max_calls_per_hour: n}. Observed: the shared audit log."""
    f, hours = Found(), {}
    if unknown := set(declared) - {"hosts", "tools", "models", "max_calls_per_hour"}:
        raise ValueError(f"未知的基线字段：{unknown}")
    seen: dict[tuple[str, str], int] = {}
    for e in events if events is not None else Audit().read():
        if e.get("agent") != agent:
            continue
        kind, field = {"egress": ("hosts", "host"), "decision": ("tools", "tool"), "model_call": ("models", "model")}.get(e.get("event"), ("", ""))
        if value := e.get(field, ""):
            seen[kind, value] = seen.get((kind, value), 0) + 1
            hours[e["time"][:13]] = hours.get(e["time"][:13], 0) + 1
    title = {"hosts": "访问了基线之外的地址", "tools": "调用了基线之外的工具", "models": "使用了基线之外的模型"}
    for (kind, value), n in sorted(seen.items()):
        if not (host_matches(value, declared.get(kind, [])) if kind == "hosts" else value in declared.get(kind, [])):
            f.add("B030", HIGH, title[kind], agent, f"{value} × {n}", "CLD-12")
    if (cap := declared.get("max_calls_per_hour")) and (peak := max(hours.values(), default=0)) > cap:
        f.add("B031", MED, "调用频率超过基线", agent, f"每小时最高 {peak}，基线 {cap}", "CLD-12")
    return f


def arguments(p) -> None:
    path_check(p, lambda path, a: drift(a.agent, config_files.mapping(path)), "deploy", ("--agent", {"required": True}))
