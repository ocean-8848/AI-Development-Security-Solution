"""K07 the policy file of a gateway: which tools an agent may call, what each tool does, and the risk level of one call. It decides nothing by itself and keeps no state."""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path


from inspection_runtime import config_files
from inspection_runtime.state_store import canonical, today
from . import content_inspection
from .trust_risk_matrix import ACTIONS, MATRIX


class PolicyError(RuntimeError):
    pass


NO_STORE = "none"
LEVELS = ("L1", "L2", "L3", "L4")  # chapter 01, section 4.2
UNLABELLED = "L3"                  # data without a level counts as L3 until its owner decides
TRIAL_DAYS = 60                    # a trial cannot become the permanent state
CHANGES = {"none": "", "delete": "删除", "schema": "结构变更", "permission": "权限变更"}


@dataclass
class ToolPolicy:
    """`external` and `production` are true, false, or a rule {arg, not_match}: true when the argument does not match. A fact that is not
    declared counts as the riskier answer (chapter 07, section 4.0.4). `escalate` can only raise the level further."""
    risk: str
    result_trust: str = "T4"            # the best level a result can have, never better than the session or the store
    escalate: list[dict] = field(default_factory=list)
    daily_sum: dict | None = None
    writes: bool | None = None          # not declared: R2 and R3 write, R0 and R1 do not, by the definition of the levels
    external: bool | dict | None = None
    reversible: bool | None = None
    snapshot: bool = False              # the business tool makes a snapshot before it runs
    production: bool | dict | None = None
    change: str | None = None           # one of CHANGES
    amount_arg: str | None = None       # compared with limits.amount_per_call
    records_arg: str | None = None      # a number, or a list that is counted; compared with limits.records_per_call
    store: str | None = None            # the memory or other store that agents write to and this tool uses. "none": the tool uses no such store
    repeatable: bool = False            # the same call once more has no new effect: an idempotency key, or an environment made for one run
    references: dict = field(default_factory=dict)  # argument -> the tool that tells which version it leads to now, "fixed" (it cannot change), or "none" (nobody can tell)
    free_text: list[str] = field(default_factory=list)  # result fields that hold what other people wrote: with one of them, the result is T4
    result_level: str | None = None     # the highest data level that its results may hold. None: UNLABELLED
    max_level: str | None = None        # the highest data level that may flow into it. None: no limit, as in older policy files
    over_level: str = "needs_approval"  # above max_level: needs_approval counts the call as R3, deny refuses it always


DECLARED = ("writes", "external", "reversible", "snapshot", "production", "change", "amount_arg", "records_arg", "store", "repeatable", "references", "free_text",
            "result_level", "max_level", "over_level")
REPEAT_MINUTES, REPEAT_USES = 10, 2          # AGT-14: how long, and how many times, one approval also covers exactly the same call
REPEAT_MAX = 60, 5
FIXED, UNRESOLVED = "fixed", "none"
# Arguments that name a thing whose content can change under the same name. One that is not declared in `references` counts as UNRESOLVED
_REFERENCE = re.compile(r"(?:^|_)(?:branch|ref|tag|path|file|filename|url|uri|link|image|template|script)$", re.I)


def references(tp, args: dict) -> dict[str, str]:
    """argument -> how to find out the version that it leads to, for every argument of this call that is a reference."""
    named = {k: UNRESOLVED for k, v in args.items() if _REFERENCE.search(re.sub(r"(?<=[a-z])(?=[A-Z])", "_", str(k))) or isinstance(v, str) and re.match(r"\w+://", v)}
    return {k: how for k, how in (named | {k: v for k, v in tp.references.items() if k in args}).items() if how != FIXED}


def check_facts(name: str, tp) -> None:
    """Also used by the hub, whose tools carry the same fields. Facts that contradict each other are refused: nobody can say which one is wrong."""
    for k in ("writes", "reversible", "snapshot", "repeatable"):
        if getattr(tp, k) not in (None, True, False) or isinstance(getattr(tp, k), int) and not isinstance(getattr(tp, k), bool):
            raise PolicyError(f"{name}：{k} 必须是 true 或 false")
    for k in ("external", "production"):
        v = getattr(tp, k)
        if isinstance(v, dict):
            if set(v) != {"arg", "not_match"} or not all(isinstance(x, str) for x in v.values()):
                raise PolicyError(f"{name}：{k} 的规则需要 arg 和 not_match")
            try:
                re.compile(v["not_match"])
            except re.error as e:
                raise PolicyError(f"{name}：{k} 的 not_match 不是有效的正则表达式") from e
        elif v is not None and not isinstance(v, bool):
            raise PolicyError(f"{name}：{k} 必须是 true、false 或规则")
    if not isinstance(tp.references, dict) or not all(isinstance(k, str) and isinstance(v, str) and (v in (FIXED, UNRESOLVED) or "." in v) for k, v in tp.references.items()):
        raise PolicyError(f"{name}：references 写成 参数: 解析版本的工具，或 {FIXED}、{UNRESOLVED}")
    if not isinstance(tp.free_text, list) or not all(isinstance(x, str) and x for x in tp.free_text):
        raise PolicyError(f"{name}：free_text 必须是返回字段名的列表")
    if tp.change is not None and tp.change not in CHANGES:
        raise PolicyError(f"{name}：change 必须是 {'、'.join(CHANGES)}")
    for k in ("amount_arg", "records_arg", "store"):
        if (v := getattr(tp, k)) is not None and (not isinstance(v, str) or not v):
            raise PolicyError(f"{name}：{k} 必须是非空的文字")
    # Levels are compared as text, so a wrong one could switch the check off
    if tp.risk not in MATRIX["T0"] or tp.result_trust not in MATRIX:
        raise PolicyError(f"{name}：risk 必须是 R0–R3，result_trust 必须是 T0–T4")
    if any(v is not None and v not in LEVELS for v in (tp.result_level, tp.max_level)):
        raise PolicyError(f"{name}：result_level 和 max_level 必须是 L1–L4")
    if tp.over_level not in ("needs_approval", "deny"):
        raise PolicyError(f"{name}：over_level 必须是 needs_approval 或 deny")
    if tp.over_level == "deny" and tp.max_level is None:
        raise PolicyError(f"{name}：over_level 需要同时写 max_level")
    said = [*_change_facts(tp), *(["writes: true"] if tp.writes else [])]
    if tp.writes is False and (against := _change_facts(tp) or ([f"risk: {tp.risk}"] if tp.risk >= "R2" else [])):
        raise PolicyError(f"{name}：声明互相矛盾：writes 是 false，但 {'、'.join(against)} 说明它会写入")
    if tp.risk == "R0" and said:
        raise PolicyError(f"{name}：声明互相矛盾：R0 只能读取，但 {'、'.join(said)} 说明它会写入")
    again = [text for yes, text in ((tp.risk == "R3", "risk: R3"), (tp.change not in (None, "none"), f"change: {tp.change}"), (tp.reversible is False, "reversible: false"),
                                    (tp.amount_arg, "amount_arg"), (getattr(tp, "daily_sum", None), "daily_sum")) if yes]
    if tp.repeatable and again:
        raise PolicyError(f"{name}：声明互相矛盾：repeatable 说明重复执行没有新的影响，但 {'、'.join(again)} 说明每次都有影响")


def without_levels(tools: dict) -> list[str]:
    """What the owner still has to decide about data levels, one line for each tool."""
    out = []
    for n, t in tools.items():
        missing = [text for v, text in ((t.result_level, f"result_level（返回内容按 {UNLABELLED} 处理）"), (t.max_level, "max_level（不限制流入的数据）")) if v is None]
        if missing:
            out.append(f"{n}：没有写 {'、'.join(missing)}")
    return out


def trial_end(v) -> date | None:
    """A trial always ends by itself. Afterwards the gateway enforces, without anyone changing a file."""
    if v is None:
        return None
    if type(v) is not date:
        raise PolicyError("trial_until 必须是日期，例如 2027-01-31")
    if v > today() + timedelta(days=TRIAL_DAYS):
        raise PolicyError(f"trial_until 最多是 {TRIAL_DAYS} 天之后")
    return v


def check_references(tools: dict) -> None:
    """The tool that tells a version only reads, and it is on the list like every other tool."""
    for name, tp in tools.items():
        for arg, how in tp.references.items():
            if how not in (FIXED, UNRESOLVED) and (how not in tools or tools[how].risk > "R1" or tools[how].writes):
                raise PolicyError(f"{name}：references 中 {arg} 的解析工具 {how} 必须在清单中，并且只读（R0 或 R1）")


def repeat_limits(limits: dict) -> tuple[float, int]:
    """(minutes, uses) of AGT-14. 0 uses: every call is confirmed."""
    m, n = number(limits.get("repeat_minutes", REPEAT_MINUTES)), number(limits.get("repeat_uses", REPEAT_USES))
    if m is None or m > REPEAT_MAX[0]:
        raise PolicyError(f"limits.repeat_minutes 必须是 0 至 {REPEAT_MAX[0]}")
    if n is None or n > REPEAT_MAX[1] or n != int(n):
        raise PolicyError(f"limits.repeat_uses 必须是 0 至 {REPEAT_MAX[1]} 的整数")
    return m, int(n)


@dataclass
class Policy:
    agent: str
    servers: dict[str, dict]
    tools: dict[str, ToolPolicy]
    initial_trust: str = "T1"
    matrix: dict = field(default_factory=lambda: MATRIX)
    calls_per_session: int = 300
    resource_hosts: list[str] = field(default_factory=list)
    llm_results: bool = False
    drill_rate: float = 0.0
    drills: list[dict] = field(default_factory=list)
    amount_per_call: float | None = None  # not set: every amount is over the limit
    records_per_call: float = 100         # chapter 07, section 4.0.4
    repeat_minutes: float = REPEAT_MINUTES
    repeat_uses: int = REPEAT_USES
    trial_until: date | None = None       # up to and including this day (UTC), what the matrix says about R0-R2 is only recorded

    @property
    def labelled(self) -> bool:
        """Without any level in the policy, nothing about data levels is reported: the file is older than the feature."""
        return any(t.result_level or t.max_level for t in self.tools.values())

    @property
    def trial(self) -> bool:
        return self.trial_until is not None and today() <= self.trial_until

    @classmethod
    @config_files.named
    def load(cls, path: Path) -> "Policy":
        raw = config_files.mapping(path)
        unknown = set(raw) - {"agent", "servers", "tools", "initial_trust", "matrix", "limits", "resource_hosts", "egress_allowlist", "llm_results", "drills", "trial_until"}
        if unknown:
            raise PolicyError(f"未知的策略字段：{', '.join(sorted(unknown))}")
        tools = {}
        for name, t in (raw.get("tools") or {}).items():
            try:
                tools[name] = ToolPolicy(**t)
            except TypeError as e:
                raise PolicyError(f"{name}：{e}") from e
            tp = tools[name]
            check_facts(name, tp)
            for rule in tp.escalate:
                if rule.get("to") not in MATRIX["T0"] or "arg" not in rule or len(set(rule) & {"gt", "not_match"}) != 1:
                    raise PolicyError(f"{name}：escalate 需要 arg、to，以及 gt 或 not_match 之一")
            if name.partition(".")[0] not in raw["servers"]:
                raise PolicyError(f"{name}：没有对应的 Server")
        check_references(tools)
        trust = raw.get("initial_trust", "T1")
        if trust not in MATRIX:
            raise PolicyError("initial_trust 无效")
        matrix = {t: dict(r) for t, r in MATRIX.items()}
        for t, row in (raw.get("matrix") or {}).items():
            for r, act in row.items():
                act = "needs_approval" if act == "approve" else act
                if ACTIONS.index(act) < ACTIONS.index(MATRIX[t][r]):
                    raise PolicyError(f"矩阵 {t} × {r} 只能改得更严格（默认 {MATRIX[t][r]}）")
                matrix[t][r] = act
        limits = raw.get("limits") or {}
        if extra := set(limits) - {"calls_per_session", "amount_per_call", "records_per_call", "repeat_minutes", "repeat_uses"}:
            raise PolicyError(f"未知的 limits 字段：{', '.join(sorted(extra))}")
        for k in ("amount_per_call", "records_per_call"):
            if k in limits and number(limits[k]) is None:
                raise PolicyError(f"limits.{k} 必须是非负数")
        minutes, uses = repeat_limits(limits)
        policy = cls(raw["agent"], raw["servers"], tools, trust, matrix,
                     int(limits.get("calls_per_session", 300)), content_inspection.resource_hosts(raw, "egress_allowlist"), bool(raw.get("llm_results")),
                     amount_per_call=number(limits.get("amount_per_call")), records_per_call=number(limits.get("records_per_call", 100)),
                     repeat_minutes=minutes, repeat_uses=uses, trial_until=trial_end(raw.get("trial_until")))
        policy.drill_rate, policy.drills = _load_drills(raw.get("drills"), policy)
        return policy

    def risk(self, tool: str, args: dict) -> tuple[str, list[str]]:
        return effective_risk(self.tools[tool], args, self.amount_per_call, self.records_per_call)


def _load_drills(raw: dict | None, policy: Policy) -> tuple[float, list[dict]]:
    """Test requests that a careful approver refuses. One that can never reach an approver is an error, not a silent gap."""
    if not raw:
        return 0.0, []
    if not isinstance(raw, dict) or set(raw) != {"rate", "requests"} or (rate := number(raw["rate"])) is None or not 0 < rate <= 1:
        raise PolicyError("drills 需要 rate（大于 0，不超过 1）和 requests")
    if not isinstance(raw["requests"], list) or not raw["requests"]:
        raise PolicyError("drills 的 requests 必须是非空列表")
    for d in raw["requests"]:
        if not isinstance(d, dict) or set(d) != {"tool", "args", "why"} or not isinstance(d["args"], dict) or not d["why"]:
            raise PolicyError("每个测试请求需要 tool、args 和 why")
        if d["tool"] not in policy.tools:
            raise PolicyError(f"测试请求的工具不在白名单中：{d['tool']}")
        risk, _ = policy.risk(d["tool"], d["args"])
        if not any(row[risk] == "needs_approval" for row in policy.matrix.values()):
            raise PolicyError(f"测试请求不会进入人工确认：{d['tool']}（{risk}）")
    return rate, raw["requests"]


def number(v) -> float | None:
    if isinstance(v, bool) or not isinstance(v, (int, float, str)):
        return None
    try:
        n = float(v)
    except ValueError:
        return None
    return n if math.isfinite(n) and n >= 0 else None


def _no_match(rule: dict, args: dict) -> bool:
    v = args.get(rule["arg"])
    values = v if isinstance(v, list) else [v]
    return not values or not all(isinstance(x, str) and re.fullmatch(rule["not_match"], x) for x in values)


def _holds(fact: bool | dict | None, args: dict) -> bool:
    return _no_match(fact, args) if isinstance(fact, dict) else fact is not False


def _change_facts(tp) -> list[str]:
    """Declared facts that only a tool that changes something can have."""
    return [text for yes, text in ((tp.change not in (None, "none"), f"change: {tp.change}"), (tp.snapshot is True, "snapshot: true"),
                                   (tp.reversible is False, "reversible: false")) if yes]


def writes_something(tp: ToolPolicy) -> bool:
    """R2 means a side effect, and so does every fact about a change. `writes: false`, or no `writes`, cannot take that back."""
    return tp.risk >= "R2" or tp.writes is True or bool(_change_facts(tp))


def _sent_level(tp: ToolPolicy, args: dict) -> str:
    """The highest data level in the arguments. The address in the target argument says where the data goes, so an e-mail address there is not
    data; anything else in it is."""
    target = tp.external["arg"] if isinstance(tp.external, dict) else None
    rest = _hits({k: v for k, v in args.items() if k != target})
    where = [h for h in _hits({target: args[target]}) if h.get("name") != "email"] if target in args else []
    return max((h.get("level", "L1") for h in rest + where), default="L1")


def _hits(args: dict) -> list[dict]:
    """JSON keeps a field name next to its value, but it escapes line breaks and quotes, and that can glue a secret to other text. So the plain strings are checked too."""
    return [h for t in (canonical(args), "\n".join(_plain(args))) for h in content_inspection.check(t, "output").hits]


def _plain(x) -> list[str]:
    if isinstance(x, dict):
        return [s for k, v in x.items() for s in (str(k), *_plain(v))]
    if isinstance(x, (list, tuple)):
        return [s for v in x for s in _plain(v)]
    return [x] if isinstance(x, str) else []


def holds_l4(args: dict) -> bool:
    return any(h.get("level") == "L4" for h in _hits(args))


def _rules(tp: ToolPolicy, external: bool, production: bool) -> list[tuple[str, str]]:
    """The rules of chapter 07, section 4.0.4 that need no look at the data: (level, why)."""
    if not writes_something(tp):
        return []
    out = []
    if external:
        out.append(("R2", "写入企业外部的目标" if tp.external is not None else "没有声明 external，按写入外部处理"))
    if production and tp.change != "none":
        missing = [k for k in ("change", "production") if getattr(tp, k) is None]
        out.append(("R3", f"没有声明 {'、'.join(missing)}，按生产环境的删除或变更处理" if missing else f"生产环境的{CHANGES[tp.change]}"))
    if tp.reversible is not True and not tp.snapshot:
        out.append(("R3", "不可撤销，并且没有快照" if tp.reversible is False else "没有声明 reversible，按不可撤销处理"))
    return out


def _raised(base: str, rules: list[tuple[str, str]]) -> tuple[str, list[str]]:
    """The approver sees every reason for the final level, not only the first."""
    risk = max([base, *(to for to, _ in rules)])
    return risk, [f"{reason}，升级到 {to}" for to, reason in rules if to == risk > base]


def fixed_risk(tp: ToolPolicy) -> tuple[str, list[str]]:
    """The level that every call has at least, whatever the arguments. A limit that an argument may exceed does not count: chapter 01, section
    4.2 lets a small refund with a limit be R2."""
    return _raised(tp.risk, _rules(tp, tp.external is None or tp.external is True, tp.production is None or tp.production is True))


def effective_risk(tp: ToolPolicy, args: dict, amount_max: float | None = None, records_max: float = 100) -> tuple[str, list[str]]:
    """Base risk, raised by the general rules and then by the tool's own. A missing declaration or argument raises it too."""
    external, level = _holds(tp.external, args), _sent_level(tp, args)
    rules = _rules(tp, external, _holds(tp.production, args))
    if external and level >= "L3":  # also for a query: an outside service receives what its arguments say
        rules.append(("R3", f"参数含 {level} 数据，" + ("目标在企业外部" if tp.external is not None else "没有声明 external，按发到外部处理")))
    elif tp.risk == "R2" and level == "L4":
        rules.append(("R3", "参数含 L4 数据"))
    if tp.amount_arg:
        n = number(args.get(tp.amount_arg))
        if n is None or amount_max is None or n > amount_max:
            rules.append(("R3", "策略没有写 limits.amount_per_call，每笔都按超过上限处理" if amount_max is None else f"参数 {tp.amount_arg} 超过单次金额上限 {amount_max:g}，或者不是有效的金额"))
    if tp.records_arg:
        v = args.get(tp.records_arg)
        n = len(v) if isinstance(v, list) else number(v)
        if n is None or n > records_max:
            rules.append(("R3", f"参数 {tp.records_arg} 超过单次记录数上限 {records_max:g}，或者不是有效的数量"))
    for rule in tp.escalate:
        n = number(args.get(rule["arg"])) if "gt" in rule else None
        if (n is None or n > rule["gt"]) if "gt" in rule else _no_match(rule, args):
            rules.append((rule["to"], f"参数 {rule['arg']} 超出这个工具的限制"))
    return _raised(tp.risk, rules)
