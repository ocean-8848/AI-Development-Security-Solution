"""K20 the threads of a report: findings with the same cause share one, and what does not get a thread of its own stays in one that names it."""
from __future__ import annotations

from .finding_objections import FORM
from .merge_request_audit import SEV, code, short

MAX_THREADS = 20     # in one report. The last one is for everything that is left
MAX_PLACES = 30      # listed in one thread; the numbers of all are in the note


def cause(x: dict) -> tuple[str, str]:
    """A fixed rule says the same for the same defect. A model finds other words every time, so there the kind of defect counts."""
    return x["rule"], x["title"] if x["source"] == "rule" else ""


def groups(findings: list[dict]) -> list[list[dict]]:
    out: dict = {}
    for x in findings:
        out.setdefault((x["handling"], *cause(x)), []).append(x)
    return list(out.values())


def _marks(xs: list[dict]) -> str:
    return "".join(f"<!-- adss-finding:{x['id']} -->\n" for x in xs)


def _end(xs: list[dict]) -> str:
    must = any(x["handling"] == "block" for x in xs)
    return (f"\n\n由评审人确认。成立时修复。不同意时在这里回复 {code(FORM)}，例如 {code(f'异议 {short(xs[0])}：为什么不成立')}，安全团队在时限内答复。"
            + ("答复之前仍然不能合并。" if must else "答复之前讨论保持打开。"))


def _place(x: dict, more: bool) -> str:
    return f"- {code(short(x))} {code(x['file'] + ':' + str(x['line']))} {code(x['evidence'], 120)}" + (f"：{code(x['title'])}。{code(x['advice'], 300)}" if more else "")


def text(xs: list[dict]) -> str:
    """One thread for findings with the same cause."""
    x = xs[0]
    who = "规则" if x["source"] == "rule" else "待人工验证" if x["source"] != "ai" else "AI 发现，待人工验证"
    head = f"{_marks(xs)}**代码安全审计**（{who}，{SEV[x['severity']]}）：{code(x['rule'] + ' ' + x['title'])}"
    if len(xs) == 1:
        return f"{head}\n\n编号 {code(short(x))}，位置 {code(x['file'] + ':' + str(x['line']))}\n\n{code(x['evidence'])}\n\n{code(x['advice'], 400)}{_end(xs)}"
    own = x["source"] != "rule"
    rest = f"\n- 还有 {len(xs) - MAX_PLACES} 处，编号和位置见本合并请求的审计报告" if len(xs) > MAX_PLACES else ""
    return f"{head}，共 {len(xs)} 处\n\n" + ("" if own else f"{code(x['advice'], 400)}\n\n") + "\n".join(_place(y, own) for y in xs[:MAX_PLACES]) + rest + _end(xs)


def rest(left: list[list[dict]]) -> str:
    """The thread for the causes above the limit. It has the marks of all of them, so another run does not open them one after the other."""
    n = sum(map(len, left))
    return (f"{_marks([x for xs in left for x in xs])}**代码安全审计**：还有 {len(left)} 类问题，共 {n} 条，没有单独打开讨论\n\n"
            + "\n".join(f"- {code(xs[0]['rule'] + ' ' + xs[0]['title'])}：{len(xs)} 处，编号 {'、'.join(code(short(x)) for x in xs[:5])}{' 等' if len(xs) > 5 else ''}" for xs in left[:100])
            + "\n\n每条的编号和位置见本合并请求的审计报告。全部处理后再解决这个讨论。" + _end(left[0]))


def threads(new: list[dict]) -> list[tuple[str, dict | None]]:
    """(text, the finding whose line it stands at, or None) for findings that have no thread yet."""
    gs = groups(new)
    own = gs if len(gs) <= MAX_THREADS else gs[:MAX_THREADS - 1]
    return [(text(xs), xs[0]) for xs in own] + ([(rest(gs[len(own):]), None)] if len(gs) > len(own) else [])
