"""K06 the content policy of K08 on one request of the gateway: every message, the tool definitions, and the answer with its tool calls."""
from __future__ import annotations

import json

from .message_text import Refused, texts_of, values, walk
from .other_tools import protection


def notice() -> str:
    return protection().BLOCKED_BY_POLICY + "]"


class ContentChecks:
    """The content policy on one request. It keeps the findings of each stage for the log."""

    def __init__(self, policy, who, subject: str):
        """`subject` is the pseudonym of the person, for the log."""
        self.policy, self.who, self.subject = policy, who, subject
        self.found: dict[str, dict[tuple, dict]] = {}

    def check(self, text: str, stage: str, **kw):
        d = protection().evaluate_content(self.policy, text, stage, self.who, **kw)
        seen = self.found.setdefault(stage, {})
        for f in d.findings:
            old = seen.setdefault((f["detector"], f["rule"], f["via"]), f | {"count": 0})
            old["count"] += f["count"]
        return d

    def _split(self, texts: list[str], pieces: list, stage: str, **kw) -> str:
        """Text cut into several parts: "" or the notice, when the joined text holds more than its parts and that is not allowed."""
        if len(texts) < 2:
            return ""
        d = protection().evaluate_content(self.policy, "".join(texts), stage, self.who, use=("rules",), only=("category", "system_prompt"), **kw)
        count = lambda ds, name: sum(f["count"] for x in ds for f in x.findings if f["detector"] == name)
        new = [f | {"split": True} for f in d.findings if count([d], f["detector"]) > count(pieces, f["detector"])]
        for f in new:
            self.found.setdefault(stage, {})[(f["detector"], f["rule"], f["via"], "split")] = f
        # It cannot be removed part by part, so `redact` blocks here.
        return notice() if any(f["action"] in ("redact", "block") for f in new) else ""

    def one(self, text: str, stage: str, use: tuple = ("rules",)):
        d = self.check(text, stage, use=use)
        if d.action == "block" and stage != "tool":
            raise Refused(403, d.text.strip("[]"))
        return d

    def request(self, messages: list, use: tuple) -> list:
        """The messages with the policy applied. A blocked tool result is replaced, as an injection is: the conversation can go on."""
        out, run = [], []  # run: neighbouring texts of one stage, (message, part or None, text, decision)

        def flush(stage: str) -> None:
            if instead := self._split([t for *_, t, _ in run], [d for *_, d in run], stage):
                if stage != "tool":
                    raise Refused(403, instead.strip("[]"))
                for m, part, *_ in run:
                    (m if part is None else part)["content" if part is None else "text"] = instead
            run.clear()

        last = ""
        for m in messages:
            if not isinstance(m, dict):  # _inspect refuses it
                out.append(m)
                continue
            m = dict(m)
            stage = {"system": "system", "developer": "system", "tool": "tool"}.get(m.get("role"), "input")
            if stage != last:
                flush(last)
            last = stage
            if isinstance(m.get("content"), str):
                d = self.one(m["content"], stage, use)
                run.append((m, None, m["content"], d))
                m["content"] = d.text
            elif isinstance(m.get("content"), list):
                m["content"] = [dict(p) if isinstance(p, dict) else p for p in m["content"]]
                for p in m["content"]:
                    if isinstance(p, dict) and isinstance(p.get("text"), str):
                        d = self.one(p["text"], stage, use)
                        run.append((m, p, p["text"], d))
                        p["text"] = d.text
            if isinstance(m.get("tool_calls"), list):
                m["tool_calls"] = [_call(t, lambda x: self.one(x, "input", use).text) for t in m["tool_calls"]]
            out.append(m)
        flush(last)
        return out

    def answer(self, msg: dict, messages: list) -> tuple[dict, bool]:
        """(the answer of the model, False) or (a notice in its place, True)."""
        text_of = lambda *roles: [t for m in messages if m["role"] in roles for t in texts_of(m.get("content"))]
        leak = self.policy.leak("\n".join(text_of("system", "developer")), text_of("user", "tool"))
        decisions = []

        def one(text: str) -> str:
            decisions.append(self.check(text, "output", system_prompt=leak))
            return decisions[-1].text

        def fixed(text: str) -> str:
            """A name or an id cannot be shortened: a change here withholds the answer."""
            if one(text) != text and decisions[-1].action != "block":
                decisions[-1].action, decisions[-1].text = "block", notice()
            return text
        out = {k: v for k, v in msg.items() if k != "tool_calls"}
        if "content" in out:
            out["content"] = walk(out["content"], one)
        if isinstance(msg.get("tool_calls"), list):
            out["tool_calls"] = [_call(t, one, fixed) for t in msg["tool_calls"]]
        blocked = next((d.text for d in decisions if d.action == "block"), "") or self._split(_said(msg), decisions, "output", system_prompt=leak)
        return ({"role": "assistant", "content": blocked}, True) if blocked else (out, False)

    def record(self, **fields) -> list[str]:
        for stage, found in self.found.items():
            protection().record_content_policy(list(found.values()), stage, self.who, self.subject, **fields)
        return sorted({f"{stage}:{f['detector']}:{f['action']}" for stage, found in self.found.items() for f in found.values()})


def _said(msg: dict) -> list[str]:
    """Every value of the answer in order, without the field names, so that text cut over several fields reads as one."""
    out = [v for _, v in values(msg.get("content"))]
    for key, v in values(msg.get("tool_calls")):
        if key == "arguments":
            try:
                out += [x for _, x in values(json.loads(v))]
                continue
            except (ValueError, RecursionError):
                pass
        out.append(v)
    return out


def _call(call, value, other=None):
    """Apply `value` to the arguments of a tool call, inside the JSON so that it stays valid, and `other` to every other string."""
    if not isinstance(call, dict):
        return walk(call, other or value)
    out = {}
    for k, v in call.items():
        if k == "function" and isinstance(v, dict):
            v = _call(v, value, other)
        elif k == "arguments" and isinstance(v, str):
            try:
                args = json.loads(v)
            except (ValueError, RecursionError):
                args = None
            if isinstance(args, (dict, list)):
                new = walk(args, value)
                v = json.dumps(new, ensure_ascii=False) if new != args else v
            else:
                v = value(v)
        else:
            v = walk(v, other or value)
        out[k] = v
    return out
