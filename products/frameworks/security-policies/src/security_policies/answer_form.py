"""One form for the answer of any model interface, so that a check reads the same thing whatever the protocol calls it.

Known: OpenAI chat completions (tool_calls, the old function_call, reasoning fields), Anthropic messages (text, tool_use, thinking) and OpenAI responses (items).
A stream has to be joined first. What carries content and has no known name is not dropped: its text is read, a thing that looks like a tool call is one, and its name
goes to `unknown`, so that the log says what nobody checked properly."""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from inspection_runtime.data_types import printable

THINKING = {"reasoning", "reasoning_content", "reasoning_details", "thinking", "thinking_blocks", "summary"}
# Numbers, marks and addresses of sources. They hold nothing that a client shows as an answer or runs.
QUIET = {"id", "type", "role", "name", "index", "status", "signature", "cache_control", "citations", "annotations", "logprobs", "phase", "call_id", "created", "model", "object", "usage", "caller"}
TEXTS = {"text", "output_text", "refusal", "input_text", "summary_text", "reasoning_text"}
ARGUMENTS = ("arguments", "input", "args", "parameters", "action", "operation", "code", "queries")
# Items of the responses interface that are calls, with the field that holds what is called. A result of the provider (…_output, …_result) is text.
CALLS = {"tool_use": "input", "server_tool_use": "input", "mcp_tool_use": "input", "function_call": "arguments", "custom_tool_call": "input", "mcp_call": "arguments", "local_shell_call": "action",
         "shell_call": "action", "apply_patch_call": "operation", "code_interpreter_call": "code", "computer_call": "action"}
# Answers of tools that the provider ran by itself, and blocks that only carry something to see or hear. They are read as text and hold nothing for the client to run.
RESULTS = {"tool_result", "web_search_tool_result", "web_fetch_tool_result", "code_execution_tool_result", "bash_code_execution_tool_result", "text_editor_code_execution_tool_result", "mcp_tool_result",
           "tool_search_tool_result", "function_call_output", "custom_tool_call_output", "local_shell_call_output", "shell_call_output", "apply_patch_call_output", "computer_call_output", "web_search_call",
           "file_search_call", "container_upload"}
MEDIA = {"image", "image_url", "input_image", "output_image", "image_generation_call", "audio", "input_audio", "output_audio", "video", "video_url", "file", "input_file", "document"}
DEEPEST = 40


@dataclass
class Answer:
    text: list[str] = field(default_factory=list)
    thinking: list[str] = field(default_factory=list)
    calls: list[dict] = field(default_factory=list)     # {"id", "name", "arguments": text}
    other: list[str] = field(default_factory=list)      # strings of fields without a known name
    unknown: set[str] = field(default_factory=set)      # the names of these fields, and of what cannot be read, such as an image
    loose: list[tuple] = field(default_factory=list)    # the strings of `other` outside of calls: (unknown name, "block", "field", "media" or "result", field, text)


def strings(x) -> list[str]:
    out, stack = [], [x]
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, (list, dict)):
            stack.extend(reversed(list(v.values() if isinstance(v, dict) else v)))
    return out


def _call(out: Answer, d: dict, args) -> None:
    out.calls.append({"id": str(d.get("id") or d.get("call_id") or ""), "name": str(d.get("name") or d.get("type") or ""),
                      "arguments": args if isinstance(args, str) else json.dumps({} if args is None else args, ensure_ascii=False)})


def _unknown(out: Answer, name: str, value, depth: int = 0, block: bool = False, top: tuple = ()) -> None:
    """Read all of it. An object with a name and arguments is a call, wherever it stands, and is checked as one. The rest goes to `loose`."""
    if value in (None, "", [], {}) or isinstance(value, (bool, int, float)):
        return
    if not depth:
        top = (printable(str(name), 60), "result" if name in RESULTS else "media" if name in MEDIA else "block" if block else "field")
        out.unknown.add(top[0])
    if isinstance(value, str):
        out.other.append(value)
        out.loose.append((*top, str(name), value))
    elif depth > DEEPEST:
        out.other += strings(value)
        out.loose += [(*top, str(name), x) for x in strings(value)]
    elif isinstance(value, dict):
        key = next((k for k in ARGUMENTS if value.get(k)), None)
        if key and isinstance(value.get("name"), str):
            _call(out, value, value[key])
        for k, v in value.items():
            if k != key or not isinstance(value.get("name"), str):
                _unknown(out, k, v, depth + 1, top=top)
    else:
        for v in value:
            _unknown(out, name, v, depth + 1, top=top)


def _parts(out: Answer, parts) -> None:
    """Content blocks, or the items of a response."""
    if isinstance(parts, str):
        out.text.append(parts)
        return
    for p in parts if isinstance(parts, list) else [parts]:
        if isinstance(p, str):
            out.text.append(p)
            continue
        if not isinstance(p, dict):
            _unknown(out, "content", p)
            continue
        kind, read = p.get("type"), {"type"}
        if kind == "message" or kind is None and "content" in p:
            _message(out, p)
            continue
        if kind in CALLS:
            read |= {"input", "arguments", CALLS[kind], "server_label", "server_name", "container_id", "environment", "error", "outputs", "output"}
            _call(out, p, p.get(CALLS[kind], p.get("input", p.get("arguments"))))
            out.other += strings([p.get("outputs"), p.get("output")])
        elif kind in ("thinking", "reasoning"):
            read |= {"thinking", "content", "summary", "text", "encrypted_content"}
            out.thinking += strings([p.get(k) if not isinstance(p.get(k), list) else [x.get("text") if isinstance(x, dict) else x for x in p[k]] for k in ("thinking", "text", "content", "summary")])
            if p.get("encrypted_content"):
                out.unknown.add("encrypted_content")
        elif kind == "redacted_thinking":  # encrypted: only the provider can read it
            read.add("data")
            out.unknown.add("redacted_thinking")
        elif kind in TEXTS or kind is None:
            read |= {"text", "refusal"}
            out.text += strings([p.get("text"), p.get("refusal")])
        else:
            _unknown(out, str(kind), {k: v for k, v in p.items() if k not in QUIET} | ({"name": p["name"]} if isinstance(p.get("name"), str) else {}), block=True)
            continue
        for k, v in p.items():
            if k not in read | QUIET:
                _unknown(out, k, v)


def _message(out: Answer, m: dict) -> None:
    for k, v in m.items():
        if k in QUIET or v in (None, "", [], {}):
            continue
        if k == "content":
            _parts(out, v)
        elif k == "tool_calls" and isinstance(v, list):
            for t in v:
                f = t.get("function") if isinstance(t, dict) else None
                f = f if isinstance(f, dict) else t.get("custom") if isinstance(t, dict) and isinstance(t.get("custom"), dict) else None
                if f is None:
                    _unknown(out, k, t)
                else:
                    _call(out, {"id": t.get("id"), "name": f.get("name")}, f.get("arguments", f.get("input")))
        elif k == "function_call" and isinstance(v, dict):
            _call(out, {"name": v.get("name")}, v.get("arguments"))
        elif k == "refusal":
            out.text += strings(v)
        elif k in THINKING:
            blocks = v if isinstance(v, list) else [v]
            out.thinking += strings([[b.get(x) for x in ("thinking", "text", "content", "summary")] if isinstance(b, dict) else b for b in blocks])
            if any(isinstance(b, dict) and (b.get("data") or b.get("type") == "redacted_thinking") for b in blocks):
                out.unknown.add("redacted_thinking")
        else:
            _unknown(out, k, v)


def read(answer) -> Answer:
    """`answer`: a message, a list of blocks or items, or a whole response of one of the three interfaces."""
    out = Answer()
    if isinstance(answer, dict) and isinstance(answer.get("choices"), list):
        for c in answer["choices"]:
            _message(out, c.get("message") or c.get("delta") or {}) if isinstance(c, dict) else _unknown(out, "choices", c)
    elif isinstance(answer, dict) and "output" in answer and "content" not in answer:
        _parts(out, answer["output"])
    elif isinstance(answer, dict):
        _message(out, answer)
    elif answer is not None:
        _parts(out, answer)
    return out


def tool_calls(a: Answer) -> list[dict]:
    """The calls in the form of a chat completion."""
    return [{"id": c["id"], "type": "function", "function": {"name": c["name"], "arguments": c["arguments"]}} for c in a.calls]
