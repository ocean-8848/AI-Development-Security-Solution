"""K06 every text in a message or in another JSON value: read it, or change it in place. What cannot be read is refused."""
from __future__ import annotations


class Refused(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


_MAX_DEPTH = 32
_MAX_STRINGS = 20_000


def walk(x, fn, depth: int = 0, counter: list | None = None):
    """Apply fn to every string of a JSON value, keys included. Anything else than JSON is refused (default deny)."""
    counter = counter if counter is not None else [0]
    if depth > _MAX_DEPTH:
        raise Refused(400, "请求嵌套过深，无法检查")
    if isinstance(x, str):
        counter[0] += 1
        if counter[0] > _MAX_STRINGS:
            raise Refused(400, "请求中的字段过多，无法检查")
        return fn(x)
    if isinstance(x, bool) or x is None or isinstance(x, (int, float)):
        return x
    if isinstance(x, list):
        return [walk(v, fn, depth + 1, counter) for v in x]
    if isinstance(x, dict):
        out = {}
        for k, v in x.items():
            if not isinstance(k, str):
                raise Refused(400, "字段名无效")
            if fn(k) != k:  # a field name is not redacted in place: the request is refused
                raise Refused(400, "字段名中含有敏感数据或注入内容")
            out[k] = walk(v, fn, depth + 1, counter)
        return out
    raise Refused(400, "请求含有无法检查的值")


def values(x) -> list[tuple[str, str]]:
    """(field name, string value) of a JSON value in order. A string in a list takes the name of the field that holds the list."""
    out: list[tuple[str, str]] = []
    stack: list[tuple[str, object]] = [("", x)]
    while stack:
        key, v = stack.pop()
        if isinstance(v, str):
            out.append((key, v))
        elif isinstance(v, list):
            stack.extend((key, i) for i in reversed(v))
        elif isinstance(v, dict):
            stack.extend((str(k), i) for k, i in reversed(list(v.items())))
    return out


def texts_of(content) -> list[str]:
    """The text of a message content: the string, or its text parts in order."""
    if isinstance(content, str):
        return [content]
    return [p["text"] for p in content or [] if isinstance(p, dict) and p.get("type") == "text" and isinstance(p.get("text"), str)]
