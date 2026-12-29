"""K07 what of a tool result may reach the model. Everything that a server sends is checked here: values, field names, and the forms in which the model reads them together."""
from __future__ import annotations

from security_policies import content_inspection

BLOCKED = "[内容已拦截：检测到提示注入]"


def clean_result(value, allow_hosts: list[str], judge=None, keep: set[str] | None = None) -> tuple[object, bool, list[dict]]:
    """Apply the guardrail to every string in a result, keys included.

    keep: the field names that survive when the result is blanked. None keeps all: only for names that the server did not choose.

    The injection check also runs once on the joined text: an attack split over several fields must not pass.
    """
    hits: list[dict] = []
    strings: list[str] = []
    blocked = False  # kept here, never read back from the cleaned text: the result is attacker text

    def one(s: str) -> str:
        nonlocal blocked
        strings.append(s)
        r = content_inspection.check(s, "input", min_level="L4")
        hits.extend(r.hits)
        blocked |= r.action == "block"
        text, extra = content_inspection.strip_external_resources(r.text, allow_hosts)
        hits.extend(extra)
        return text

    values: list[str] = []

    def walk(x):
        if isinstance(x, str):
            values.append(x)
            return one(x)
        if isinstance(x, list):
            return [walk(v) for v in x]
        if isinstance(x, dict):
            return {one(str(k)): walk(v) for k, v in x.items()}
        return x

    cleaned = walk(value)
    wholes = []
    if strings:
        # Joined with line breaks (check() also folds them into spaces) and without any separator, for words split between fields.
        wholes.append(content_inspection.check("\n".join(strings), "input", judge=judge, min_level="L4"))
        if len(values) > 1:
            wholes.append(content_inspection.check("".join(values), "input", min_level="L4"))
    for whole in wholes:
        if whole.action == "block" or whole.injection:
            hits += [h for h in whole.hits if h not in hits]
        blocked |= whole.action == "block"
    injected = blocked or any(h["type"] == "injection" for h in hits)
    if blocked:
        # One field with an injection makes the whole result untrusted: blank every field, not only the one that matched.
        cleaned = _blank(cleaned, keep)
    return cleaned, injected, hits


def _blank(x, keep: set[str] | None):
    if isinstance(x, str):
        return BLOCKED
    if isinstance(x, list):
        return [_blank(v, keep) for v in x]
    if isinstance(x, dict):  # the server chose the names: they can carry the text as well as the values can
        return {k if keep is None or k in keep else f"字段{i}": _blank(v, keep) for i, (k, v) in enumerate(x.items(), 1)}
    return x


def _mask(x, own: list[str]):
    if isinstance(x, str):
        for v in own:
            x = x.replace(v, "[已脱敏:gateway_credential]")
        return x
    if isinstance(x, list):
        return [_mask(v, own) for v in x]
    if isinstance(x, dict):
        return {_mask(str(k), own): _mask(v, own) for k, v in x.items()}
    return x


def clean_call(content: list[dict] | None, structured, allow_hosts: list[str], judge=None, keep: set[str] | frozenset[str] = frozenset(),
               own: list[str] | None = None) -> tuple[str, object, bool, list[dict]]:
    """One tool result: (text, structured content, injected, hits).

    The model gets the text blocks and the structured content together, so they are judged together, and the text also in the joined
    form that the model reads. `own`: credentials of the gateway, removed when a server repeats them.
    """
    texts = [b["text"] if b.get("type") == "text" else f"[ADSS：已省略 {b.get('type')} 类型的内容]" for b in content or []]
    parts = _mask(["\n".join(texts), texts if len(texts) > 1 else [], structured], own or [])
    (text, _, structured), injected, hits = clean_result(parts, allow_hosts, judge, set(keep))
    return text, structured, injected, hits


def schema_names(schema) -> set[str]:
    """Field names that a JSON schema declares, at any depth."""
    if isinstance(schema, list):
        return set().union(*map(schema_names, schema))
    if not isinstance(schema, dict):
        return set()
    props = schema.get("properties")
    return (set(props) if isinstance(props, dict) else set()).union(*map(schema_names, schema.values()))
